"""Verify real public X.509 fixtures and the offline issuance review CLI."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import ssl
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from test_internal_https import _service

from certweaver import cli
from certweaver.enterprise import canonical_digest
from certweaver.errors import ConfigurationError
from certweaver.internal_https import probe_internal_https
from certweaver.internal_issuance import review_internal_issuance

NAME = "reports.services.example"
ADDRESS = "192.0.2.10"
CERTIFICATE_UID = "d03b3a08-e216-4804-8b2c-d2c910441740"


def _pem_data(value):
    return base64.b64encode(value).decode()


def _fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


@pytest.fixture
def record(tmp_path):
    moment = datetime.now(UTC).replace(microsecond=0)
    key = ec.generate_private_key(ec.SECP256R1())
    san = x509.SubjectAlternativeName([x509.DNSName(NAME)])

    def issue(name, key, issuer=None, issuer_key=None, *, ca=False, names=san, client=False):
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)] if ca else [])
        value = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject if issuer is None else issuer.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(moment - timedelta(hours=1))
            .not_valid_after(moment + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=not ca, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                encipher_only=False, decipher_only=False,
            ), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        )
        signing_key = key if issuer_key is None else issuer_key
        if issuer is not None:
            value = value.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()),
                critical=False,
            )
        if not ca:
            uses = [ExtendedKeyUsageOID.SERVER_AUTH]
            if client:
                uses.append(ExtendedKeyUsageOID.CLIENT_AUTH)
            value = value.add_extension(names, critical=True)
            value = value.add_extension(x509.ExtendedKeyUsage(uses), False)
        return value.sign(signing_key, hashes.SHA256())

    root_key = ec.generate_private_key(ec.SECP256R1())
    ca = issue("root", root_key, ca=True)
    intermediate_key = ec.generate_private_key(ec.SECP256R1())
    intermediate = issue("intermediate", intermediate_key, ca, root_key, ca=True)
    leaf = issue(NAME, key, intermediate, intermediate_key)
    csr = (
        x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
        .add_extension(san, False).sign(key, hashes.SHA256())
    )
    direct = issue(NAME, key, ca, root_key)
    other_key = issue(NAME, ec.generate_private_key(ec.SECP256R1()), intermediate, intermediate_key)
    extra_name = issue(
        NAME, key, intermediate, intermediate_key,
        names=x509.SubjectAlternativeName([x509.DNSName(NAME), x509.DNSName("other.example")]),
    )
    client_leaf = issue(NAME, key, intermediate, intermediate_key, client=True)
    root_path = tmp_path / "root.pem"
    root_path.write_bytes(ca.public_bytes(Encoding.PEM))
    profile = {
        "directoryURL": "https://ca.staging.example/acme/kubernetes/directory",
        "rootDerSHA256": _fingerprint(ca),
        "issuerName": "private-issuer",
        "ingressClass": "traefik",
        "services": [{
            "namespace": "reporting", "certificateName": "web-tls", "dnsName": NAME,
            "tlsSecretName": "web",
        }],
    }
    request = {
        "apiVersion": "cert-manager.io/v1", "kind": "CertificateRequest",
        "metadata": {
            "name": "web-tls-1", "uid": "84418c5a-c539-47e0-a96f-72d312b7db59",
            "namespace": "reporting",
            "creationTimestamp": (moment - timedelta(minutes=5)).isoformat(),
            "ownerReferences": [{
                "apiVersion": "cert-manager.io/v1", "kind": "Certificate", "controller": True,
                "name": "web-tls", "uid": CERTIFICATE_UID,
            }],
        },
        "spec": {
            "issuerRef": {
                "kind": "ClusterIssuer", "name": "private-issuer", "group": "cert-manager.io",
            },
            "username": "system:serviceaccount:cert-manager:cert-manager",
            "request": _pem_data(csr.public_bytes(Encoding.PEM)), "isCA": False,
            "usages": ["digital signature", "server auth"],
        },
        "status": {
            "certificate": _pem_data(leaf.public_bytes(Encoding.PEM)
                                     + intermediate.public_bytes(Encoding.PEM)),
            "conditions": [
                {"type": "Approved", "status": "True",
                 "lastTransitionTime": (moment - timedelta(minutes=4)).isoformat()},
                {"type": "Ready", "status": "True", "reason": "Issued",
                 "lastTransitionTime": (moment - timedelta(minutes=2)).isoformat()},
            ],
        },
    }
    observed = moment - timedelta(minutes=1)
    observation = {
        "schema": "certweaver.internal-https-observation.v1",
        "profileSha256": canonical_digest(profile),
        "dnsName": NAME, "namespace": "reporting", "certificateName": "web-tls",
        "address": ADDRESS, "port": 443, "minimumRemainingSeconds": 120,
        "trustedRootDerSha256": _fingerprint(ca),
        "tlsVersion": "TLSv1.3", "observedAt": observed.isoformat(),
        "leafDerSha256": _fingerprint(leaf), "serial": format(leaf.serial_number, "X"),
        "publicKeySpkiSha256": hashlib.sha256(
            leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        ).hexdigest(),
        "verifiedChainDerSha256": [_fingerprint(item) for item in (leaf, intermediate, ca)],
        "notBefore": leaf.not_valid_before_utc.isoformat(),
        "notAfter": leaf.not_valid_after_utc.isoformat(),
        "remainingSeconds": int((leaf.not_valid_after_utc - observed).total_seconds()),
    }
    return {
        "profile": profile, "root": root_path, "request": request, "observation": observation,
        "moment": moment, "leaf": leaf, "ca": ca, "intermediate": intermediate,
        "csr": csr, "direct": direct, "other_key": other_key, "extra_name": extra_name,
        "client_leaf": client_leaf, "leaf_key": key,
    }


def _review(record, tmp_path, *, consumer=False):
    request = tmp_path / "request.json"
    request.write_text(json.dumps(record["request"]), encoding="utf-8")
    arguments = {}
    if consumer:
        observation = tmp_path / "observation.json"
        observation.write_text(json.dumps(record["observation"]), encoding="utf-8")
        arguments.update(observation_path=observation, address=ADDRESS,
                         minimum_remaining_seconds=120)
    return review_internal_issuance(
        record["profile"], record["root"], request, dns_name=NAME,
        certificate_uid=CERTIFICATE_UID, now=record["moment"], **arguments,
    )


@pytest.mark.parametrize("mode", ["intermediate", "includes-anchor", "direct"])
def test_offline_review_verifies_the_public_request_and_chain(tmp_path, record, mode):
    leaf, intermediate, root = (record[key] for key in ("leaf", "intermediate", "ca"))
    path = [leaf, intermediate, root]
    if mode == "includes-anchor":
        record["request"]["status"]["certificate"] = _pem_data(
            b"".join(item.public_bytes(Encoding.PEM) for item in path)
        )
    if mode == "direct":
        leaf = record["direct"]
        path = [leaf, root]
        record["request"]["status"]["certificate"] = _pem_data(leaf.public_bytes(Encoding.PEM))
    result = _review(record, tmp_path)
    assert result["status"] == "ISSUANCE_RECORD_VERIFIED"
    assert result["leafDerSha256"] == _fingerprint(leaf)
    assert result["verifiedChainDerSha256"] == [_fingerprint(item) for item in path]
    assert result["certificateRequestSha256"] == hashlib.sha256(
        (tmp_path / "request.json").read_bytes()
    ).hexdigest()


@pytest.mark.parametrize(("fault", "message"), [
    ("owner", "owner or namespace"), ("actor", "reviewed issuer, requester and usages"),
    ("denied", "Approved and Ready"), ("time", "times are out of order"),
    ("ready-without-issuance", "Approved and Ready"),
    ("other-key", "different public key"), ("extra-name", "exactly the DNS SAN"),
    ("client-leaf", "limited to TLS server"), ("missing-intermediate", "path validation failed"),
    ("unsigned-csr", "CSR signature is invalid"), ("stray-key", "public PEM certificate chain"),
])
def test_offline_review_denies_wrong_issuance(tmp_path, record, fault, message):
    request = record["request"]
    if fault == "owner":
        request["metadata"]["ownerReferences"][0]["uid"] = "other"
    elif fault == "actor":
        request["spec"]["username"] = "system:serviceaccount:other:cert-manager"
    elif fault == "denied":
        request["status"]["conditions"].append({"type": "Denied", "status": "True"})
    elif fault == "ready-without-issuance":
        request["status"]["conditions"][1]["reason"] = "Pending"
    elif fault == "time":
        request["status"]["conditions"][1]["lastTransitionTime"] = (
            record["moment"] + timedelta(minutes=1)
        ).isoformat()
    elif fault == "unsigned-csr":
        csr = record["csr"].public_bytes(Encoding.DER)
        broken = base64.b64encode(csr[:-1] + bytes([csr[-1] ^ 1]))
        request["spec"]["request"] = _pem_data(
            b"-----BEGIN CERTIFICATE REQUEST-----\n" + broken
            + b"\n-----END CERTIFICATE REQUEST-----\n"
        )
    elif fault == "stray-key":
        request["status"]["certificate"] = _pem_data(
            base64.b64decode(request["status"]["certificate"])
            + b"-----BEGIN PRIVATE KEY-----\nYXNk\n-----END PRIVATE KEY-----\n"
        )
    else:
        leaf = record.get(fault.replace("-", "_"), record["leaf"])
        chain = leaf.public_bytes(Encoding.PEM)
        if fault != "missing-intermediate":
            chain += record["intermediate"].public_bytes(Encoding.PEM)
        request["status"]["certificate"] = _pem_data(chain)
    with pytest.raises(ConfigurationError, match=message):
        _review(record, tmp_path)


@pytest.mark.parametrize(("request_duration", "leaf_cap", "error"), [
    ("1h0m0s", 7200, None), ("3600s", 7200, None),
    (None, 7200, "duration differs"), ("2h0m0s", 7200, "duration differs"),
    ("1h0m0s", 7199, "validity exceeds"),
])
def test_issuance_must_match_reviewed_request_and_leaf_validity(
    record, tmp_path, request_duration, leaf_cap, error,
):
    record["profile"]["services"][0].update(durationSeconds=3600, maxLeafValiditySeconds=leaf_cap)
    if request_duration is not None:
        record["request"]["spec"]["duration"] = request_duration
    if error:
        with pytest.raises(ConfigurationError, match=error):
            _review(record, tmp_path)
    else:
        review = _review(record, tmp_path)
        assert review["requestedDurationSeconds"] == 3600
        assert review["leafValiditySeconds"] == review["maxLeafValiditySeconds"] == 7200


@pytest.mark.parametrize(("field", "value", "message"), [
    ("address", "192.0.2.11", "differs from the approved endpoint"),
    ("serial", "0F", "differs from the approved endpoint"),
    ("tlsVersion", "TLSv1.1", "differs from the approved endpoint"),
    ("publicKeySpkiSha256", "a" * 64, "differs from the approved endpoint"),
    ("verifiedChainDerSha256", None, "complete verified issuance chain"),
    ("verifiedChainDerSha256", ["a" * 64, "b" * 64], "complete verified issuance chain"),
])
def test_consumer_review_denies_mismatched_original_record(tmp_path, record, field, value, message):
    record["observation"][field] = value
    with pytest.raises(ConfigurationError, match=message):
        _review(record, tmp_path, consumer=True)


def test_issuance_review_cli_matches_retained_observation_without_network(
    tmp_path, record, monkeypatch, capsys,
):
    def offline(*args, **kwargs):
        pytest.fail("issuance review must remain offline")

    monkeypatch.setattr(socket, "create_connection", offline)
    profile = tmp_path / "profile.json"
    request = tmp_path / "request.json"
    observation = tmp_path / "observation.json"
    for path, key in ((profile, "profile"), (request, "request"), (observation, "observation")):
        path.write_text(json.dumps(record[key]), encoding="utf-8")
    args = cli.build_parser().parse_args([
        "internal-https-issuance-review", "--profile", str(profile),
        "--root-ca", str(record["root"]),
        "--name", NAME, "--certificate-uid", CERTIFICATE_UID, "--certificate-request", str(request),
        "--observation", str(observation), "--address", ADDRESS,
        "--minimum-remaining-seconds", "120",
    ])
    assert args.func(args) == 0
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["status"] == "ISSUANCE_AND_CONSUMER_RECORD_VERIFIED"
    assert result["observationSha256"] == hashlib.sha256(observation.read_bytes()).hexdigest()
    assert result["verifiedChainDerSha256"] == record["observation"]["verifiedChainDerSha256"]
    assert "BEGIN CERTIFICATE" not in output and "PRIVATE KEY" not in output


def test_real_tls_probe_agrees_with_public_issuance_record(tmp_path, record, monkeypatch):
    if not hasattr(ssl.SSLSocket, "get_verified_chain"):
        pytest.skip("runtime does not expose a verified TLS chain")
    if ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).cert_store_stats()["x509"]:
        pytest.skip("runtime preloads an ambient CA")
    with _service(
        tmp_path, (record["leaf_key"], record["leaf"]), monkeypatch,
        chain=(record["intermediate"],),
    ) as (port, requested_names):
        observed = probe_internal_https(
            record["profile"], record["root"], dns_name=NAME,
            address="127.0.0.1", port=port, minimum_remaining_seconds=120,
            expected_leaf_sha256=_fingerprint(record["leaf"]),
        )
    assert requested_names == [NAME]
    request, observation = tmp_path / "request.json", tmp_path / "observation.json"
    request.write_text(json.dumps(record["request"]), encoding="utf-8")
    observation.write_text(json.dumps(observed), encoding="utf-8")
    matched = review_internal_issuance(
        record["profile"], record["root"], request, dns_name=NAME,
        certificate_uid=CERTIFICATE_UID, observation_path=observation,
        address="127.0.0.1", port=port, minimum_remaining_seconds=120,
    )
    assert matched["status"] == "ISSUANCE_AND_CONSUMER_RECORD_VERIFIED"
    assert matched["verifiedChainDerSha256"] == observed["verifiedChainDerSha256"]
