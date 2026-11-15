"""Verify public cert-manager issuance and compare a retained TLS observation."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from .enterprise import _reject_constant, _time, _unique_object, canonical_digest
from .errors import ConfigurationError
from .internal_https import _endpoint_details, _read_observation_bytes, render_internal_https

_REQUEST_LIMIT = 256 * 1024
_OBSERVATION_LIMIT = 64 * 1024
_CERT_PEM = rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----"
_CSR_PEM = (
    rb"-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+"
    rb"-----END CERTIFICATE REQUEST-----\r?\n?"
)
_CONTROLLER = "system:serviceaccount:cert-manager:cert-manager"


def _require(condition, detail):
    if not condition:
        raise ConfigurationError(f"Internal HTTPS issuance: {detail}")


def _json_record(path, limit, label):
    raw = _read_observation_bytes(path, limit, label)
    try:
        data = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ConfigurationError(f"Internal HTTPS issuance: malformed {label}") from None
    _require(isinstance(data, dict), f"expected a JSON object for {label}")
    return data, hashlib.sha256(raw).hexdigest()


def _id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value)


def _digest(value):
    return hashlib.sha256(value.public_bytes(Encoding.DER)).hexdigest()


def _public_key(value):
    key = value.public_key()
    _require(
        isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
        "the CSR and leaf must use the approved ECDSA P-256 key",
    )
    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _extension(value, kind):
    try:
        return value.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def _check_certificate_profile(value, dns_name, *, leaf):
    dns = value.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    _require(
        list(dns) == [x509.DNSName(dns_name)], "the CSR and leaf must have exactly the DNS SAN",
    )
    constraints = _extension(value, x509.BasicConstraints)
    _require(constraints is None or not constraints.ca, "the CSR and leaf cannot request CA use")
    key_usage = _extension(value, x509.KeyUsage)
    extended = _extension(value, x509.ExtendedKeyUsage)
    _require(not leaf or key_usage is not None, "the issued leaf requires an explicit key usage")
    if key_usage is not None:
        _require(
            key_usage.digital_signature and not any((
                key_usage.content_commitment, key_usage.key_encipherment,
                key_usage.data_encipherment,
                key_usage.key_agreement, key_usage.key_cert_sign, key_usage.crl_sign,
            )),
            "key usage must be limited to digital signature",
        )
    if extended is not None or leaf:
        _require(
            extended is not None and list(extended) == [ExtendedKeyUsageOID.SERVER_AUTH],
            "extended key usage must be limited to TLS server authentication",
        )


def _issued_request(request, reviewed, certificate_uid, moment):
    _require(_id(certificate_uid), "supply the reviewed Kubernetes Certificate UID")
    metadata, spec, status = (request[key] for key in ("metadata", "spec", "status"))
    expected = reviewed["metadata"]
    controller = [
        item for item in metadata["ownerReferences"] if item.get("controller") is True
    ]
    _require(
        request["apiVersion"] == "cert-manager.io/v1" and request["kind"] == "CertificateRequest"
        and metadata["namespace"] == expected["namespace"]
        and _id(metadata["name"]) and _id(metadata["uid"]) and len(controller) == 1
        and all(controller[0].get(key) == value for key, value in {
            "apiVersion": "cert-manager.io/v1", "kind": "Certificate",
            "name": expected["name"], "uid": certificate_uid,
        }.items()),
        "CertificateRequest owner or namespace differs from the reviewed Certificate",
    )
    _require(
        spec["issuerRef"] == reviewed["spec"]["issuerRef"] and spec["username"] == _CONTROLLER
        and spec.get("isCA", False) is False
        and sorted(spec["usages"]) == sorted(reviewed["spec"]["usages"]),
        "the recorded request does not use the reviewed issuer, requester and usages",
    )
    conditions = {item["type"]: item for item in status["conditions"]}
    _require(
        len(conditions) == len(status["conditions"]) and not status.get("failureTime")
        and conditions.get("Approved", {}).get("status") == "True"
        and conditions.get("Ready", {}).get("status") == "True"
        and conditions["Ready"].get("reason") == "Issued"
        and conditions.get("Denied", {}).get("status") != "True",
        "CertificateRequest must have an unambiguous Approved and Ready (Issued) outcome",
    )
    approved = _time(conditions["Approved"]["lastTransitionTime"])
    ready = _time(conditions["Ready"]["lastTransitionTime"])
    _require(
        _time(metadata["creationTimestamp"]) <= approved <= ready <= moment,
        "request, approval and ready times are out of order",
    )
    return spec, status, ready


def _chain(certificate_bytes, ca, dns_name, when):
    _require(
        re.fullmatch(rb"(?:" + _CERT_PEM + rb"(?:\r?\n|\Z)){1,10}", certificate_bytes),
        "issuance must contain a leaf-first public PEM certificate chain",
    )
    delivered = x509.load_pem_x509_certificates(certificate_bytes)
    verifier = PolicyBuilder().store(Store([ca])).time(when).build_server_verifier(
        x509.DNSName(dns_name),
    )
    path = verifier.verify(delivered[0], [cert for cert in delivered[1:] if cert != ca])
    _require(delivered in (path, path[:-1]), "issued PEM chain differs from the verified root path")
    return path


def _consumer_record(observation, endpoint, path, ready, moment):
    leaf = path[0]
    observed = _time(observation["observedAt"])
    serial = observation["serial"]
    remaining = int((leaf.not_valid_after_utc - observed).total_seconds())
    _require(
        observation["schema"] == "certweaver.internal-https-observation.v1"
        and all(observation.get(key) == value for key, value in endpoint.items())
        and ready <= observed <= moment and leaf.not_valid_before_utc <= observed
        and observation["tlsVersion"] in {"TLSv1.2", "TLSv1.3"}
        and observation["leafDerSha256"] == _digest(leaf)
        and observation["publicKeySpkiSha256"] == hashlib.sha256(_public_key(leaf)).hexdigest()
        and isinstance(serial, str) and re.fullmatch(r"[0-9A-Fa-f]{1,40}", serial)
        and int(serial, 16) == leaf.serial_number
        and _time(observation["notBefore"]) == leaf.not_valid_before_utc
        and _time(observation["notAfter"]) == leaf.not_valid_after_utc
        and type(observation["remainingSeconds"]) is int
        and observation["remainingSeconds"] == remaining >= endpoint["minimumRemainingSeconds"],
        "consumer observation differs from the approved endpoint, leaf or issuance chronology",
    )
    _require(
        observation["verifiedChainDerSha256"] == [_digest(item) for item in path],
        "consumer observation must contain the complete verified issuance chain",
    )
    return observed


def review_internal_issuance(
    profile: dict, root_ca: Path, request_path: Path, *, dns_name: str, certificate_uid: str,
    observation_path: Path | None = None, address: str | None = None, port: int = 443,
    minimum_remaining_seconds: int | None = None, now: datetime | None = None,
) -> dict:
    moment = now or datetime.now(UTC)
    _require(moment.utcoffset() is not None, "review time must have a timezone")
    consumer_inputs = (observation_path, address, minimum_remaining_seconds)
    supplied = sum(item is not None for item in consumer_inputs)
    _require(supplied in (0, len(consumer_inputs)),
             "supply the observation, reviewed address and remaining lifetime together")
    documents = render_internal_https(profile, root_ca)
    service = next((item for item in documents if item["kind"] == "Certificate"
                    and item["spec"]["dnsNames"] == [dns_name]), None)
    _require(service is not None, "the name must match a service in the reviewed profile")
    approved = next(item for item in profile["services"] if item["dnsName"] == dns_name)
    ca = x509.load_pem_x509_certificate(base64.b64decode(documents[0]["spec"]["acme"]["caBundle"]))
    request, request_digest = _json_record(request_path, _REQUEST_LIMIT, "CertificateRequest")
    try:
        spec, status, ready = _issued_request(request, service, certificate_uid, moment)
        csr_bytes = base64.b64decode(spec["request"], validate=True)
        _require(re.fullmatch(_CSR_PEM, csr_bytes), "expected one public PEM signing request")
        csr = x509.load_pem_x509_csr(csr_bytes)
        _require(csr.is_signature_valid, "the CSR signature is invalid")
        _check_certificate_profile(csr, dns_name, leaf=False)
        public_chain = base64.b64decode(status["certificate"], validate=True)
        chain = _chain(public_chain, ca, dns_name, ready)
        leaf = chain[0]
        _check_certificate_profile(leaf, dns_name, leaf=True)
        lifetime = int((leaf.not_valid_after_utc - leaf.not_valid_before_utc).total_seconds())
        if "durationSeconds" in approved:
            requested = approved["durationSeconds"]
            _require(
                spec.get("duration") in (service["spec"]["duration"], f"{requested}s"),
                "CertificateRequest duration differs from the approved duration",
            )
            _require(
                0 < lifetime <= approved["maxLeafValiditySeconds"],
                "issued leaf validity exceeds the reviewed ceiling",
            )
        key = _public_key(leaf)
        _require(_public_key(csr) == key, "issued leaf has a different public key from the CSR")
        result = {
            "schema": "certweaver.internal-https-issuance-review.v1",
            "status": "ISSUANCE_RECORD_VERIFIED",
            "profileSha256": canonical_digest(profile),
            "certificateRequestSha256": request_digest,
            "certificateRequestName": request["metadata"]["name"],
            "certificateRequestUid": request["metadata"]["uid"],
            "namespace": service["metadata"]["namespace"],
            "certificateName": service["metadata"]["name"],
            "certificateUid": certificate_uid,
            "dnsName": dns_name,
            "issuerRef": spec["issuerRef"],
            "readyAt": ready.isoformat(),
            "csrDerSha256": _digest(csr),
            "leafDerSha256": _digest(leaf),
            "serialHex": format(leaf.serial_number, "x"),
            "notBefore": leaf.not_valid_before_utc.isoformat(),
            "notAfter": leaf.not_valid_after_utc.isoformat(),
            "leafValiditySeconds": lifetime,
            "publicKeySpkiSha256": hashlib.sha256(key).hexdigest(),
            "verifiedChainDerSha256": [_digest(item) for item in chain],
        }
        if "durationSeconds" in approved:
            result.update(
                requestedDurationSeconds=approved["durationSeconds"],
                maxLeafValiditySeconds=approved["maxLeafValiditySeconds"],
            )
        if observation_path is not None:
            _, endpoint = _endpoint_details(
                profile, root_ca, dns_name, address, port, minimum_remaining_seconds, None,
            )
            observation, observation_hash = _json_record(
                observation_path, _OBSERVATION_LIMIT, "consumer observation",
            )
            observed = _consumer_record(observation, endpoint, chain, ready, moment)
            _chain(public_chain, ca, dns_name, observed)
            result.update(
                status="ISSUANCE_AND_CONSUMER_RECORD_VERIFIED",
                observationSha256=observation_hash, observedAt=observed.isoformat(),
            )
        return result
    except VerificationError:
        raise ConfigurationError(
            "Internal HTTPS issuance: certificate path validation failed"
        ) from None
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError,
            UnsupportedAlgorithm, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
        raise ConfigurationError(
            "Internal HTTPS issuance: malformed public certificate record"
        ) from exc
