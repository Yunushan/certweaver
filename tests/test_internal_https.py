"""Validate the offline step-ca and cert-manager rendering contract."""

import base64
import json
import socket
import ssl
import sys
import time
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from threading import Event

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certweaver import cli
from certweaver import internal_https as https
from certweaver.cli import build_parser
from certweaver.enterprise import canonical_digest
from certweaver.errors import ConfigurationError
from certweaver.internal_https import capture_digest, render_internal_https, watch_internal_https


@pytest.fixture
def clean_tls_runtime():
    if ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).cert_store_stats()["x509"]:
        pytest.skip("the test runtime preloads a CA into new TLS contexts")


@pytest.mark.parametrize("source_verified", [False, True])
def test_run_bound_https_uses_launch_source_preflight(tmp_path, monkeypatch, source_verified):
    plan, checkout = tmp_path / "run.json", tmp_path / "candidate"
    binding = {"runId": "https-check"}
    policy_digest = "a" * 64
    capture = https.HttpsCapture(policy_digest, {}, 2)
    args = Namespace(
        staging_directory=tmp_path, staging_config=tmp_path / "config.yml",
        staging_inventory=tmp_path / "inventory.yml", authority_config=tmp_path / "authority.json",
        run_plan=plan, provenance_inputs=tmp_path / "inputs.json", source_checkout=checkout,
    )
    approved = object()
    monkeypatch.setattr(cli, "read_run_plan", lambda path: approved)
    monkeypatch.setattr(cli, "run_plan_binding", lambda value: binding)
    monkeypatch.setattr(cli, "approved_capture_digest", lambda value: policy_digest)
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda path: object())

    def preflight(directory, **options):
        assert directory == tmp_path and options["source_checkout"] == checkout
        assert options["https_capture"] is capture
        return {
            "authorizationVerified": source_verified,
            "run": {**binding, "authorizationVerified": source_verified, "windowOpen": True},
        }

    monkeypatch.setattr(cli, "check_staging", preflight)
    if source_verified:
        assert cli._https_run_binding(args, capture) == binding
    else:
        with pytest.raises(ConfigurationError, match="verified open staging run"):
            cli._https_run_binding(args, capture)


def test_capture_policy_matches_the_offline_endpoint_and_covers_its_identity(profile):
    from certweaver.internal_https import _capture_digest, _endpoint_details

    config, root = profile
    name = "reports.services.example"
    args = (name, "192.0.2.10", 443, 120, None)
    _, endpoint = _endpoint_details(config, root, *args)
    baseline = "a" * 64
    digest = capture_digest(
        config, *args, 3, 1, root_ca=root, baseline_leaf_sha256=baseline, max_gap_seconds=2,
    )
    assert digest == _capture_digest(endpoint, 3, 1, baseline, 2)
    assert digest != _capture_digest(endpoint, 3, 1, baseline, 2, legacy=True)
    for field, replacement in (
        ("namespace", "other"), ("certificateName", "other"), ("trustedRootDerSha256", "b" * 64),
    ):
        altered = {**endpoint, field: replacement}
        assert _capture_digest(altered, 3, 1, baseline, 2) != digest


@pytest.mark.parametrize(("fault", "message"), [
    ("wrong-root", "approved DER fingerprint"),
    ("unknown-field", "invalid profile fields"),
    ("other-service", "dedicated workload namespace"),
    ("link-local", "invalid service endpoint"),
    ("too-long", "remaining validity"),
])
def test_capture_digest_validates_full_profile_and_root_offline(
    profile, fault, message, monkeypatch,
):
    config, root = profile
    address, lifetime = "192.0.2.10", 120
    if fault == "wrong-root":
        config["rootDerSHA256"] = "0" * 64
    elif fault == "unknown-field":
        config["unreviewed"] = True
    elif fault == "other-service":
        config["services"][1]["namespace"] = "kube-system"
    elif fault == "link-local":
        address = "169.254.1.2"
    else:
        lifetime = 366 * 86400
    monkeypatch.setattr(ssl, "SSLContext", lambda *_: pytest.fail("unexpected TLS context"))
    monkeypatch.setattr(socket, "create_connection", lambda *_: pytest.fail("unexpected dial"))
    with pytest.raises(ConfigurationError, match=message):
        capture_digest(
            config, "reports.services.example", address, 443, lifetime, None, 3, 1,
            root_ca=root, baseline_leaf_sha256="a" * 64, max_gap_seconds=2,
        )


def test_duration_is_shared_by_the_request_and_approval_policy(profile):
    config, root = profile
    config["services"][0].update(durationSeconds=3661, maxLeafValiditySeconds=3721)
    documents = render_internal_https(config, root)
    policies = [item["spec"]["constraints"] for item in documents
                if item["kind"] == "CertificateRequestPolicy"]
    certificates = [item["spec"] for item in documents if item["kind"] == "Certificate"]
    assert policies[0]["maxDuration"] == certificates[0]["duration"] == "1h1m1s"
    assert "duration" not in certificates[1] and "maxDuration" not in policies[1]
    assert "maxLeafValiditySeconds" not in certificates[0]


@pytest.mark.parametrize("settings", [
    {"durationSeconds": 3600}, {"maxLeafValiditySeconds": 3600},
    {"durationSeconds": True, "maxLeafValiditySeconds": 3600},
    {"durationSeconds": 3599, "maxLeafValiditySeconds": 3600},
    {"durationSeconds": 3601, "maxLeafValiditySeconds": 3600},
    {"durationSeconds": 3600, "maxLeafValiditySeconds": 9_223_372_037},
])
def test_invalid_validity_bounds_fail_before_rendering(profile, settings):
    config, root = profile
    config["services"][0].update(settings)
    with pytest.raises(ConfigurationError, match="requested duration and leaf validity ceiling"):
        render_internal_https(config, root)


def _usage(ca):
    return x509.KeyUsage(
        digital_signature=not ca, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
        encipher_only=False, decipher_only=False,
    )


def _root(*, self_signed=True, can_sign=True):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    identity = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test only root")])
    cert = (
        x509.CertificateBuilder().subject_name(identity).issuer_name(identity)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(_usage(can_sign), critical=True)
        .sign(key if self_signed else ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    return key, cert


@pytest.fixture
def authority(tmp_path):
    key, cert = _root()
    path = tmp_path / "root.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert, path


@pytest.fixture
def profile(authority):
    _, cert, path = authority
    return {
        "directoryURL": "https://step-ca.platform.example/acme/kubernetes/directory",
        "rootDerSHA256": cert.fingerprint(hashes.SHA256()).hex(),
        "issuerName": "step-ca-internal", "ingressClass": "traefik",
        "externalAccountBinding": {"keyID": "fixture-id", "secretName": "eab", "secretKey": "hmac"},
        "services": [
            {"namespace": "reports", "certificateName": "https",
             "tlsSecretName": "service-tls", "dnsName": "reports.services.example"},
            {"namespace": "ledger", "certificateName": "https",
             "tlsSecretName": "service-tls", "dnsName": "ledger.services.example"},
        ],
    }, path


def test_cli_renders_only_exact_names_and_reviewed_policy_bindings(
    profile, tmp_path, capsys, monkeypatch,
):
    def no_tls_context(*args, **kwargs):
        pytest.fail("Offline rendering must validate the supplied CA directly")

    monkeypatch.setattr("certweaver.internal_https.ssl.SSLContext", no_tls_context)
    data, path = profile
    config = tmp_path / "https.json"
    config.write_text(json.dumps(data), encoding="utf-8")
    args = build_parser().parse_args(
        ["internal-https-render", "--profile", str(config), "--root-ca", str(path)]
    )
    assert args.func(args) == 0
    documents = list(yaml.safe_load_all(capsys.readouterr().out))
    issuer, role, binding, *objects = documents
    assert issuer["kind"] == "ClusterIssuer"
    acme = issuer["spec"]["acme"]
    assert acme["server"] == data["directoryURL"]
    assert acme["solvers"][0]["selector"]["dnsNames"] == [
        "ledger.services.example", "reports.services.example",
    ]
    assert acme["externalAccountBinding"]["keySecretRef"] == {"name": "eab", "key": "hmac"}
    assert binding["subjects"] == [
        {"kind": "ServiceAccount", "name": "cert-manager", "namespace": "cert-manager"}
    ]
    assert binding["roleRef"]["name"] == role["metadata"]["name"]
    assert {d["kind"] for d in documents}.isdisjoint({"Secret", "Namespace"})
    for policy, certificate in zip(objects[::2], objects[1::2], strict=True):
        selector = policy["spec"]["selector"]
        assert selector["namespace"]["matchNames"] == [certificate["metadata"]["namespace"]]
        assert selector["issuerRef"] == certificate["spec"]["issuerRef"]
        assert policy["spec"]["allowed"]["dnsNames"]["values"] == certificate["spec"]["dnsNames"]
        assert policy["metadata"]["name"] in role["rules"][0]["resourceNames"]
        assert certificate["spec"]["privateKey"]["rotationPolicy"] == "Always"
        assert not certificate["spec"]["isCA"]


def test_saved_manifest_must_match_reviewed_bytes_and_replayed_profile(profile, tmp_path, capsys):
    data, path = profile
    source = tmp_path / "profile.json"
    source.write_text(json.dumps(data), encoding="utf-8")
    manifest = tmp_path / "manifest.yml"
    argv = ["internal-https-render", "--profile", str(source), "--root-ca", str(path)]
    parser = build_parser()

    def invoke(*args):
        parsed = parser.parse_args([*argv, *map(str, args)])
        return parsed.func(parsed)

    assert invoke("--output", manifest) == 0
    report = json.loads(capsys.readouterr().out)
    raw = manifest.read_bytes()
    assert b"\r\n" not in raw
    assert report == {
        "schema": "certweaver.internal-https-manifest.v1",
        "profileSha256": canonical_digest(data),
        "rootDerSha256": data["rootDerSHA256"],
        "manifestSha256": sha256(raw).hexdigest(),
    }
    pin = report["manifestSha256"]
    assert invoke("--verify-manifest", manifest, "--expected-manifest-sha256", pin) == 0
    assert json.loads(capsys.readouterr().out) == report

    with pytest.raises(ConfigurationError, match="together"):
        invoke("--verify-manifest", manifest)
    with pytest.raises(ConfigurationError, match="Cannot write a new"):
        invoke("--output", manifest)
    assert manifest.read_bytes() == raw
    manifest.write_bytes(raw + b"# changed\n")
    with pytest.raises(ConfigurationError, match="differs from the reviewed profile"):
        invoke("--verify-manifest", manifest, "--expected-manifest-sha256", pin)
    manifest.write_bytes(raw)
    data["services"][0]["dnsName"] = "changed.services.example"
    source.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="differs from the approved SHA-256"):
        invoke("--verify-manifest", manifest, "--expected-manifest-sha256", pin)
    assert not capsys.readouterr().out


@pytest.mark.parametrize(("case", "message"), [
    ("intermediate", "approved self-signed root CA"),
    ("self-issued", "approved self-signed root CA"),
    ("cannot-sign", "root must allow certificate signing"),
])
def test_render_rejects_unsuitable_ca_even_with_approved_fingerprint(profile, case, message):
    data, path = profile
    if case == "intermediate":
        _, certificate = _issue(_root(), "fixture intermediate", ca=True)
    else:
        _, certificate = _root(self_signed=case != "self-issued", can_sign=case != "cannot-sign")
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    data["rootDerSHA256"] = certificate.fingerprint(hashes.SHA256()).hex()
    with pytest.raises(ConfigurationError, match=message):
        render_internal_https(data, path)


def test_probe_rejects_unexpected_trust_anchor_before_connecting(tmp_path, profile, monkeypatch):
    args = _probe_cli(tmp_path, profile, 443, "a" * 64)
    approved = x509.load_pem_x509_certificate(profile[1].read_bytes())
    _, other = _root()
    monkeypatch.setattr(
        ssl.SSLContext, "get_ca_certs",
        lambda *args, **kwargs: [
            approved.public_bytes(serialization.Encoding.DER),
            other.public_bytes(serialization.Encoding.DER),
        ],
    )
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("unexpected dial"))
    with pytest.raises(ConfigurationError, match="trust only the approved root CA"):
        args.func(args)


def test_continuity_replay_uses_reviewed_root_without_loading_a_tls_context(
    tmp_path, profile, monkeypatch,
):
    from certweaver import internal_https

    data, root = profile
    log = tmp_path / "captured.jsonl"
    log.write_bytes(b"previously captured test evidence")
    monkeypatch.setattr(ssl, "SSLContext", lambda *_: pytest.fail("unexpected TLS context"))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("unexpected dial"))

    def replay(raw, details, baseline, replacement, gap, run, capture):
        assert raw == log.read_bytes()
        assert (baseline, replacement, gap, run, capture) == ("a" * 64, "b" * 64, 3, None, None)
        assert details["trustedRootDerSha256"] == data["rootDerSHA256"]
        assert details["dnsName"] == "reports.services.example"
        return {"status": "REPLAYED"}

    monkeypatch.setattr(internal_https, "_review_samples", replay)
    args = {
        "dns_name": "reports.services.example", "address": "127.0.0.1", "port": 443,
        "minimum_remaining_seconds": 60, "baseline_leaf_sha256": "a" * 64,
        "replacement_leaf_sha256": "b" * 64, "max_gap_seconds": 3,
    }
    assert internal_https.verify_internal_https_continuity(data, root, log, **args) == {
        "status": "REPLAYED",
    }
    data["rootDerSHA256"] = "c" * 64
    with pytest.raises(ConfigurationError, match="approved DER fingerprint"):
        internal_https.verify_internal_https_continuity(data, root, log, **args)


@pytest.mark.parametrize("change", [
    "root", "double-root", "leaf-as-root", "http", "wildcard", "namespace",
    "duplicate", "apply-option", "private-eab-value",
])
def test_rejects_unapproved_or_ambiguous_material(profile, authority, change):
    data, path = profile
    if change == "root":
        data["rootDerSHA256"] = "a" * 64
    elif change == "double-root":
        path.write_bytes(path.read_bytes() * 2)
    elif change == "leaf-as-root":
        _, leaf = _issue(authority[:2], "reports.services.example")
        path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        data["rootDerSHA256"] = leaf.fingerprint(hashes.SHA256()).hex()
    elif change == "http":
        data["directoryURL"] = data["directoryURL"].replace("https://", "http://")
    elif change == "wildcard":
        data["services"][0]["dnsName"] = "*.services.example"
    elif change == "namespace":
        data["services"][0]["namespace"] = "kube-system"
    elif change == "duplicate":
        data["services"].append(deepcopy(data["services"][0]))
    elif change == "apply-option":
        data["apply"] = True
    else:
        data["externalAccountBinding"]["hmac"] = "do-not-echo"
    with pytest.raises(ConfigurationError, match="Internal HTTPS") as error:
        render_internal_https(data, path)
    assert "do-not-echo" not in str(error.value)


def _issue(issuer, dns, *, ca=False, key=None, usage=ExtendedKeyUsageOID.SERVER_AUTH):
    signer, parent = issuer
    if key is None:
        key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder().issuer_name(parent.subject)
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns)]))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False,
        )
        .add_extension(_usage(ca), critical=True)
    )
    if not ca:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), False)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([usage]), False,
        )
    return key, builder.sign(signer, hashes.SHA256())


@contextmanager
def _memory_tls_service(contexts, responses, monkeypatch):
    """Connect real OpenSSL peers without passing fixture traffic through the host network."""
    port = 8443
    real_endpoint = https._endpoint

    def endpoint(*args, **kwargs):
        result = real_endpoint(*args, **kwargs)
        _attach_memory_tls(result.context)
        return result

    def respond(index, request, _server):
        assert request.startswith(
            b"GET /health/ready HTTP/1.1\r\nHost: reports.services.example:8443\r\n"
        )
        return responses[index]

    with monkeypatch.context() as patch:
        patch.setattr(socket, "create_connection",
                      _memory_tls_connector(contexts, ("127.0.0.1", port), respond))
        patch.setattr(https, "_endpoint", endpoint)
        yield port


def _attach_memory_tls(context):
    context.wrap_socket = (
        lambda transport, *, server_hostname: transport.wrap(context, server_hostname)
    )


def _memory_tls_connector(contexts, expected_address, respond):
    remaining = iter(enumerate(contexts))

    class Connection:
        def __init__(self, index, server_context):
            self.index, self.server_context = index, server_context

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def settimeout(self, _):
            pass

        @contextmanager
        def wrap(self, context, hostname):
            if self.server_context is None:
                raise ConnectionResetError
            client_in, client_out, server_in, server_out = (ssl.MemoryBIO() for _ in range(4))
            client = context.wrap_bio(client_in, client_out, server_hostname=hostname)
            server = self.server_context.wrap_bio(server_in, server_out, server_side=True)

            def transfer(outbound, inbound):
                if outbound.pending:
                    inbound.write(outbound.read())

            peers = [(client, client_out, server_in), (server, server_out, client_in)]
            waiting = {0, 1}
            for _ in range(16):
                for index, (peer, outbound, inbound) in enumerate(peers):
                    if index in waiting:
                        with suppress(ssl.SSLWantReadError):
                            peer.do_handshake()
                            waiting.remove(index)
                    transfer(outbound, inbound)
                if not waiting:
                    break
            assert not waiting, "TLS fixture handshake did not complete"
            response_index = self.index

            class Peer:
                def __getattr__(self, name):
                    return getattr(client, name)

                def settimeout(self, timeout):
                    self.timeout = timeout

                def sendall(self, request):
                    assert client.write(request) == len(request)
                    transfer(client_out, server_in)
                    response = respond(response_index, server.read(4096), server)
                    self.parts = iter(response if isinstance(response, tuple) else (response,))

                def recv_into(self, buffer, size):
                    try:
                        return client.read(size, buffer)
                    except ssl.SSLWantReadError:
                        part = next(self.parts, None)
                    if isinstance(part, float):
                        Event().wait(min(part, self.timeout))
                        if part >= self.timeout:
                            raise TimeoutError
                        part = next(self.parts, None)
                    if part is None:
                        return 0
                    assert server.write(part) == len(part)
                    transfer(server_out, client_in)
                    return client.read(size, buffer)

            yield Peer()

    def connect(address, *, timeout):
        assert address == expected_address and timeout > 0
        return Connection(*next(remaining))

    return connect


@contextmanager
def _service(tmp_path, leaf, monkeypatch, chain=(), *, attempts=None, responses=None):
    key, cert = leaf
    key_file = tmp_path / "service.key"
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    leaf_file = tmp_path / "fullchain.pem"
    leaf_file.write_bytes(
        b"".join(entry.public_bytes(serialization.Encoding.PEM) for entry in (cert, *chain))
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(leaf_file, key_file)
    contexts = [server]
    for i, attempt in enumerate(attempts or ()):
        if attempt is None:
            contexts.append(None)
            continue
        next_key, next_cert = attempt
        key_file = tmp_path / f"service-{i}.key"
        key_file.write_bytes(next_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        leaf_file = tmp_path / f"service-{i}.pem"
        leaf_file.write_bytes(b"".join(
            entry.public_bytes(serialization.Encoding.PEM) for entry in (next_cert, *chain)
        ))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(leaf_file, key_file)
        contexts.append(context)
    requested_names = []
    for context in contexts:
        if context is not None:
            context.set_servername_callback(lambda _, name, __: requested_names.append(name))
    if sys.platform == "win32":
        with _memory_tls_service(contexts, responses, monkeypatch) as port:
            yield port, requested_names
        return
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)

        def handshake():
            for index, context in enumerate(contexts):
                with suppress(OSError), listener.accept()[0] as client:
                    if context is not None:
                        client.settimeout(3)
                        with context.wrap_socket(client, server_side=True) as connection:
                            if responses:
                                with connection.makefile("rb") as request:
                                    assert request.readline() == b"GET /health/ready HTTP/1.1\r\n"
                                    host = f"reports.services.example:{listener.getsockname()[1]}"
                                    assert request.readline().strip() == f"Host: {host}".encode()
                                    while request.readline() not in (b"\r\n", b""):
                                        pass
                                response = responses[index]
                                parts = response if isinstance(response, tuple) else (response,)
                                for part in parts:
                                    if isinstance(part, float):
                                        Event().wait(part)
                                    else:
                                        connection.sendall(part)

        with ThreadPoolExecutor(max_workers=1) as executor:
            result = executor.submit(handshake)
            yield listener.getsockname()[1], requested_names
            result.result(timeout=5)


def _probe_cli(tmp_path, profile, service_port, expected, minimum=120):
    data, root = profile
    config = tmp_path / "probe.json"
    config.write_text(json.dumps(data), encoding="utf-8")
    return build_parser().parse_args([
        "internal-https-probe", "--profile", str(config), "--root-ca", str(root),
        "--name", "reports.services.example", "--address", "127.0.0.1",
        "--port", str(service_port), "--leaf-sha256", expected,
        "--minimum-remaining-seconds", str(minimum),
    ])


@pytest.mark.parametrize(("scenario", "error"), [
    ("adopted", None),
    ("old-leaf", "differs from the expected issuance"),
    ("short-lifetime", "below the validity margin"),
    ("wrong-identity", "TLS chain, identity or validity verification failed"),
    ("missing-intermediate", "TLS chain, identity or validity verification failed"),
    ("foreign-ca", "TLS chain, identity or validity verification failed"),
    ("wildcard", "lacks the exact approved DNS SAN"),
])
def test_probe_checks_actual_tls_chain_san_and_generation(
    tmp_path, profile, authority, scenario, error, capsys, monkeypatch, clean_tls_runtime,
):
    parent = _root() if scenario == "foreign-ca" else authority[:2]
    intermediate = _issue(parent, "fixture intermediate", ca=True)
    valid_name = profile[0]["services"][0]["dnsName"]
    dns = {"wrong-identity": "different.example", "wildcard": "*.services.example"}.get(
        scenario, valid_name,
    )
    leaf = _issue(intermediate, dns)
    expected = _issue(intermediate, valid_name) if scenario == "old-leaf" else leaf
    fingerprint = expected[1].fingerprint(hashes.SHA256()).hex()
    chain = () if scenario == "missing-intermediate" else (intermediate[1],)
    with _service(tmp_path, leaf, monkeypatch, chain) as (port, sni):
        minimum = 10000 if scenario == "short-lifetime" else 120
        args = _probe_cli(tmp_path, profile, port, fingerprint, minimum)
        if error:
            with pytest.raises(ConfigurationError, match=error):
                args.func(args)
        else:
            assert args.func(args) == 0
    assert sni == [valid_name]
    output = capsys.readouterr().out
    if error:
        assert not output
    else:
        observation = json.loads(output)
        assert observation["namespace"] == "reports"
        assert observation["certificateName"] == "https"
        assert observation["leafDerSha256"] == fingerprint
        assert observation["publicKeySpkiSha256"] == _spki_sha256(leaf[1])
        assert observation["previousPublicKeySpkiSha256"] is None
        assert observation["trustedRootDerSha256"] == profile[0]["rootDerSHA256"]
        assert observation["tlsVersion"] in {"TLSv1.2", "TLSv1.3"}
        assert observation["remainingSeconds"] > 120
        expected_chain = [fingerprint, intermediate[1].fingerprint(hashes.SHA256()).hex(),
                          profile[0]["rootDerSHA256"]]
        if hasattr(ssl.SSLSocket, "get_verified_chain"):
            assert observation["verifiedChainDerSha256"] == expected_chain
        else:
            assert observation["verifiedChainDerSha256"] is None


@pytest.mark.parametrize(("field", "value", "error"), [
    ("name", "other.services.example", "match a service"),
    ("address", "reports.services.example", "endpoint IPv4 address"),
    ("address", "224.0.0.1", "invalid service endpoint"),
    ("port", 0, "invalid service endpoint"),
    ("leaf_sha256", "bad", "expected issued leaf"),
    ("previous_key_sha256", "bad", "previous served key"),
    ("minimum_remaining_seconds", 0, "minimum remaining validity"),
])
def test_probe_refuses_unapproved_inputs_before_connecting(
    tmp_path, profile, monkeypatch, field, value, error,
):
    args = _probe_cli(tmp_path, profile, 443, "a" * 64)
    setattr(args, field, value)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("unexpected dial"))
    with pytest.raises(ConfigurationError, match=error):
        args.func(args)


def test_probe_sanitizes_connection_failure(
    tmp_path, profile, monkeypatch, capsys, clean_tls_runtime,
):
    args = _probe_cli(tmp_path, profile, 443, "a" * 64)

    def unavailable(*_args, **_kwargs):
        raise OSError("fixture detail")

    monkeypatch.setattr(socket, "create_connection", unavailable)
    with pytest.raises(ConfigurationError, match="could not obtain a verified TLS") as error:
        args.func(args)
    assert "fixture detail" not in str(error.value)
    assert not capsys.readouterr().out


def _spki_sha256(certificate):
    return sha256(certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
    )).hexdigest()


@pytest.mark.parametrize("rotate", [True, False])
def test_probe_distinguishes_new_certificate_from_new_key(
    tmp_path, profile, authority, rotate, capsys, monkeypatch, clean_tls_runtime,
):
    name = profile[0]["services"][0]["dnsName"]
    baseline = _issue(authority[:2], name)
    with _service(tmp_path, baseline, monkeypatch) as (port, _):
        args = _probe_cli(tmp_path, profile, port, baseline[1].fingerprint(hashes.SHA256()).hex())
        assert args.func(args) == 0
    earlier = json.loads(capsys.readouterr().out)
    renewed = _issue(authority[:2], name, key=None if rotate else baseline[0])
    replacement_fingerprint = renewed[1].fingerprint(hashes.SHA256()).hex()
    assert replacement_fingerprint != earlier["leafDerSha256"]
    with _service(tmp_path, renewed, monkeypatch) as (port, _):
        args = _probe_cli(tmp_path, profile, port, replacement_fingerprint)
        args.previous_key_sha256 = earlier["publicKeySpkiSha256"]
        if not rotate:
            with pytest.raises(ConfigurationError, match="still uses the previous public key"):
                args.func(args)
            assert not capsys.readouterr().out
            return
        assert args.func(args) == 0
    current = json.loads(capsys.readouterr().out)
    assert current["publicKeySpkiSha256"] == _spki_sha256(renewed[1])
    assert current["previousPublicKeySpkiSha256"] == earlier["publicKeySpkiSha256"]
    assert current["publicKeySpkiSha256"] != current["previousPublicKeySpkiSha256"]


@pytest.mark.parametrize(("scenario", "failure"), [
    ("adopted", None),
    ("connection-dropped", "FAILED_TLS_SAMPLES"),
    ("unrelated-leaf", "UNEXPECTED_CERTIFICATE_IDENTITY"),
    ("reused-key", "KEY_OR_SERIAL_DID_NOT_ROTATE"),
    ("pending-adoption", "BASELINE_OR_STABLE_REPLACEMENT_MISSING"),
    ("missed-cadence", "SAMPLING_GAP_EXCEEDED"),
    ("slow-last-connection", "SAMPLING_GAP_EXCEEDED"),
    ("incomplete", "inconsistent continuity sample sequence"),
    ("mixed-endpoint", "inconsistent continuity sample sequence"),
    ("duplicate-field", "invalid continuity log"),
    ("run-bound", None),
    ("run-window-crossed", "SAMPLES_OUTSIDE_RUN_WINDOW"),
    ("changed-authorization", "inconsistent continuity sample"),
    ("changed-cadence", "CAPTURE_NOT_BOUND_TO_RUN_PLAN"),
    ("changed-gap", "CAPTURE_NOT_BOUND_TO_RUN_PLAN"),
    ("changed-baseline", "CAPTURE_NOT_BOUND_TO_RUN_PLAN"),
    ("changed-expiry", "invalid TLS observation"),
])
def test_capture_and_review_a_sampled_rotation(
    tmp_path, profile, authority, scenario, failure, monkeypatch, capsys, clean_tls_runtime,
):
    baseline = _issue(authority[:2], "reports.services.example")
    next_key = baseline[0] if scenario == "reused-key" else None
    replacement = _issue(authority[:2], "reports.services.example", key=next_key)
    intermediate = {
        "connection-dropped": None,
        "unrelated-leaf": _issue(authority[:2], "reports.services.example"),
        "pending-adoption": baseline,
    }.get(scenario, replacement)
    with _service(
        tmp_path, baseline, monkeypatch, attempts=[intermediate, replacement, replacement],
    ) as (port, _):
        data, root = profile
        config = tmp_path / "profile.json"
        config.write_text(json.dumps(data), encoding="utf-8")
        endpoint = [
            "--profile", str(config), "--root-ca", str(root), "--name", "reports.services.example",
            "--address", "127.0.0.1", "--port", str(port), "--minimum-remaining-seconds", "120",
        ]
        parser = build_parser()
        run_args = []
        if scenario in {
            "run-bound", "run-window-crossed", "changed-authorization", "changed-cadence",
            "changed-gap", "changed-baseline",
        }:
            moment = datetime.now(UTC)
            baseline_digest = baseline[1].fingerprint(hashes.SHA256()).hex()
            digest = capture_digest(data, "reports.services.example", "127.0.0.1", port,
                                    120, None, 4, 1, root_ca=root,
                                    baseline_leaf_sha256=baseline_digest,
                                    max_gap_seconds=2)
            run = {
                "runId": "renewal", "procedureRef": "controlled:procedure",
                "operatorRef": "actor:operator",
                "expectedOutcome": f"Expected rotation\nhttpsCaptureSha256={digest}",
                "subjectBindingSha256": "a" * 64,
                "windowStart": (moment - timedelta(minutes=1)).isoformat(),
                "windowEnd": (moment + timedelta(minutes=5)).isoformat(),
            }
            plan = tmp_path / "run-plan.json"
            plan.write_text(json.dumps(run), encoding="utf-8")
            run_args = ["--run-plan", str(plan)]
            expected_binding = cli.run_plan_binding(run)
            monkeypatch.setattr(cli, "_https_run_binding", lambda *_: expected_binding)
        watch = parser.parse_args([
            "internal-https-watch", *endpoint, "--samples", "4", "--interval-seconds", "1",
            *run_args,
            *(["--baseline-leaf-sha256", baseline_digest, "--max-gap-seconds", "2"]
              if run_args else []),
        ])
        with monkeypatch.context() as clock:
            offset = 0
            real_clock = time.monotonic

            def advance(seconds):
                nonlocal offset
                offset += seconds + (4 if scenario == "missed-cadence" else 0)

            clock.setattr("certweaver.internal_https.time.monotonic", lambda: real_clock() + offset)
            clock.setattr("certweaver.internal_https.time.sleep", advance)
            assert watch.func(watch) == (2 if scenario == "connection-dropped" else 0)
    captured = capsys.readouterr().out
    lines = captured.splitlines(keepends=True)
    assert [json.loads(line)["sequence"] for line in lines] == [1, 2, 3, 4]
    if scenario == "pending-adoption":
        # Review an authentic full sequence whose newest leaf does not match the issuance record.
        replacement = _issue(authority[:2], "reports.services.example")
    if scenario == "incomplete":
        lines.pop()
    if scenario == "mixed-endpoint":
        record = json.loads(lines[1])
        record["endpoint"]["address"] = "127.0.0.2"
        lines[1] = json.dumps(record) + "\n"
    if scenario == "slow-last-connection":
        record = json.loads(lines[-1])
        record["endElapsedMs"] = record["startElapsedMs"] + 1700
        lines[-1] = json.dumps(record) + "\n"
    if scenario == "duplicate-field":
        lines[1] = '{"sequence": 2,' + lines[1][1:]
    if scenario == "changed-authorization":
        run["expectedOutcome"] = "Different plan"
        plan.write_text(json.dumps(run), encoding="utf-8")
    if scenario == "changed-cadence":
        lines = [json.dumps({**json.loads(line), "intervalSeconds": 2}) + "\n" for line in lines]
    if scenario == "run-window-crossed":
        record = json.loads(lines[-1])
        record["finishedAt"] = (datetime.fromisoformat(run["windowEnd"]) + timedelta(seconds=1)
                                ).isoformat()
        lines[-1] = json.dumps(record) + "\n"
    if scenario == "changed-expiry":
        record = json.loads(lines[-1])
        record["observation"]["remainingSeconds"] += 3600
        lines[-1] = json.dumps(record) + "\n"
    records = tmp_path / "samples.jsonl"
    records.write_bytes("".join(lines).encode())
    review = parser.parse_args([
        "internal-https-verify-continuity", *endpoint, "--records", str(records),
        "--baseline-leaf-sha256", ("f" * 64 if scenario == "changed-baseline"
                                    else baseline[1].fingerprint(hashes.SHA256()).hex()),
        "--replacement-leaf-sha256", replacement[1].fingerprint(hashes.SHA256()).hex(),
        "--max-gap-seconds", "3" if scenario == "changed-gap" else "2",
        *run_args,
    ])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("unexpected dial"))
    if scenario in {
        "incomplete", "mixed-endpoint", "duplicate-field", "changed-authorization",
        "changed-expiry",
    }:
        with pytest.raises(ConfigurationError, match=failure):
            review.func(review)
        return
    assert review.func(review) == (2 if failure else 0)
    result = json.loads(capsys.readouterr().out)
    assert result["logSha256"] == sha256(records.read_bytes()).hexdigest()
    assert result["sampleCount"] == 4
    assert (failure in result["failures"]) if failure else not result["failures"]
    if scenario == "connection-dropped":
        assert result["failedSampleSequences"] == [2]
    if scenario == "adopted":
        assert result["status"] == "SAMPLED_CONTINUITY_VERIFIED"
        assert result["firstReplacementSequence"] == 2
        assert result["lastBaselineSequence"] == 1
    if scenario == "run-bound":
        assert result["run"] == expected_binding
        assert result["approvedCaptureSha256"] == digest
        assert result["initialObservation"]["leafDerSha256"] == baseline_digest
        assert result["firstReplacementObservation"]["publicKeySpkiSha256"] == _spki_sha256(
            replacement[1],
        )
        evidence = tmp_path / "cutover-evidence.json"
        review.evidence_output = evidence
        assert review.func(review) == 0
        exported = json.loads(capsys.readouterr().out)
        original = evidence.read_bytes()
        assert exported["evidenceSha256"] == sha256(original).hexdigest()
        artifact = json.loads(original)
        assert base64.b64decode(artifact["samplesBase64"], validate=True) == records.read_bytes()
        with pytest.raises(ConfigurationError, match="cannot write a new"):
            review.func(review)
        assert evidence.read_bytes() == original
        review.evidence_output = None
        review.evidence_input = evidence
        review.records = None
        with pytest.raises(ConfigurationError, match="controlled evidence SHA-256"):
            review.func(review)
        review.expected_evidence_sha256 = exported["evidenceSha256"]
        assert review.func(review) == 0
        assert json.loads(capsys.readouterr().out) == exported
        review.run_plan = None
        with pytest.raises(ConfigurationError, match="requires the exact run plan"):
            review.func(review)
        review.run_plan = plan
        review.max_gap_seconds += 1
        with pytest.raises(ConfigurationError, match="does not match the replayed"):
            review.func(review)
        review.max_gap_seconds -= 1
        artifact["samplesBase64"] = base64.b64encode(records.read_bytes() + b" ").decode("ascii")
        evidence.write_text(json.dumps(artifact), encoding="utf-8")
        with pytest.raises(ConfigurationError, match="evidence SHA-256 does not match"):
            review.func(review)
        review.expected_evidence_sha256 = sha256(evidence.read_bytes()).hexdigest()
        with pytest.raises(ConfigurationError, match="invalid continuity log|does not match"):
            review.func(review)
        artifact = json.loads(original)
        artifact["report"]["logSha256"] = "a" * 64
        evidence.write_text(json.dumps(artifact), encoding="utf-8")
        review.expected_evidence_sha256 = sha256(evidence.read_bytes()).hexdigest()
        with pytest.raises(ConfigurationError, match="does not match the replayed"):
            review.func(review)
    if scenario == "run-window-crossed":
        assert result["outOfWindowSampleSequences"] == [4]
        review.evidence_output = tmp_path / "failed-cutover.json"
        assert review.func(review) == 2
        exported = json.loads(capsys.readouterr().out)
        review.evidence_input, review.evidence_output = review.evidence_output, None
        review.records = None
        review.expected_evidence_sha256 = exported["evidenceSha256"]
        assert review.func(review) == 2
        assert json.loads(capsys.readouterr().out) == exported


@pytest.mark.parametrize("bad_response", [
    None,
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\n\r\nerror",
    b"HTTP/1.1 302 Found\r\nLocation: https://other.example/\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbad",
    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok",
    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n",
    "slow",
])
def test_application_check_measures_http_on_the_observed_tls_connection(
    tmp_path, profile, authority, bad_response, monkeypatch, capsys, clean_tls_runtime,
):
    baseline = _issue(authority[:2], "reports.services.example")
    replacement = _issue(authority[:2], "reports.services.example")
    success = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok!"
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nok!\r\n0\r\n\r\n"
    slow = (b"HTTP/1.1 200 OK\r\n", 0.18, b"Content-Length: 3\r\n", 0.18, b"\r\nok!")
    reply = slow if bad_response == "slow" else bad_response
    with _service(
        tmp_path, baseline, monkeypatch, attempts=[replacement, replacement, replacement],
        responses=[success, success if reply is None else reply, chunked, success],
    ) as (port, sni):
        data, root = profile
        config = tmp_path / "profile.json"
        config.write_text(json.dumps(data), encoding="utf-8")
        endpoint = [
            "--profile", str(config), "--root-ca", str(root), "--name", "reports.services.example",
            "--address", "127.0.0.1", "--port", str(port), "--minimum-remaining-seconds", "120",
            "--http-path", "/health/ready", "--http-status", "200",
            "--http-body-sha256", sha256(b"ok!").hexdigest(), "--http-timeout-ms", "250",
        ]
        parser = build_parser()
        watch = parser.parse_args([
            "internal-https-watch", *endpoint, "--samples", "4", "--interval-seconds", "1",
        ])
        monkeypatch.setattr(time, "sleep", lambda _: None)
        assert watch.func(watch) == (2 if bad_response is not None else 0)
    assert sni == ["reports.services.example"] * 4
    raw = capsys.readouterr().out
    samples = [json.loads(line) for line in raw.splitlines()]
    assert all(sample["status"] == "TLS_VERIFIED" for sample in samples)
    assert samples[1]["httpPassed"] == (bad_response is None)
    assert "https://other.example/" not in raw
    assert "error" not in raw
    records = tmp_path / "observations.jsonl"
    records.write_text(raw, encoding="utf-8")
    review = parser.parse_args([
        "internal-https-verify-continuity", *endpoint, "--records", str(records),
        "--baseline-leaf-sha256", baseline[1].fingerprint(hashes.SHA256()).hex(),
        "--replacement-leaf-sha256", replacement[1].fingerprint(hashes.SHA256()).hex(),
        "--max-gap-seconds", "2",
    ])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("unexpected dial"))
    assert review.func(review) == (2 if bad_response is not None else 0)
    report = json.loads(capsys.readouterr().out)
    assert report["httpFailedSampleSequences"] == ([2] if bad_response is not None else [])
    assert report["failures"] == (["FAILED_HTTP_SAMPLES"] if bad_response is not None else [])
    if bad_response is None:
        review.http_path = "/health/other"
        with pytest.raises(ConfigurationError, match="inconsistent continuity sample"):
            review.func(review)


def test_http_deadline_and_path_validation():
    from certweaver.http_input import BoundedHttpInput
    from certweaver.internal_https import http_sample_policy

    with pytest.raises(ConfigurationError, match="HTTP sampling requires"):
        http_sample_policy("//other.example/health", 200, sha256(b"ok!").hexdigest(), 500)
    with pytest.raises(ConfigurationError, match="HTTP sampling requires"):
        http_sample_policy("/health", 200, None, 500)
    data = BoundedHttpInput(None, time.monotonic() - 1, 1024)
    with pytest.raises(TimeoutError):
        data.readinto(bytearray(4))


def test_capture_refuses_a_schedule_that_cannot_finish_before_close(
    profile, monkeypatch, clean_tls_runtime,
):
    data, root = profile
    moment = datetime.now(UTC)
    run = {
        "windowStart": (moment - timedelta(minutes=1)).isoformat(),
        "windowEnd": (moment + timedelta(seconds=1)).isoformat(),
    }
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("unexpected dial"))
    with pytest.raises(ConfigurationError, match="sampling schedule does not fit"):
        list(watch_internal_https(
            data, root, dns_name="reports.services.example", address="127.0.0.1", port=443,
            minimum_remaining_seconds=120, samples=3, interval_seconds=1, run=run,
        ))


def test_run_bound_watch_preserves_wrong_baseline_and_stops(
    tmp_path, profile, authority, monkeypatch, clean_tls_runtime,
):
    data, root = profile
    moment = datetime.now(UTC)
    run = {
        "windowStart": (moment - timedelta(minutes=1)).isoformat(),
        "windowEnd": (moment + timedelta(minutes=1)).isoformat(),
    }
    leaf = _issue(authority[:2], "reports.services.example")
    with _service(tmp_path, leaf, monkeypatch) as (port, requested):
        records = watch_internal_https(
            data, root, dns_name="reports.services.example", address="127.0.0.1", port=port,
            minimum_remaining_seconds=120, samples=3, interval_seconds=1, run=run,
            baseline_leaf_sha256="0" * 64,
        )
        assert next(records)["observation"]["leafDerSha256"] == leaf[1].fingerprint(
            hashes.SHA256(),
        ).hex()
        monkeypatch.setattr(socket, "create_connection",
                            lambda *a, **k: pytest.fail("unexpected second dial"))
        with pytest.raises(ConfigurationError, match="did not present the approved baseline"):
            next(records)
    assert requested == ["reports.services.example"]
