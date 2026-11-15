"""Regression coverage for review-bound HAProxy readiness activation."""

from __future__ import annotations

import io
import json
import runpy
import ssl
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha1, sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from test_internal_https import _issue, _root

from certweaver.config import load_config, validate_config
from certweaver.registry import project_root
from certweaver.render import inventory_from_config

ROOT = project_root()


@pytest.fixture
def profile():
    cfg = load_config(ROOT / "config/certweaver.example.yml")
    readiness = {
        "serverName": "kubernetes.internal",
        "serverCaSHA256": "a" * 64,
        "clientCaSHA256": "b" * 64,
        "clientPEMSHA256": {
            node["name"]: f"{i:064x}"
            for i, node in enumerate(cfg["spec"]["platform"]["nodes"], 1)
        },
    }
    cfg["spec"]["platform"]["loadBalancer"]["apiReadiness"] = readiness
    return cfg, readiness


def test_inventory_binds_each_proxy_to_only_its_client_certificate(profile):
    cfg, readiness = profile
    validate_config(cfg).require_ok()
    all_hosts = inventory_from_config(cfg)["all"]
    assert all_hosts["vars"]["certweaver_haproxy_api_readiness"] == {
        key: readiness[key] for key in ("serverName", "serverCaSHA256", "clientCaSHA256")
    }
    for name, host in all_hosts["children"]["cluster_servers"]["hosts"].items():
        assert host["certweaver_haproxy_readiness_client_sha256"] == (
            readiness["clientPEMSHA256"][name]
        )
    assert "PRIVATE KEY" not in json.dumps(all_hosts)


@pytest.mark.parametrize("fault", ["missing", "duplicate", "extra", "external", "name"])
def test_rejects_unbound_readiness_policy(profile, fault):
    cfg, readiness = profile
    pins = readiness["clientPEMSHA256"]
    match = "distinct client PEM pins"
    if fault == "missing":
        pins.pop(next(iter(pins)))
    elif fault == "duplicate":
        pins[next(iter(pins))] = list(pins.values())[-1]
    elif fault == "extra":
        pins["unreviewed"] = "c" * 64
    elif fault == "external":
        cfg["spec"]["platform"]["loadBalancer"]["enabled"] = False
        match = "managed co-located RKE2 HAProxy"
    else:
        readiness["serverName"] = "unsafe..invalid"
        match = "literal DNS SAN"
    assert any(match in issue for issue in validate_config(cfg).errors)


def test_block_checks_credentials_before_mutation_and_only_marks_successful_reload():
    play = yaml.safe_load((ROOT / "playbooks/rke2-ha.yml").read_text())[0]
    snapshots, inputs = play["pre_tasks"]
    assert snapshots["ansible.builtin.include_role"]["name"] == "snapshot_config"
    assert inputs["ansible.builtin.include_role"] == {
        "name": "haproxy_keepalived", "tasks_from": "readiness.yml", "apply": {"tags": ["always"]},
    }
    assert play["hosts"] == "cluster_servers" and play["any_errors_fatal"]
    reload_tasks = yaml.safe_load(
        (ROOT / "roles/haproxy_keepalived/tasks/readiness-reload.yml").read_text()
    )
    reload, recheck, receipt = reload_tasks[-1]["block"]
    assert reload["ansible.builtin.systemd"]["state"] == "reloaded"
    assert recheck["ansible.builtin.command"]["argv"][-2:] == [
        "rendered-config", "{{ certweaver_haproxy_configuration_sha256 }}",
    ]
    assert receipt["ansible.builtin.copy"]["dest"].endswith("/applied")
    assert receipt["ansible.builtin.copy"]["content"] == (
        "{{ certweaver_haproxy_configuration_sha256 }}"
    )
    assert "rescue" not in reload_tasks[-1]


def test_private_input_errors_return_no_material(tmp_path, monkeypatch, capsys):
    validator = runpy.run_path(
        str(ROOT / "roles/haproxy_keepalived/files/verify-readiness.py")
    )
    monkeypatch.setitem(validator["main"].__globals__, "ROOT", Path(tmp_path / "absent"))
    assert validator["main"](["proxy", "a" * 64, "b" * 64, "c" * 64]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "Cannot validate readiness inputs\n"


@pytest.mark.parametrize(("san", "reply", "error"), [
    ("api.example.net", b"200 OK\r\nContent-Length: 2\r\n\r\nok", None),
    ("api.example.net", b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", None),
    ("*.example.net", b"200 OK\r\nContent-Length: 2\r\n\r\nok", "exact approved DNS SAN"),
    (None, b"200 OK\r\nContent-Length: 2\r\n\r\nok", "exact approved DNS SAN"),
    ("api.example.net", b"503 Unavailable\r\nContent-Length: 2\r\n\r\nok", "HTTP 200"),
    ("api.example.net", b"200 OK\r\nContent-Length: 3\r\n\r\nok!", "HTTP 200"),
    ("api.example.net", b"200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok", "HTTP 200"),
    ("api.example.net", b"200 OK\r\nContent-Length: 2\r\n\r\no", "HTTP 200"),
])
def test_activation_checks_exact_backend_identity_and_readiness(san, reply, error):
    validator = runpy.run_path(str(ROOT / "roles/haproxy_keepalived/files/verify-readiness.py"))
    sent = []

    class Connection:
        def getpeercert(self):
            return {"subjectAltName": [("DNS", san)]} if san else {}

        def sendall(self, request):
            sent.append(request)

        def makefile(self, mode):
            assert mode == "rb"
            return io.BytesIO(b"HTTP/1.1 " + reply)

    if error:
        with pytest.raises(ValueError, match=error):
            validator["require_ready_response"](Connection(), "api.example.net")
    else:
        validator["require_ready_response"](Connection(), "api.example.net")
    assert sent == ([] if san != "api.example.net" else [
        b"GET /readyz HTTP/1.1\r\nHost: api.example.net\r\nConnection: close\r\n\r\n",
    ])


def test_readiness_activation_uses_pinned_probe_on_each_backend():
    play, activation = yaml.safe_load((ROOT / "playbooks/rke2-api-readiness.yml").read_text())
    task = play["tasks"][-1]
    argv = task["ansible.builtin.command"]["argv"]
    assert "verify-readiness.py" in argv[2]
    assert argv[3:] == [
        "probe",
        "{{ certweaver_haproxy_api_readiness.serverCaSHA256 }}",
        "{{ certweaver_haproxy_readiness_client_sha256 }}",
        "{{ hostvars[item].ansible_host }}",
        "{{ certweaver_haproxy_api_readiness.serverName }}",
    ]
    assert play["hosts"] == "cluster_servers"
    assert task["loop"] == "{{ groups['cluster_servers'] }}"
    assert task["when"] == "not ansible_check_mode"
    health, capture, record, sampler = activation["tasks"][-4:]
    assert sampler["ansible.builtin.copy"]["dest"].endswith(
        "/sbin/capture-certweaver-api-backends"
    )
    assert sampler["when"] == "not ansible_check_mode"
    assert health["ansible.builtin.import_role"]["tasks_from"] == "rke2-proxy-pool.yml"
    assert capture["ansible.builtin.command"]["argv"][-2:] == [
        "applied-config", "{{ certweaver_haproxy_configuration_sha256 }}",
    ]
    assert set(record["ansible.builtin.debug"]["msg"]) == {
        "proxy", "configurationSha256", "backendPool",
    }


@pytest.mark.parametrize(
    "case", ["exact", "drifted-config", "drifted-marker", "legacy-marker", "invalid-pin"],
)
def test_activation_fingerprints_the_applied_configuration(monkeypatch, capsys, case):
    validator = runpy.run_path(str(ROOT / "roles/haproxy_keepalived/files/verify-readiness.py"))
    globals_ = validator["applied_configuration"].__globals__
    config = b"test fixture configuration"
    expected = sha256(config).hexdigest()
    markers = {
        "drifted-marker": b"b" * 64,
        "legacy-marker": sha1(config, usedforsecurity=False).hexdigest().encode("ascii"),
    }
    reads = []

    def read(path, *, modes, limit):
        reads.append((path.name, modes, limit))
        if path.name == "applied":
            return markers.get(case, expected.encode("ascii"))
        return config + b"changed" if case == "drifted-config" else config

    monkeypatch.setitem(globals_, "read_private", read)
    pin = "invalid" if case == "invalid-pin" else expected
    assert validator["main"](["applied-config", pin]) == (0 if case == "exact" else 2)
    expected_reads = [] if case == "invalid-pin" else [("haproxy.cfg", {0o640}, 131072)]
    if case not in {"invalid-pin", "drifted-config"}:
        expected_reads.append(("applied", {0o600}, 64))
    assert reads == expected_reads
    captured = capsys.readouterr()
    assert captured.out == (expected + "\n" if case == "exact" else "")
    assert bool(captured.err) is (case != "exact")


def test_readiness_probe_rejects_replaced_pem_before_connecting(monkeypatch, capsys):
    validator = runpy.run_path(str(ROOT / "roles/haproxy_keepalived/files/verify-readiness.py"))
    globals_ = validator["probe_backend"].__globals__
    ca_pin, client_pin = "a" * 64, "b" * 64
    checked = []

    def read(_, pin, suffix):
        checked.append((pin, suffix))
        if pin == client_pin:
            raise ValueError("Readiness file fingerprint differs from the reviewed bytes")
        return b"fixture CA"

    monkeypatch.setitem(globals_, "read", read)
    monkeypatch.setattr(
        globals_["socket"], "create_connection", lambda *a, **k: pytest.fail("unexpected dial"),
    )
    assert validator["main"](["probe", ca_pin, client_pin, "192.0.2.5", "api.example.net"]) == 2
    assert checked == [(ca_pin, ".ca.pem"), (client_pin, ".client.pem")]
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Cannot verify the authenticated API readiness response\n"


@pytest.mark.parametrize("case", ["ready", "wildcard", "foreign-server", "untrusted-client", "503"])
def test_activation_probe_checks_real_mutual_tls_and_http(tmp_path, monkeypatch, capsys, case):
    original_context = ssl.SSLContext
    if original_context(ssl.PROTOCOL_TLS_CLIENT).cert_store_stats()["x509"]:
        pytest.skip("the test runtime preloads a CA into new TLS contexts")
    validator = runpy.run_path(str(ROOT / "roles/haproxy_keepalived/files/verify-readiness.py"))
    globals_ = validator["probe_backend"].__globals__
    name = "api.example.net"
    serving_ca = _root()
    client_ca = _root()
    server_name = "*.example.net" if case == "wildcard" else name
    key, cert = _issue(_root() if case == "foreign-server" else serving_ca, server_name)

    def pem(certificate):
        return certificate.public_bytes(serialization.Encoding.PEM)

    def private(key):
        return key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    # Issue a separate client-only leaf.
    issuer_key, issuer = _root() if case == "untrusted-client" else client_ca
    client_key = ec.generate_private_key(ec.SECP256R1())
    moment = datetime.now(UTC)
    client_name = "certweaver-haproxy-readyz-proxy-one"
    client_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, client_name)]))
        .issuer_name(issuer.subject).public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(moment - timedelta(minutes=1))
        .not_valid_after(moment + timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False,
        )
        .sign(issuer_key, hashes.SHA256())
    )
    server_pem = tmp_path / "server.pem"
    server_pem.write_bytes(pem(cert) + private(key))
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(server_pem)
    server_tls.load_verify_locations(cadata=pem(client_ca[1]).decode("ascii"))
    server_tls.verify_mode = ssl.CERT_REQUIRED
    source_ca = pem(serving_ca[1])
    client_identity = pem(client_cert) + private(client_key)
    ca_pin, client_pin = (sha256(raw).hexdigest() for raw in (source_ca, client_identity))
    mixed = {
        (ca_pin, ".ca.pem"): source_ca,
        (client_pin, ".client.pem"): client_identity,
    }
    monkeypatch.setitem(globals_, "read", lambda _, pin, suffix: mixed[pin, suffix])
    requests = []
    identity = []

    class Transport:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    class Context:
        def __init__(self, protocol):
            object.__setattr__(self, "tls", original_context(protocol))

        def __getattr__(self, attr):
            return getattr(self.tls, attr)

        def __setattr__(self, attr, value):
            setattr(self.tls, attr, value)

        @contextmanager
        def wrap_socket(self, transport, *, server_hostname):
            assert isinstance(transport, Transport)
            incoming, outgoing, server_in, server_out = (ssl.MemoryBIO() for _ in range(4))
            client = self.tls.wrap_bio(incoming, outgoing, server_hostname=server_hostname)
            server = server_tls.wrap_bio(server_in, server_out, server_side=True)
            peers = ((client, outgoing, server_in), (server, server_out, incoming))
            complete = [False, False]
            for _ in range(16):
                for i, (side, outbound, inbound) in enumerate(peers):
                    if not complete[i]:
                        try:
                            side.do_handshake()
                        except ssl.SSLWantReadError:
                            pass
                        else:
                            complete[i] = True
                    if outbound.pending:
                        inbound.write(outbound.read())
                if all(complete):
                    break
            else:
                pytest.fail("mutual TLS handshake did not complete")
            identity.append(server.getpeercert()["subject"])

            class Peer:
                def getpeercert(self):
                    return client.getpeercert()

                def sendall(self, request):
                    client.write(request)
                    server_in.write(outgoing.read())
                    requests.append(server.read(4096))
                    status = b"503 Unavailable" if case == "503" else b"200 OK"
                    server.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: 2\r\n\r\nok")
                    incoming.write(server_out.read())

                def makefile(self, mode):
                    assert mode == "rb"
                    return io.BytesIO(client.read(4096))

            yield Peer()

    monkeypatch.setitem(globals_, "ssl", SimpleNamespace(
        SSLContext=Context,
        PROTOCOL_TLS_CLIENT=ssl.PROTOCOL_TLS_CLIENT,
        TLSVersion=ssl.TLSVersion,
    ))

    def connect(address, timeout):
        assert (address, timeout) == (("192.0.2.5", 6443), 4)
        return Transport()

    monkeypatch.setattr(globals_["socket"], "create_connection", connect)
    assert validator["main"](["probe", ca_pin, client_pin, "192.0.2.5", name]) == (
        0 if case == "ready" else 2
    )
    assert bool(requests) is (case in {"ready", "503"})
    if requests:
        assert requests == [
            b"GET /readyz HTTP/1.1\r\nHost: api.example.net\r\nConnection: close\r\n\r\n",
        ]
        assert identity == [((("commonName", client_name),),)]
    captured = capsys.readouterr()
    assert ("Verified" in captured.out) is (case == "ready")
    assert ("Cannot verify" in captured.err) is (case != "ready")
