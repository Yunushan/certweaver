"""Exercise API identity checks with synthetic certificates and a fake kubectl."""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import os
import runpy
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest
import yaml

from certweaver.registry import project_root

linux_helper = pytest.mark.skipif(sys.platform != "linux", reason="Linux helper required")
PROXY_VERIFIER = project_root() / "roles/kubeadm_lb_install/files/verify-backends.py"


@pytest.mark.parametrize("transport", [socket.SOCK_DGRAM, socket.SOCK_STREAM])
@pytest.mark.parametrize("outcome", ["ok", "wrong-address", "wrong-id", "refused", "truncated"])
def test_dns_probe_uses_real_loopback_transports(transport, outcome):
    helper = runpy.run_path(str(project_root() / "roles/kubeadm_api_health/files/verify-dns.py"))
    expected = ipaddress.IPv4Address("10.96.0.1")

    def reply(query):
        assert query[12:] == (
            b"\x0akubernetes\x07default\x03svc\x07cluster\x05local\x00\x00\x01\x00\x01"
        )
        transaction, = struct.unpack_from("!H", query)
        if outcome == "wrong-id":
            transaction ^= 1
        flags = {"refused": 0x8185, "truncated": 0x8380}.get(outcome, 0x8180)
        answer = ipaddress.IPv4Address("10.96.0.2") if outcome == "wrong-address" else expected
        return (
            struct.pack("!6H", transaction, flags, 1, 1, 0, 0)
            + query[12:] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + answer.packed
        )

    with socket.socket(socket.AF_INET, transport) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(3)
        if transport == socket.SOCK_STREAM:
            server.listen()

        def serve():
            if transport == socket.SOCK_DGRAM:
                query, client = server.recvfrom(512)
                server.sendto(reply(query), client)
            else:
                connection, _ = server.accept()
                with connection, connection.makefile("rb") as stream:
                    size, = struct.unpack("!H", stream.read(2))
                    answer = reply(stream.read(size))
                    connection.sendall(struct.pack("!H", len(answer)) + answer[:12])
                    connection.sendall(answer[12:])

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            if outcome == "ok":
                helper["probe"](server.getsockname(), expected, transport)
            else:
                with pytest.raises(ValueError, match="DNS"):
                    helper["probe"](server.getsockname(), expected, transport)
        finally:
            worker.join(timeout=4)
            assert not worker.is_alive()


@pytest.mark.parametrize(("network", "dns", "api"), [
    ("172.30.64.0/18", "172.30.64.10", "172.30.64.1"),
    ("10.96.0.32/28", "10.96.0.42", "10.96.0.33"),
])
def test_dns_probe_uses_approved_service_subnet(network, dns, api, monkeypatch):
    helper = runpy.run_path(str(project_root() / "roles/kubeadm_api_health/files/verify-dns.py"))
    verify = helper["verify"]
    calls = []
    monkeypatch.setitem(verify.__globals__, "probe", lambda *args: calls.append(args))
    verify(network)
    assert calls == [
        ((dns, 53), ipaddress.IPv4Address(api), transport)
        for transport in (socket.SOCK_DGRAM, socket.SOCK_STREAM)
    ]


@pytest.mark.parametrize("network", ["172.30.0.1/18", "10.96.0.0/29", "::/12"])
def test_dns_probe_rejects_invalid_service_network(network):
    helper = runpy.run_path(str(project_root() / "roles/kubeadm_api_health/files/verify-dns.py"))
    with pytest.raises(ValueError):
        helper["verify"](network)


@pytest.mark.parametrize("scenario", [
    "ok", "missing", "foreign", "duplicate", "address", "port", "down", "failed-check",
    "tcp-only", "non-200", "disabled-check", "zero-weight", "backup", "wrong-pool", "short-row",
    "header-collision",
])
def test_managed_proxy_requires_every_approved_live_backend(scenario):
    helper = runpy.run_path(str(PROXY_VERIFIER))
    expected = {"api-1": "192.0.2.11", "api-2": "192.0.2.12", "api-3": "192.0.2.13"}
    header = "# pxname,svname,type,addr,status,check_status,check_code,weight,bck,"
    rows = [
        ["kube_api_servers", name, "2", address + ":6443", "UP", "* L7OK", "200", "1", "0", ""]
        for name, address in expected.items()
    ]
    changes = {
        "address": (3, "192.0.2.99:6443"), "port": (3, "192.0.2.13:8443"), "down": (4, "DOWN"),
        "failed-check": (5, "L7STS"), "tcp-only": (5, "L4OK"), "disabled-check": (5, ""),
        "non-200": (6, "204"), "zero-weight": (7, "0"), "backup": (8, "1"),
        "wrong-pool": (0, "other"), "foreign": (1, "unknown"),
    }
    if scenario in changes:
        column, value = changes[scenario]
        rows[-1][column] = value
    if scenario == "short-row":
        rows[-1] = rows[-1][:-2]
    if scenario == "missing":
        rows.pop()
    if scenario == "duplicate":
        rows.append(rows[0])
    if scenario == "header-collision":
        header = header.replace("addr,", "addr,addr,")
    raw = "\n".join([header, *(",".join(row) for row in rows), ""])
    if scenario == "ok":
        helper["verify"](raw, expected)
    else:
        with pytest.raises(ValueError, match="HAProxy backend|HAProxy pool|HAProxy statistics"):
            helper["verify"](raw, expected)


@linux_helper
def test_managed_proxy_queries_only_the_runtime_socket(tmp_path):
    helper = runpy.run_path(str(PROXY_VERIFIER))
    tmp_path.chmod(0o700)
    path = tmp_path / "backend.sock"
    calls = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
        server.listen()
        server.settimeout(3)
        path.chmod(0o600)

        def serve():
            connection, _ = server.accept()
            with connection, connection.makefile("rb") as stream:
                calls.append(stream.read())
                connection.sendall(b"# local fixture\n")

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            assert helper["query"](path) == "# local fixture\n"
        finally:
            worker.join(timeout=4)
            assert not worker.is_alive()
    assert calls == [b"show stat kube_api_servers 4 -1\n"]
    path.chmod(0o666)
    with pytest.raises(ValueError, match="private HAProxy"):
        helper["query"](path)


@linux_helper
@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible required")
@pytest.mark.parametrize(
    "scenario",
    ["managed", "standby-failure", "configuration-drift", "ca-drift", "external", "check"],
)
def test_managed_proxy_gate_observes_each_control_plane(tmp_path, scenario):
    source = project_root() / "playbooks/kubeadm-verify-endpoint.yml"
    play, = yaml.safe_load(source.read_text(encoding="utf-8"))
    block, = (task for task in play["tasks"] if "block" in task)
    play.update(connection="local", tasks=[block])
    block["become"] = False
    service, inspect, require, include = block["block"]
    service["ansible.builtin.command"]["argv"] = [
        sys.executable, "-c", "import sys; assert sys.argv[1].endswith('.service')", "{{ item }}",
    ]
    inspect["ansible.builtin.stat"]["path"] = (
        str(tmp_path) + "/{{ inventory_hostname }}/{{ item.name }}"
    )
    require["ansible.builtin.assert"]["that"][1] = f"item.stat.uid == {os.getuid()}"
    task_path = source.parent.parent / "roles/kubeadm_lb_install/tasks"
    probe_file = task_path / include["ansible.builtin.include_role"]["tasks_from"]
    probe, = yaml.safe_load(probe_file.read_text(encoding="utf-8"))
    block["block"][-1] = probe
    probe["retries"] = 1
    probe["delay"] = 0
    probe["ansible.builtin.command"]["argv"] = [
        sys.executable, "-c",
        "import json, pathlib, sys\n"
        "node, state, scenario = sys.argv[1:]\n"
        "assert json.load(sys.stdin) == "
        "{'api-1': '192.0.2.11', 'api-2': '192.0.2.12', 'api-3': '192.0.2.13'}\n"
        "(pathlib.Path(state) / (node + '.observed')).touch()\n"
        "sys.exit(node == 'api-2' and scenario == 'standby-failure')\n",
        "{{ inventory_hostname }}", str(tmp_path), scenario,
    ]
    playbook = tmp_path / "fixture.yml"
    playbook.write_text(yaml.safe_dump([play]), encoding="utf-8")
    control_planes = {
        f"api-{index}": {"certweaver_kubeadm_expected_address": f"192.0.2.{10 + index}"}
        for index in range(1, 4)
    }
    config_text = "example readiness config\n"
    ca_text = "example public CA bytes\n"
    for node in control_planes:
        local = tmp_path / node
        local.mkdir()
        for name, contents, drift in (
            ("haproxy.cfg", config_text, "configuration-drift"),
            ("api-ca.crt", ca_text, "ca-drift"),
        ):
            path = local / name
            path.write_text("changed" if node == "api-2" and scenario == drift else contents,
                            encoding="utf-8")
            path.chmod(0o644)
    topology = "external" if scenario == "external" else "managed"
    inventory = tmp_path / "inventory.yml"
    inventory.write_text(yaml.safe_dump({
        "all": {
            "vars": {
                "ansible_python_interpreter": sys.executable,
                "certweaver_kubeadm_endpoint_type": topology,
                "certweaver_kubeadm_lb_ready_config": config_text,
                "certweaver_kubeadm_public_ca": {
                    "content": base64.b64encode(ca_text.encode()).decode(),
                },
            },
            "children": {
                "kubeadm_nodes": {"hosts": {**control_planes, "worker-1": {}}},
                "kubeadm_control_planes": {"hosts": dict.fromkeys(control_planes, {})},
            },
        },
    }), encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    argv = ["ansible-playbook", "-i", str(inventory), str(playbook)]
    if scenario == "check":
        argv.append("--check")
    env = {**os.environ, "ANSIBLE_CONFIG": str(config), "ANSIBLE_LOCAL_TEMP": str(tmp_path)}
    result = subprocess.run(
        argv, env=env, capture_output=True, text=True, check=False, timeout=60,
    )
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (scenario in {"managed", "external", "check"}), output
    observed = {path.stem for path in tmp_path.glob("*.observed")}
    expected = set(control_planes) if scenario in {"managed", "standby-failure"} else set()
    assert observed == expected


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    if sys.platform != "linux":
        pytest.skip("Linux helper required")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    module = runpy.run_path(str(project_root() / "roles/kubeadm_api_health/files/verify-api.py"))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic test CA")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    digest = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    server = "https://api.example.invalid:6443"
    config = {
        "current-context": "test",
        "contexts": [{"name": "test", "context": {"cluster": "cluster", "user": "admin"}}],
        "clusters": [
            {
                "name": "cluster",
                "cluster": {
                    "server": server,
                    "certificate-authority-data": base64.b64encode(pem).decode(),
                },
            }
        ],
        "users": [
            {
                "name": "admin",
                "user": {
                    "client-certificate-data": "synthetic-cert",
                    "client-key-data": "synthetic-private-key",
                },
            }
        ],
    }
    node = {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": "node-1", "labels": {"node-role.kubernetes.io/control-plane": ""}},
        "status": {
            "addresses": [{"type": "InternalIP", "address": "10.0.0.11"}],
            "nodeInfo": {"kubeletVersion": "v1.34.0"},
            "conditions": [{"type": "Ready", "status": "True"}],
        },
    }
    fake = tmp_path / "kubectl"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        "data = json.load(open(os.environ['FAKE_API_DATA']))\n"
        "args = sys.argv[1:]\n"
        "config = next(arg.split('=', 1)[1] for arg in args if arg.startswith('--kubeconfig='))\n"
        "assert pathlib.Path(config).read_text() == 'synthetic-private-kubeconfig'\n"
        "with open(os.environ['FAKE_API_LOG'], 'a') as stream:\n"
        "    stream.write(json.dumps(args) + '\\n')\n"
        "if 'config' in args: print(json.dumps(data['config']))\n"
        "elif '--raw=/readyz' in args: print(data['readyz'])\n"
        "elif '--raw=/version' in args: print(json.dumps(data['version']))\n"
        "elif '--raw=/api/v1/nodes' in args: print(json.dumps(data['nodeList']))\n"
        "elif any('/services/' in arg for arg in args):\n"
        "    name = next(arg.rsplit('/', 1)[-1] for arg in args if arg.startswith('--raw='))\n"
        "    print(json.dumps(data['services'][name]))\n"
        "elif '--raw=/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices?"
        "labelSelector=kubernetes.io%2Fservice-name%3Dkube-dns' in args:\n"
        "    print(json.dumps(data['dnsSlices']))\n"
        "elif any(arg.startswith('--raw=/apis/apps/v1/') for arg in args):\n"
        "    name = next(arg.rsplit('/', 1)[-1] for arg in args if arg.startswith('--raw='))\n"
        "    print(json.dumps(data['workloads'][name]))\n"
        "elif 'delete' in args:\n"
        "    name = next(arg.rsplit('/', 1)[-1] for arg in args if arg.startswith('--raw='))\n"
        "    options = json.load(sys.stdin)\n"
        "    meta = data['secrets'][name]['metadata']\n"
        "    assert options == {'apiVersion': 'v1', 'kind': 'DeleteOptions',\n"
        "                       'preconditions': "
        "{k: meta[k] for k in ('uid', 'resourceVersion')}}\n"
        "    if data.get('conflict') == name: sys.exit(1)\n"
        "    if data.get('retain') != name: del data['secrets'][name]\n"
        "    with open(os.environ['FAKE_API_DATA'], 'w') as out: json.dump(data, out)\n"
        "    print('{}')\n"
        "elif any('/secrets?fieldSelector=metadata.name%3D' in arg for arg in args):\n"
        "    name = next(arg.split('%3D')[-1] for arg in args if arg.startswith('--raw='))\n"
        "    items = [data['secrets'][name]] if name in data['secrets'] else []\n"
        "    print(json.dumps({'apiVersion':'v1', 'kind':'SecretList',"
        " 'metadata':{}, 'items':items}))\n"
        "else: print(json.dumps(data['node']))\n",
        encoding="utf-8",
    )
    fake.chmod(0o700)
    kubeconfig = tmp_path / "admin.conf"
    kubeconfig.write_text("synthetic-private-kubeconfig", encoding="utf-8")
    kubeconfig.chmod(0o600)
    check = module["check"]
    module["check"] = lambda profile: check(profile, kubeconfig_path=str(kubeconfig))
    source = tmp_path / "api.json"
    data = {"config": config, "node": node, "readyz": "ok", "version": {"gitVersion": "v1.34.0"}}
    source.write_text(json.dumps(data), encoding="utf-8")
    log = tmp_path / "calls.jsonl"
    monkeypatch.setenv("FAKE_API_DATA", str(source))
    monkeypatch.setenv("FAKE_API_LOG", str(log))
    profile = {
        "kubectl": str(fake),
        "kubectlSHA256": hashlib.sha256(fake.read_bytes()).hexdigest(),
        "server": server,
        "caCertificateSHA256": digest,
        "node": "node-1",
        "address": "10.0.0.11",
        "version": "v1.34.0",
        "role": "control-plane",
        "phase": "ready",
    }
    return module, profile, data, source, log


def test_authenticated_api_and_ready_control_plane(fixture):
    module, profile, _, _, log = fixture
    module["check"](profile)
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(calls) == 4
    assert all("synthetic-private-key" not in str(call) for call in calls)
    assert all(any(arg.startswith("--kubeconfig=/proc/self/fd/") for arg in call) for call in calls)


@pytest.mark.parametrize("failure", ["additional-ca", "different-ca", "additional-certificate"])
def test_fleet_endpoint_rejects_ambient_trust_before_resolving(monkeypatch, failure):
    helper = project_root() / "roles/kubeadm_api_health/files/verify-endpoint.py"
    verify = runpy.run_path(str(helper))["verify"]
    root = b"the reviewed certificate"
    certificate = ssl.DER_cert_to_PEM_cert(root)
    reported_roots = {
        "additional-ca": [root, b"ambient certificate"],
        "different-ca": [b"ambient certificate"],
        "additional-certificate": [root],
    }[failure]

    def load_root(*, cadata):
        assert cadata == certificate

    def get_roots(*, binary_form):
        assert binary_form
        return reported_roots

    context = SimpleNamespace(
        load_verify_locations=load_root,
        cert_store_stats=lambda: {"x509": 1 if failure == "different-ca" else 2},
        get_ca_certs=get_roots,
    )
    monkeypatch.setitem(verify.__globals__, "ssl", SimpleNamespace(
        SSLContext=lambda protocol: context,
        PROTOCOL_TLS_CLIENT=ssl.PROTOCOL_TLS_CLIENT,
        PEM_cert_to_DER_cert=ssl.PEM_cert_to_DER_cert,
    ))
    monkeypatch.setitem(verify.__globals__, "socket", SimpleNamespace(
        getaddrinfo=lambda *args: pytest.fail("resolved an address with unapproved TLS trust"),
    ))
    with pytest.raises(ValueError, match="must trust only the approved CA certificate"):
        verify({
            "host": "192.0.2.11", "port": 6443,
            "caPEM": base64.b64encode(certificate.encode()).decode(),
            "caSHA256": hashlib.sha256(root).hexdigest(),
        })


@pytest.mark.parametrize("scenario", [
    "single", "ha-dns", "ha-ip", "bad-pin", "extra-ca", "wrong-san", "untrusted-server",
    "node-overlap", "service-overlap", "second-address-fails",
])
@linux_helper
def test_fleet_endpoint_requires_approved_ca_and_every_ipv4_address(
    tmp_path, monkeypatch, scenario,
):
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL is required for the isolated TLS fixture")
    helper = project_root() / "roles/kubeadm_api_health/files/verify-endpoint.py"
    verify = runpy.run_path(str(helper))["verify"]
    trust = tmp_path / "ca.crt"
    key = tmp_path / "ca.key"

    def run_openssl(*args):
        subprocess.run(["openssl", *args], cwd=tmp_path, check=True, capture_output=True)

    run_openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test Root",
        "-days", "1", "-keyout", key, "-out", trust,
    )
    run_openssl(
        "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=api.example.invalid",
        "-keyout", "server.key", "-out", "server.csr",
    )
    sans = "DNS:wrong.example.invalid" if scenario == "wrong-san" else (
        "DNS:api.example.invalid,IP:192.0.2.11,IP:192.0.2.20"
    )
    (tmp_path / "server.ext").write_text("subjectAltName=" + sans + "\n", encoding="utf-8")
    signing = ("-signkey", "server.key") if scenario == "untrusted-server" else (
        "-CA", trust, "-CAkey", key, "-CAcreateserial",
    )
    run_openssl(
        "x509", "-req", "-in", "server.csr", *signing,
        "-extfile", "server.ext", "-days", "1", "-out", "server.crt",
    )
    tls_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_server.load_cert_chain(tmp_path / "server.crt", tmp_path / "server.key")
    raw_ca = trust.read_bytes()
    expected_digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(raw_ca.decode())).hexdigest()
    host = {"single": "192.0.2.11", "ha-ip": "192.0.2.20"}.get(scenario, "api.example.invalid")
    target = {
        "single": "192.0.2.11", "node-overlap": "192.0.2.12", "service-overlap": "10.96.1.1",
    }.get(scenario, "192.0.2.20")
    additional = scenario == "second-address-fails"
    profile = {
        "host": host,
        "port": 8443,
        "caPEM": base64.b64encode(raw_ca * (2 if scenario == "extra-ca" else 1)).decode(),
        "caSHA256": "a" * 64 if scenario == "bad-pin" else expected_digest,
        "direct": scenario == "single",
        "nodeAddresses": ["192.0.2.11", "192.0.2.12"],
        "clusterNetworks": ["10.96.0.0/16", "10.244.0.0/16"],
    }
    visited = []

    def resolve(name, port, family, kind):
        assert (name, port, family, kind) == (host, 8443, socket.AF_INET, socket.SOCK_STREAM)
        return [(*([None] * 4), (ip, port)) for ip in
                ([target, "192.0.2.21"] if additional else [target])]

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)

        def serve():
            try:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(2)
                    with tls_server.wrap_socket(connection, server_side=True):
                        pass
            except OSError:
                pass

        class FixtureConnection(socket.socket):
            def connect(self, peer):
                visited.append(peer[0])
                if peer[0] == "192.0.2.21":
                    raise ConnectionRefusedError
                return super().connect(listener.getsockname())

        monkeypatch.setitem(verify.__globals__, "socket", SimpleNamespace(
            AF_INET=socket.AF_INET, SOCK_STREAM=socket.SOCK_STREAM,
            getaddrinfo=resolve, socket=FixtureConnection,
        ))
        expected_success = scenario in {"single", "ha-dns", "ha-ip"}
        check_connection = expected_success or scenario in {
            "wrong-san", "untrusted-server", "second-address-fails",
        }
        thread = threading.Thread(target=serve) if check_connection else None
        if thread is not None:
            thread.start()
        try:
            if expected_success:
                verify(profile)
            else:
                with pytest.raises((ValueError, OSError)):
                    verify(profile)
        finally:
            if thread is not None:
                thread.join(timeout=6)
    expected_visits = [target] if check_connection else []
    if additional:
        expected_visits.append("192.0.2.21")
    assert visited == expected_visits


@pytest.mark.parametrize("failure", [
    None, "unpublished", "tcp-missing", "service-tcp-missing", "wrong-owner", "foreign-manager",
    "wrong-node", "wrong-network", "not-serving", "terminating", "ready-overridden", "stale-page",
    "duplicate-pod",
])
def test_dns_service_requires_distinct_ready_pod_endpoints(failure):
    verify = runpy.run_path(str(project_root() / "roles/kubeadm_api_health/files/verify-api.py"))
    ports = [{"name": "dns", "protocol": "UDP", "port": 53},
             {"name": "dns-tcp", "protocol": "TCP", "port": 53}]
    service = {"metadata": {"uid": "service-uid"}, "spec": {"ports": ports.copy()}}
    endpoint = {
        "addresses": ["10.244.1.7"], "nodeName": "node-1",
        "conditions": {"ready": True, "serving": True, "terminating": False},
        "targetRef": {"kind": "Pod", "namespace": "kube-system", "uid": "first"},
    }
    second = copy.deepcopy(endpoint)
    second["addresses"] = ["10.244.1.8"]
    second["targetRef"]["uid"] = "second"
    item = {
        "addressType": "IPv4", "ports": ports,
        "metadata": {
            "namespace": "kube-system",
            "labels": {
                "kubernetes.io/service-name": "kube-dns",
                "endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io",
            },
            "ownerReferences": [{
                "uid": "service-uid", "kind": "Service", "apiVersion": "v1", "name": "kube-dns",
                "controller": True,
            }],
        },
        "endpoints": [endpoint, second],
    }
    response = {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList", "items": [item]}
    if failure == "unpublished":
        second["conditions"]["ready"] = False
    elif failure == "tcp-missing":
        item["ports"].pop()
    elif failure == "service-tcp-missing":
        service["spec"]["ports"].pop()
    elif failure == "wrong-owner":
        item["metadata"]["ownerReferences"][0]["uid"] = "stale-service"
    elif failure == "foreign-manager":
        item["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"] = "other"
    elif failure == "wrong-node":
        second["nodeName"] = "unexpected"
    elif failure == "wrong-network":
        second["addresses"] = ["10.245.1.8"]
    elif failure == "not-serving":
        second["conditions"]["serving"] = False
    elif failure == "terminating":
        second["conditions"]["terminating"] = True
    elif failure == "ready-overridden":
        service["spec"]["publishNotReadyAddresses"] = True
    elif failure == "stale-page":
        response["metadata"] = {"continue": "more"}
    elif failure == "duplicate-pod":
        second["targetRef"]["uid"] = "first"

    def fetch(path):
        assert path == (
            "/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices"
            "?labelSelector=kubernetes.io%2Fservice-name%3Dkube-dns"
        )
        return response

    args = (fetch, service, ipaddress.IPv4Network("10.244.0.0/16"), {"node-1"}, 2)
    if failure:
        with pytest.raises(verify["HealthError"]):
            verify["_verify_dns_endpoints"](*args)
    else:
        verify["_verify_dns_endpoints"](*args)


@pytest.mark.parametrize("failure", [
    None, "stale-dns", "pending-dns", "disabled-dns", "partial-proxy", "stray-proxy",
    "missing-proxy", "wrong-workload", "missing-cni", "stale-cni", "partial-cni",
    "changed-image", "added-init", "terminating-cni",
    "foreign-node", "duplicate-node", "partial-list",
    "missing-pod-cidr", "duplicate-pod-cidr", "outside-pod-cidr", "host-bits", "wrong-mask",
    "dual-stack-node", "terminating-node", "missing-service-cidr", "overlapping-input-cidrs",
    "wrong-api-ip", "wrong-dns-ip", "dual-stack-service", "terminating-service", "foreign-service",
])
def test_system_networking_requires_current_rollouts(fixture, failure):
    module, profile, data, source, log = fixture
    profile.update(
        systemNetworkNodes=["node-1", "node-2", "node-3"],
        systemPodCIDR="10.244.0.0/16",
        systemServiceCIDR="10.123.32.0/20",
    )
    data["nodeList"] = {
        "apiVersion": "v1", "kind": "NodeList", "metadata": {},
        "items": [
            {"metadata": {"name": name}, "spec": {"podCIDR": cidr, "podCIDRs": [cidr]}}
            for name, cidr in zip(
                profile["systemNetworkNodes"], ["10.244.0.0/24", "10.244.2.0/24", "10.244.5.0/24"],
                strict=True,
            )
        ],
    }
    data["services"] = {
        name: {
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {"clusterIP": address, "clusterIPs": [address], "ipFamilies": ["IPv4"]},
        }
        for name, namespace, address in (
            ("kubernetes", "default", "10.123.32.1"), ("kube-dns", "kube-system", "10.123.32.10"),
        )
    }
    last_node = data["nodeList"]["items"][-1]
    dns_service = data["services"]["kube-dns"]
    dns_service["metadata"]["uid"] = "dns-service"
    ports = [
        {"name": name, "protocol": protocol, "port": 53}
        for name, protocol in (("dns", "UDP"), ("dns-tcp", "TCP"))
    ]
    dns_service["spec"]["ports"] = ports
    data["dnsSlices"] = {
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList", "items": [{
            "addressType": "IPv4", "ports": ports,
            "metadata": {
                "namespace": "kube-system",
                "labels": {
                    "kubernetes.io/service-name": "kube-dns",
                    "endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io",
                },
                "ownerReferences": [{
                    "kind": "Service", "apiVersion": "v1", "name": "kube-dns",
                    "uid": "dns-service", "controller": True,
                }],
            },
            "endpoints": [
                {
                    "conditions": {"ready": True, "serving": True, "terminating": False},
                    "addresses": [address], "nodeName": node,
                    "targetRef": {"kind": "Pod", "namespace": "kube-system", "uid": f"pod-{node}"},
                }
                for address, node in (("10.244.0.2", "node-1"), ("10.244.2.2", "node-2"))
            ],
        }],
    }
    dns = {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "coredns", "namespace": "kube-system", "generation": 2},
        "spec": {"replicas": 2},
        "status": {
            "observedGeneration": 2, "replicas": 2, "updatedReplicas": 2,
            "readyReplicas": 2, "availableReplicas": 2,
        },
    }
    proxy = {
        "apiVersion": "apps/v1", "kind": "DaemonSet",
        "metadata": {"name": "kube-proxy", "namespace": "kube-system", "generation": 1},
        "status": {
            "observedGeneration": 1, "desiredNumberScheduled": 3, "currentNumberScheduled": 3,
            "updatedNumberScheduled": 3, "numberReady": 3, "numberAvailable": 3,
            "numberMisscheduled": 0,
        },
    }
    agent = copy.deepcopy(proxy)
    agent["metadata"].update(namespace="network-system", name="node-agent")
    image = "registry.example.invalid/cni:v1@sha256:" + "a" * 64
    pod = {"containers": [{"name": "agent", "image": image}]}
    agent["spec"] = {"template": {"spec": pod}}
    profile["cniAgent"] = {
        "namespace": "network-system", "name": "node-agent",
        "containers": {"agent": image}, "initContainers": {},
    }
    data["workloads"] = {"coredns": dns, "kube-proxy": proxy, "node-agent": agent}
    if failure == "stale-dns":
        dns["status"]["observedGeneration"] = 1
    elif failure == "pending-dns":
        dns["status"]["availableReplicas"] = 1
    elif failure == "disabled-dns":
        dns["spec"]["replicas"] = 0
    elif failure == "partial-proxy":
        proxy["status"]["desiredNumberScheduled"] = 2
    elif failure == "foreign-node":
        data["nodeList"]["items"][-1]["metadata"]["name"] = "foreign"
    elif failure == "duplicate-node":
        data["nodeList"]["items"][-1]["metadata"]["name"] = "node-2"
    elif failure == "partial-list":
        data["nodeList"]["metadata"]["continue"] = "more"
    elif failure == "missing-pod-cidr":
        del last_node["spec"]["podCIDRs"]
    elif failure == "dual-stack-node":
        last_node["spec"]["podCIDRs"].append("fd00::/64")
    elif failure == "terminating-node":
        last_node["metadata"]["deletionTimestamp"] = "2026-11-13T00:00:00Z"
    elif failure in {"duplicate-pod-cidr", "outside-pod-cidr", "host-bits", "wrong-mask"}:
        bad_cidr = {
            "duplicate-pod-cidr": "10.244.0.0/24", "outside-pod-cidr": "10.245.0.0/24",
            "host-bits": "10.244.5.1/24", "wrong-mask": "10.244.5.0/25",
        }[failure]
        last_node["spec"] = {"podCIDR": bad_cidr, "podCIDRs": [bad_cidr]}
    elif failure == "missing-service-cidr":
        del profile["systemServiceCIDR"]
    elif failure == "overlapping-input-cidrs":
        profile["systemServiceCIDR"] = "10.244.0.0/20"
    elif failure == "wrong-api-ip":
        data["services"]["kubernetes"]["spec"].update(
            clusterIP="10.123.32.2", clusterIPs=["10.123.32.2"],
        )
    elif failure == "wrong-dns-ip":
        dns_service["spec"].update(clusterIP="10.123.32.11", clusterIPs=["10.123.32.11"])
    elif failure == "dual-stack-service":
        dns_service["spec"]["clusterIPs"].append("fd00::10")
        dns_service["spec"]["ipFamilies"].append("IPv6")
    elif failure == "terminating-service":
        dns_service["metadata"]["deletionTimestamp"] = "2026-11-13T00:00:00Z"
    elif failure == "foreign-service":
        dns_service["metadata"]["namespace"] = "default"
    elif failure == "stray-proxy":
        proxy["status"]["numberMisscheduled"] = 1
    elif failure == "missing-proxy":
        del data["workloads"]["kube-proxy"]
    elif failure == "wrong-workload":
        proxy["metadata"]["namespace"] = "default"
    elif failure == "missing-cni":
        del data["workloads"]["node-agent"]
    elif failure == "stale-cni":
        agent["metadata"]["generation"] = 2
    elif failure == "partial-cni":
        agent["status"]["numberReady"] = 2
    elif failure == "changed-image":
        pod["containers"][0]["image"] = image.replace("a" * 64, "b" * 64)
    elif failure == "added-init":
        pod["initContainers"] = [{"name": "extra", "image": image}]
    elif failure == "terminating-cni":
        agent["metadata"]["deletionTimestamp"] = "2026-11-13T00:00:00Z"
    source.write_text(json.dumps(data), encoding="utf-8")
    if failure:
        with pytest.raises(module["HealthError"]):
            module["check"](profile)
    else:
        module["check"](profile)
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        assert len(calls) == 11
        assert "--raw=/api/v1/nodes" in calls[-7]
        assert "--raw=/api/v1/namespaces/default/services/kubernetes" in calls[-6]
        assert "--raw=/api/v1/namespaces/kube-system/services/kube-dns" in calls[-5]
        assert "--raw=/apis/apps/v1/namespaces/kube-system/deployments/coredns" in calls[-4]
        assert calls[-3][-1].startswith(
            "--raw=/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices?"
        )
        assert "--raw=/apis/apps/v1/namespaces/kube-system/daemonsets/kube-proxy" in calls[-2]
        assert "--raw=/apis/apps/v1/namespaces/network-system/daemonsets/node-agent" in calls[-1]


def test_rejects_world_readable_kubeconfig(fixture):
    module, profile, _, source, log = fixture
    (source.parent / "admin.conf").chmod(0o644)
    with pytest.raises(module["HealthError"], match="permissions"):
        module["check"](profile)
    assert not log.exists()


@pytest.mark.parametrize("role", ["control-plane", "worker"])
def test_direct_backend_uses_pinned_client_only_for_control_plane(fixture, role):
    module, profile, _, _, log = fixture
    profile.update(directBackend=True, role=role)
    if role == "worker":
        with pytest.raises(module["HealthError"], match="Invalid API health profile"):
            module["check"](profile)
        assert not log.exists()
        return
    module["check"](profile)
    config, *queries = [json.loads(line) for line in log.read_text().splitlines()]
    assert not any(arg.startswith("--server=") for arg in config)
    assert len(queries) == 3
    assert all("--server=https://10.0.0.11:6443" in query for query in queries)


@pytest.mark.parametrize("scenario", ["valid", "missing", "bad-uid", "wrong-phase"])
def test_observes_only_the_upload_secret_uid(fixture, scenario):
    module, profile, data, source, log = fixture
    uid = "2f5fe78a-c01c-45c4-b9d4-a3512c9f4975"
    profile.update(observeUploadSecret=True, phase="registered")
    data["secrets"] = {
        "kubeadm-certs": {
            "type": "Opaque",
            "metadata": {
                "name": "kubeadm-certs", "namespace": "kube-system",
                "uid": "invalid" if scenario == "bad-uid" else uid,
                "resourceVersion": "721",
            },
            "data": {"ignored": "private fixture material"},
        }
    }
    if scenario == "missing":
        data["secrets"].clear()
    elif scenario == "wrong-phase":
        profile["phase"] = "ready"
    source.write_text(json.dumps(data), encoding="utf-8")
    if scenario == "valid":
        assert module["check"](profile) == uid
    else:
        with pytest.raises(module["HealthError"]):
            module["check"](profile)
    if log.exists():
        assert "delete" not in log.read_text()


@pytest.mark.parametrize(
    "scenario",
    [
        "single",
        "ha",
        "expired",
        "mismatched-token",
        "mismatched-upload",
        "invalid-token",
        "unready",
        "conflict",
        "retained",
    ],
)
def test_cleanup_revokes_only_approved_join_credentials(fixture, scenario):
    module, profile, data, source, log = fixture
    token_id = "test42"
    token_secret = "fixturesecret007"
    token_name = f"bootstrap-token-{token_id}"
    upload_name = "kubeadm-certs"
    upload_uid = "2f5fe78a-c01c-45c4-b9d4-a3512c9f4975"

    def secret(name, uid):
        return {
            "metadata": {
                "name": name,
                "namespace": "kube-system",
                "uid": uid,
                "resourceVersion": "721",
            }
        }

    profile["cleanup"] = {
        "bootstrapToken": f"{token_id}.{token_secret}",
        "uploadSecretUID": None if scenario == "single" else upload_uid,
    }
    data["secrets"] = {
        token_name: {
            **secret(token_name, "token-test-uid"),
            "type": "bootstrap.kubernetes.io/token",
            "data": {
                "token-id": base64.b64encode(token_id.encode()).decode(),
                "token-secret": base64.b64encode(token_secret.encode()).decode(),
            },
        },
        upload_name: {**secret(upload_name, upload_uid), "type": "Opaque"},
        "bootstrap-token-other1": secret("bootstrap-token-other1", "other-token"),
    }
    if scenario == "expired":
        del data["secrets"][token_name], data["secrets"][upload_name]
    elif scenario == "mismatched-token":
        data["secrets"][token_name]["data"]["token-secret"] = "different"
    elif scenario == "mismatched-upload":
        profile["cleanup"]["uploadSecretUID"] = "2f5fe78a-c01c-45c4-b9d4-a3512c9f4976"
    elif scenario == "invalid-token":
        profile["cleanup"]["bootstrapToken"] = "../"
    elif scenario == "unready":
        data["readyz"] = "failed"
    elif scenario == "conflict":
        data["conflict"] = upload_name
    elif scenario == "retained":
        data["retain"] = token_name
    source.write_text(json.dumps(data), encoding="utf-8")

    if scenario in {"single", "ha", "expired"}:
        assert module["check"](profile) is (scenario != "expired")
        assert module["check"](profile) is False
    else:
        with pytest.raises(module["HealthError"]):
            module["check"](profile)

    remaining = json.loads(source.read_text())["secrets"]
    assert "bootstrap-token-other1" in remaining
    if scenario == "invalid-token":
        assert not log.exists()
        return
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert token_secret not in str(calls)
    deletes = [call for call in calls if "delete" in call]
    expected = {"single": 1, "ha": 2, "conflict": 2, "retained": 2}
    assert len(deletes) == expected.get(scenario, 0)
    if scenario in {"ha", "expired", "retained"}:
        assert upload_name not in remaining
    if scenario in {"single", "ha", "conflict", "expired"}:
        assert token_name not in remaining


@pytest.mark.skipif(not os.environ.get("CERTWEAVER_TEST_KUBECTL"), reason="Trusted kubectl needed")
def test_real_kubectl_can_read_pinned_kubeconfig_descriptor(fixture, tmp_path):
    module, profile, data, _, _ = fixture
    config = data["config"]
    config.update({"apiVersion": "v1", "kind": "Config"})
    user = config["users"][0]["user"]
    user["client-certificate-data"] = base64.b64encode(b"synthetic-certificate").decode()
    user["client-key-data"] = base64.b64encode(b"synthetic-key").decode()
    path = tmp_path / "real-kubeconfig.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    path.chmod(0o600)
    executable = os.environ["CERTWEAVER_TEST_KUBECTL"]
    with open(executable, "rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    with path.open("rb") as kubeconfig:
        output = module["_run"](
            executable,
            digest,
            ["config", "view", "--minify", "--raw", "-o", "json"],
            kubeconfig.fileno(),
        )
    module["verify_client_config"](
        json.loads(output), profile["server"], profile["caCertificateSHA256"]
    )


@pytest.mark.skipif(not os.environ.get("CERTWEAVER_TEST_KUBECTL"), reason="Trusted kubectl needed")
def test_real_kubectl_transports_conditional_delete_to_loopback(fixture, tmp_path):
    module, _, _, _, _ = fixture
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_DELETE(self):
            if self.headers.get("Transfer-Encoding") == "chunked":
                body = bytearray()
                while size := int(self.rfile.readline(), 16):
                    body.extend(self.rfile.read(size))
                    assert self.rfile.read(2) == b"\r\n"
                assert self.rfile.readline() == b"\r\n"
            else:
                body = self.rfile.read(int(self.headers["Content-Length"]))
            calls.append((self.path, json.loads(body)))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            path = tmp_path / "loopback-kubeconfig.json"
            config = {
                "apiVersion": "v1",
                "kind": "Config",
                "current-context": "localhost",
                "clusters": [
                    {
                        "name": "localhost",
                        "cluster": {"server": f"http://127.0.0.1:{server.server_port}"},
                    }
                ],
                "contexts": [{"name": "localhost", "context": {"cluster": "localhost"}}],
            }
            path.write_text(json.dumps(config), encoding="utf-8")
            path.chmod(0o600)
            executable = os.environ["CERTWEAVER_TEST_KUBECTL"]
            with open(executable, "rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            endpoint = "/api/v1/namespaces/kube-system/secrets/kubeadm-certs"
            options = {
                "apiVersion": "v1",
                "kind": "DeleteOptions",
                "preconditions": {"uid": "synthetic-uid", "resourceVersion": "12"},
            }
            with path.open("rb") as kubeconfig:
                module["_run"](
                    executable,
                    digest,
                    ["--request-timeout=3s", "delete", f"--raw={endpoint}", "-f", "-"],
                    kubeconfig.fileno(),
                    request_body=json.dumps(options),
                )
            assert calls == [(f"{endpoint}?timeout=3s", options)]
        finally:
            server.shutdown()
            worker.join()


@pytest.mark.parametrize(
    "problem", ["ca", "server", "insecure", "proxy", "exec", "keyfile", "context"]
)
def test_rejects_untrusted_kubeconfig_before_api_query(fixture, problem):
    module, profile, data, source, log = fixture
    data = copy.deepcopy(data)
    config = data["config"]
    cluster = config["clusters"][0]["cluster"]
    user = config["users"][0]["user"]
    if problem == "ca":
        profile["caCertificateSHA256"] = "0" * 64
    elif problem == "server":
        cluster["server"] = "https://wrong.example.invalid:6443"
    elif problem == "insecure":
        cluster["insecure-skip-tls-verify"] = True
    elif problem == "proxy":
        cluster["proxy-url"] = "https://proxy.example.invalid"
    elif problem == "exec":
        user["exec"] = {"command": "evil"}
    elif problem == "keyfile":
        user["client-key"] = "/tmp/key"
    else:
        config["current-context"] = "other"
    source.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(module["HealthError"]):
        module["check"](profile)
    assert len(log.read_text().splitlines()) == 1


@pytest.mark.parametrize(
    "problem", ["node", "address", "version", "role", "not-ready", "deleted", "api"]
)
def test_rejects_unready_or_wrong_node(fixture, problem):
    module, profile, data, source, _ = fixture
    data = copy.deepcopy(data)
    if problem == "node":
        data["node"]["metadata"]["name"] = "other"
    elif problem == "address":
        data["node"]["status"]["addresses"][0]["address"] = "10.0.0.12"
    elif problem == "version":
        data["node"]["status"]["nodeInfo"]["kubeletVersion"] = "v1.33.0"
    elif problem == "role":
        data["node"]["metadata"]["labels"] = {}
    elif problem == "not-ready":
        data["node"]["status"]["conditions"][0]["status"] = "False"
    elif problem == "deleted":
        data["node"]["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
    else:
        data["readyz"] = "not ready"
    source.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(module["HealthError"]):
        module["check"](profile)


def test_registered_node_may_be_not_ready_before_cni(fixture):
    module, profile, data, source, _ = fixture
    profile["phase"] = "registered"
    data["node"]["status"]["conditions"][0]["status"] = "False"
    source.write_text(json.dumps(data), encoding="utf-8")
    module["check"](profile)


@linux_helper
@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible required")
@pytest.mark.parametrize("scenario", ["healthy", "failed", "check"])
def test_ansible_api_gate_with_synthetic_helper(tmp_path, scenario):
    root = project_root()
    tasks = yaml.safe_load((root / "roles/kubeadm_api_health/tasks/main.yml").read_text())
    block = tasks[1]["block"]
    block[0]["ansible.builtin.tempfile"]["path"] = str(tmp_path)
    fake = tmp_path / "fake.py"
    fake.write_text(
        "import json, os, pathlib, sys\n"
        "data = json.load(sys.stdin)\n"
        "assert data['node'] == 'node-1'\n"
        "pathlib.Path(os.environ['FAKE_MARKER']).write_text('called')\n"
        "print('synthetic-confidential-marker')\n"
        "sys.exit(1 if os.environ.get('FAKE_FAIL') else 0)\n",
        encoding="utf-8",
    )
    copy_task = block[1]["ansible.builtin.copy"]
    copy_task.update(src=str(fake))
    copy_task.pop("owner")
    copy_task.pop("group")
    command = block[2]
    command["ansible.builtin.command"]["argv"][0] = sys.executable
    command["retries"] = 1
    command["delay"] = 0
    tasks_file = tmp_path / "tasks.yml"
    tasks_file.write_text(yaml.safe_dump(tasks), encoding="utf-8")
    playbook = tmp_path / "fixture.yml"
    playbook.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Test API gate without a cluster",
                    "hosts": "localhost",
                    "connection": "local",
                    "gather_facts": False,
                    "become": False,
                    "vars": {
                        "ansible_python_interpreter": sys.executable,
                        "certweaver_kubectl_path": "/fake/kubectl",
                        "certweaver_kubectl_sha256": "a" * 64,
                        "certweaver_kubeadm_expected_server": "https://api.example.invalid:6443",
                        "certweaver_kubeadm_ca_certificate_sha256": "b" * 64,
                        "certweaver_kubeadm_health_node": "node-1",
                        "certweaver_kubeadm_health_address": "10.0.0.11",
                        "certweaver_kubeadm_expected_version": "v1.34.0",
                        "certweaver_kubeadm_expected_role": "control-plane",
                        "certweaver_kubeadm_health_phase": "ready",
                    },
                    "tasks": [{"ansible.builtin.import_tasks": str(tasks_file)}],
                }
            ]
        ),
        encoding="utf-8",
    )
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    marker = tmp_path / "marker"
    env = os.environ.copy()
    env.update(
        {
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_LOCAL_TEMP": str(tmp_path),
            "FAKE_MARKER": str(marker),
        }
    )
    if scenario == "failed":
        env["FAKE_FAIL"] = "1"
    argv = ["ansible-playbook", "-i", "localhost,", str(playbook)]
    if scenario == "check":
        argv.append("--check")
    result = subprocess.run(argv, env=env, capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (scenario != "failed"), output
    assert marker.exists() == (scenario != "check")
    assert "synthetic-confidential-marker" not in output
    assert not list(tmp_path.glob("certweaver-api-verifier-*"))
