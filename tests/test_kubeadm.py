import hashlib
import json
import os
import runpy
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
from copy import deepcopy
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import yaml

from certweaver.errors import ConfigurationError
from certweaver.kubeadm import (
    preflight_inventory,
    render_init,
    render_join,
    render_managed_load_balancer,
    validate_init_configuration,
    validate_topology,
    verify_cni_manifest,
)
from certweaver.registry import project_root

TOKEN = f"{secrets.token_hex(3)}.{secrets.token_hex(8)}"
KEY = "a" * 64
PIN = "sha256:" + "b" * 64


@pytest.fixture
def profile(tmp_path):
    manifest = tmp_path / "cni.yml"
    manifest.write_text("apiVersion: v1\nkind: List\nitems: []\n", encoding="utf-8")
    return {
        "kubernetesVersion": "v1.32.3",
        "nodes": [
            {"name": "server-1", "address": "10.0.0.11", "role": "control-plane", "os": "rocky-10"},
            {
                "name": "server-2",
                "address": "10.0.0.12",
                "role": "control-plane",
                "os": "ubuntu-26.04",
            },
            {"name": "server-3", "address": "10.0.0.13", "role": "control-plane", "os": "rocky-10"},
            {"name": "worker-1", "address": "10.0.0.14", "role": "worker", "os": "ubuntu-26.04"},
        ],
        "podCIDR": "10.244.0.0/16",
        "serviceCIDR": "10.96.0.0/16",
        "loadBalancer": {
            "type": "managed",
            "endpoint": "10.0.0.20",
            "port": 8443,
            "interface": "eth0",
            "vipPrefix": 24,
            "virtualRouterID": 51,
        },
        "criSocket": "unix:///run/containerd/containerd.sock",
        "cni": {
            "type": "cilium",
            "manifest": str(manifest),
            "sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        },
    }


@pytest.mark.parametrize("cni", ["cilium", "calico", "custom"])
@pytest.mark.parametrize("topology", ["single", "external", "managed"])
def test_supported_topologies_render(profile, cni, topology):
    profile["cni"]["type"] = cni
    if topology == "single":
        profile["nodes"] = profile["nodes"][:1]
        profile["loadBalancer"] = {"type": "none", "endpoint": "10.0.0.11", "port": 6443}
    elif topology == "external":
        profile["loadBalancer"] = {"type": "external", "endpoint": "api.example.org", "port": 6443}
    documents = list(
        yaml.safe_load_all(render_init(profile, TOKEN, KEY if topology != "single" else None))
    )
    assert documents[0]["kind"] == "InitConfiguration"
    assert documents[0]["nodeRegistration"]["kubeletExtraArgs"] == [
        {"name": "node-ip", "value": profile["nodes"][0]["address"]}
    ]
    assert documents[0]["bootstrapTokens"][0]["ttl"] == "30m0s"
    assert documents[1]["controlPlaneEndpoint"] == (
        f"{profile['loadBalancer']['endpoint']}:{profile['loadBalancer']['port']}"
    )
    assert verify_cni_manifest(profile).startswith(b"apiVersion")


def test_join_authenticates_and_separates_worker_secrets(profile):
    control = yaml.safe_load(render_join(profile, "server-2", TOKEN, PIN, KEY))
    worker = yaml.safe_load(render_join(profile, "worker-1", TOKEN, PIN))
    assert control["discovery"]["bootstrapToken"]["caCertHashes"] == [PIN]
    assert control["controlPlane"]["certificateKey"] == KEY
    assert "controlPlane" not in worker
    for node, config in ((profile["nodes"][1], control), (profile["nodes"][-1], worker)):
        assert config["nodeRegistration"]["kubeletExtraArgs"] == [
            {"name": "node-ip", "value": node["address"]}
        ]
    with pytest.raises(ConfigurationError):
        render_join(profile, "worker-1", TOKEN, PIN, KEY)
    with pytest.raises(ConfigurationError):
        render_join(profile, "server-2", TOKEN, "", KEY)


def test_init_image_policy_is_bound_to_reviewed_repository(profile):
    repository = "mirror.example.org:5443/kubernetes"
    configuration = render_init(profile, TOKEN, KEY, image_repository=repository)
    init, cluster = yaml.safe_load_all(configuration)
    assert init["nodeRegistration"]["imagePullPolicy"] == "Never"
    assert cluster["imageRepository"] == repository
    expected = {**init_expectation(profile), "imageRepository": repository}
    assert validate_init_configuration(configuration, expected)
    with pytest.raises(ConfigurationError, match="canonical profile"):
        validate_init_configuration(configuration.replace("Never", "Always"), expected)
    with pytest.raises(ConfigurationError, match="canonical profile"):
        validate_init_configuration(
            configuration.replace(repository, "other.example.org"), expected
        )


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p["nodes"].pop(2),
        lambda p: p["nodes"][1].update(name="server-1"),
        lambda p: p["nodes"][1].update(name="all"),
        lambda p: p["nodes"][1].update(address="10.0.0.11"),
        lambda p: p["nodes"][1].update(address="224.0.0.1"),
        lambda p: p["nodes"][1].update(sshUser="root -o ProxyCommand=evil"),
        lambda p: p["nodes"][1].update(sshPort=True),
        lambda p: p["nodes"][0].update(role="worker"),
        lambda p: p["nodes"][0].update(os="rocky-9"),
        lambda p: p["nodes"][0].update(os=[]),
        lambda p: p["nodes"][0].update(role={}),
        lambda p: p.update(serviceCIDR="10.244.0.0/16"),
        lambda p: p.update(serviceCIDR="10.96.0.0/29"),
        lambda p: p.update(serviceCIDR="10.96.0.0/11"),
        lambda p: p.update(podCIDR="10.244.0.0/24"),
        lambda p: p.update(podCIDR="10.244.0.0/25"),
        lambda p: p.update(podCIDR="128.0.0.0/7"),
        lambda p: p.update(serviceCIDR="127.0.0.0/24"),
        lambda p: p.update(podCIDR="224.1.0.0/16"),
        lambda p: p.update(podCIDR="10.0.0.0/8"),
        lambda p: p["loadBalancer"].update(endpoint="10.0.0.11"),
        lambda p: p["loadBalancer"].update(port=6443),
        lambda p: p["loadBalancer"].update(port=10248),
        lambda p: p["loadBalancer"].update(port=10249),
        lambda p: p["nodes"][1].update(sshPort=8443),
        lambda p: p["loadBalancer"].update(type="external", endpoint="10.0.0.11"),
        lambda p: p["loadBalancer"].update(interface="eth0;reboot"),
        lambda p: p["loadBalancer"].update(vipPrefix=True),
        lambda p: p["loadBalancer"].update(virtualRouterID=0),
        lambda p: p["nodes"][1].update(address="10.0.1.12"),
        lambda p: p["nodes"][1].update(lbInterface="eth0;evil"),
        lambda p: p["loadBalancer"].update(port=10250),
        lambda p: p["loadBalancer"].update(port=30001),
        lambda p: p["cni"].update(type="unrecognized"),
        lambda p: p["cni"].update(type=[]),
        lambda p: p["loadBalancer"].update(type=[]),
        lambda p: p.update(kubernetesVersion="latest"),
        lambda p: p.update(kubeProxyMode=[]),
        lambda p: p.update(kubeProxyMode="nftables"),
        lambda p: p.update(allowControlPlaneWorkloads=True),
        lambda p: p.update(allowControlPlaneWorkloads="true"),
        lambda p: p.update(criSocket="unix:///run/../evil"),
        lambda p: p.update(criSocket="unix:///run/./evil"),
        lambda p: p.update(criSocket="unix:///run//evil"),
    ],
)
def test_invalid_profiles_fail_closed(profile, change):
    change(profile)
    with pytest.raises(ConfigurationError):
        validate_topology(profile)


def test_manifest_digest_mismatch_fails(profile):
    changed = deepcopy(profile)
    changed["cni"]["sha256"] = "0" * 64
    with pytest.raises(ConfigurationError, match="mismatch"):
        verify_cni_manifest(changed)


def test_single_endpoint_port_must_match_local_api(profile):
    profile["nodes"] = profile["nodes"][:1]
    profile["loadBalancer"] = {"type": "none", "endpoint": "10.0.0.11", "port": 8443}
    with pytest.raises(ConfigurationError, match="local API"):
        validate_topology(profile)


def test_secret_validation(profile):
    for token in ("", "invalid", None):
        with pytest.raises(ConfigurationError):
            render_init(profile, token, KEY)
    with pytest.raises(ConfigurationError):
        render_init(profile, TOKEN, "bad")
    with pytest.raises(ConfigurationError):
        render_join(profile, "missing", TOKEN, PIN, KEY)


def init_expectation(profile):
    return {
        "name": profile["nodes"][0]["name"],
        "address": profile["nodes"][0]["address"],
        "criSocket": profile["criSocket"],
        "version": profile["kubernetesVersion"],
        "endpoint": f"{profile['loadBalancer']['endpoint']}:{profile['loadBalancer']['port']}",
        "san": profile["loadBalancer"]["endpoint"],
        "podCIDR": profile["podCIDR"],
        "serviceCIDR": profile["serviceCIDR"],
        "ha": profile["loadBalancer"]["type"] != "none",
        "allowControlPlaneWorkloads": profile.get("allowControlPlaneWorkloads", False),
    }


@pytest.mark.parametrize("enabled", [False, True])
def test_single_node_workload_scheduling_is_explicit(profile, enabled):
    profile["nodes"] = profile["nodes"][:1]
    profile["loadBalancer"] = {"type": "none", "endpoint": "10.0.0.11", "port": 6443}
    profile["allowControlPlaneWorkloads"] = enabled
    config = render_init(profile, TOKEN)
    registration = list(yaml.safe_load_all(config))[0]["nodeRegistration"]
    assert (registration.get("taints") == []) is enabled
    assert preflight_inventory(profile)["all"]["vars"][
        "certweaver_kubeadm_allow_control_plane_workloads"
    ] is enabled
    assert validate_init_configuration(config, init_expectation(profile))
    expectation = init_expectation(profile)
    expectation["allowControlPlaneWorkloads"] = not enabled
    with pytest.raises(ConfigurationError):
        validate_init_configuration(config, expectation)


@pytest.mark.parametrize("mode", ["iptables", "nftables"])
def test_init_binds_kube_proxy_mode_to_the_approved_profile(profile, mode):
    profile.update(kubernetesVersion="v1.34.0", kubeProxyMode=mode)
    config = render_init(profile, TOKEN, KEY)
    assert list(yaml.safe_load_all(config))[2] == {
        "apiVersion": "kubeproxy.config.k8s.io/v1alpha1",
        "kind": "KubeProxyConfiguration",
        "mode": mode,
        "metricsBindAddress": "127.0.0.1:10249",
    }
    assert preflight_inventory(profile)["all"]["vars"]["certweaver_kubeadm_proxy_mode"] == mode
    expected = {**init_expectation(profile), "proxyMode": mode}
    assert validate_init_configuration(config, expected)
    with pytest.raises(ConfigurationError, match="canonical profile"):
        validate_init_configuration(config.replace(f"mode: {mode}", "mode: ipvs"), expected)


def test_single_node_example_enables_scheduling():
    from certweaver.registry import project_root

    path = project_root() / "examples/kubeadm/single-node.example.yml"
    profile = yaml.safe_load(path.read_text(encoding="utf-8"))
    validate_topology(profile)
    init = next(yaml.safe_load_all(render_init(profile, TOKEN)))
    assert init["nodeRegistration"]["taints"] == []


@pytest.mark.parametrize("topology", ["external", "managed"])
@pytest.mark.parametrize("enabled", [False, True])
def test_workerless_ha_workload_scheduling_is_explicit(profile, topology, enabled):
    profile["nodes"] = [node for node in profile["nodes"] if node["role"] == "control-plane"]
    if topology == "external":
        profile["loadBalancer"] = {"type": "external", "endpoint": "api.example.org", "port": 6443}
    profile["allowControlPlaneWorkloads"] = enabled
    init_config = render_init(profile, TOKEN, KEY)
    init = next(yaml.safe_load_all(init_config))
    assert (init["nodeRegistration"].get("taints") == []) is enabled
    assert validate_init_configuration(init_config, init_expectation(profile))
    for peer in profile["nodes"][1:]:
        join = yaml.safe_load(render_join(profile, peer["name"], TOKEN, PIN, KEY))
        assert (join["nodeRegistration"].get("taints") == []) is enabled


@pytest.mark.parametrize("ha", [True, False])
def test_canonical_init_configuration_matches_approved_profile(profile, ha):
    if not ha:
        profile["nodes"] = profile["nodes"][:1]
        profile["loadBalancer"] = {"type": "none", "endpoint": "10.0.0.11", "port": 6443}
    config = render_init(profile, TOKEN, KEY if ha else None)
    assert validate_init_configuration(config, init_expectation(profile))


@pytest.mark.parametrize(
    "change",
    [
        lambda value: value.replace("server-1", "other-node"),
        lambda value: value.replace("10.0.0.20:8443", "10.0.0.99:8443"),
        lambda value: value.replace("10.244.0.0/16", "10.245.0.0/16"),
        lambda value: value.replace("30m0s", "24h"),
        lambda value: value + "skipPhases: [preflight]\n",
        lambda value: value.replace(
            "kind: InitConfiguration", "kind: InitConfiguration\nkind: InitConfiguration"
        ),
        lambda value: value + "---\nkind: Other\n",
    ],
)
def test_rejects_noncanonical_or_unapproved_init(profile, change):
    config = render_init(profile, TOKEN, KEY)
    with pytest.raises(ConfigurationError):
        validate_init_configuration(change(config), init_expectation(profile))


def test_preflight_inventory_assigns_roles_and_only_approved_connection_fields(profile):
    profile["nodes"][0].update(sshUser="rocky", sshPort=2222, unexpectedSecret="not-exported")
    profile["loadBalancer"]["unexpectedSecret"] = "not-exported"
    inventory = preflight_inventory(profile)
    assert "not-exported" not in yaml.safe_dump(inventory)
    children = inventory["all"]["children"]
    hosts = children["kubeadm_nodes"]["hosts"]
    assert hosts["server-1"] == {
        "ansible_host": "10.0.0.11",
        "ansible_user": "rocky",
        "ansible_port": 2222,
        "certweaver_kubeadm_expected_os": "rocky-10",
        "certweaver_kubeadm_expected_address": "10.0.0.11",
        "certweaver_kubeadm_expected_role": "control-plane",
        "certweaver_kubeadm_lb_interface": "eth0",
        "certweaver_etcd_expected_members": {
            "server-1": "https://10.0.0.11:2379",
            "server-2": "https://10.0.0.12:2379",
            "server-3": "https://10.0.0.13:2379",
        },
    }
    assert set(children["kubeadm_control_planes"]["hosts"]) == {"server-1", "server-2", "server-3"}
    assert set(children["kubeadm_workers"]["hosts"]) == {"worker-1"}
    assert list(children["kubeadm_bootstrap"]["hosts"]) == ["server-1"]
    assert list(children["kubeadm_control_plane_joiners"]["hosts"]) == ["server-2", "server-3"]
    assert hosts["server-2"]["certweaver_etcd_expected_members_before"] == {
        "server-1": "https://10.0.0.11:2379"
    }
    assert hosts["server-3"]["certweaver_etcd_expected_members_after"] == {
        "server-1": "https://10.0.0.11:2379",
        "server-2": "https://10.0.0.12:2379",
        "server-3": "https://10.0.0.13:2379",
    }
    assert hosts["worker-1"]["certweaver_etcd_expected_members"] == {
        "server-1": "https://10.0.0.11:2379",
        "server-2": "https://10.0.0.12:2379",
        "server-3": "https://10.0.0.13:2379",
    }


def test_preflight_inventory_command_renders_yaml_without_secret_fields(profile, tmp_path, capsys):
    from certweaver.cli import build_parser

    profile["unexpectedSecret"] = "must-not-be-exported"
    source = tmp_path / "profile.yml"
    source.write_text(yaml.safe_dump(profile), encoding="utf-8")
    args = build_parser().parse_args(["kubeadm-preflight-inventory", "-c", str(source)])
    assert args.func(args) == 0
    output = capsys.readouterr().out
    assert "must-not-be-exported" not in output
    assert yaml.safe_load(output) == preflight_inventory(profile)


def test_worker_inventory_uses_all_control_planes_even_if_nodes_are_interleaved(profile):
    profile["nodes"] = [profile["nodes"][0], profile["nodes"][3], *profile["nodes"][1:3]]
    hosts = preflight_inventory(profile)["all"]["children"]["kubeadm_nodes"]["hosts"]
    assert set(hosts["worker-1"]["certweaver_etcd_expected_members"]) == {
        "server-1",
        "server-2",
        "server-3",
    }


def test_single_control_plane_worker_inventory(profile):
    profile["nodes"] = [profile["nodes"][0], profile["nodes"][3]]
    profile["loadBalancer"] = {"type": "none", "endpoint": "10.0.0.11", "port": 6443}
    children = preflight_inventory(profile)["all"]["children"]
    assert children["kubeadm_control_plane_joiners"]["hosts"] == {}
    assert children["kubeadm_nodes"]["hosts"]["worker-1"]["certweaver_etcd_expected_members"] == {
        "server-1": "https://10.0.0.11:2379"
    }


def test_managed_load_balancer_renders_distinct_unicast_peers_and_vip(profile):
    profile["nodes"][1]["lbInterface"] = "ens192"
    rendered = [
        render_managed_load_balancer(profile, name) for name in ("server-1", "server-2", "server-3")
    ]
    assert all("bind 10.0.0.20:8443" in item["haproxy"] for item in rendered)
    assert all(
        "stats socket /run/certweaver-kubeadm-haproxy/observe.sock mode 600 level operator"
        in item["haproxy"] for item in rendered
    )
    assert all(item["haproxy"].count(" check inter 2s fall 3 rise 2") == 3 for item in rendered)
    assert "interface ens192" in rendered[1]["keepalived"]
    assert "10.0.0.20/24 dev ens192" in rendered[1]["keepalived"]
    assert "unicast_src_ip 10.0.0.12" in rendered[1]["keepalived"]
    assert "10.0.0.11 min_ttl 255 max_ttl 255" in rendered[1]["keepalived"]
    assert "10.0.0.13 min_ttl 255 max_ttl 255" in rendered[1]["keepalived"]
    assert "10.0.0.12 min_ttl" not in rendered[1]["keepalived"]
    assert [f"priority {200 - i}" in rendered[i]["keepalived"] for i in range(3)] == [True] * 3
    with pytest.raises(ConfigurationError):
        render_managed_load_balancer(profile, "worker-1")


def test_managed_proxy_switches_from_tcp_to_tls_verified_http_readiness(profile):
    bootstrap = render_managed_load_balancer(profile, "server-1")
    ready = render_managed_load_balancer(profile, "server-1", api_readiness=True)
    assert ready["keepalived"] == bootstrap["keepalived"]
    assert "option tcp-check" in bootstrap["haproxy"]
    assert "option httpchk" in ready["haproxy"]
    config = ready["haproxy"]
    assert "http-check send meth GET uri /readyz ver HTTP/1.1 hdr Host kubernetes" in config
    assert "http-check expect status 200" in config
    for line in (line.split() for line in config.splitlines() if " fall 3 " in line):
        assert "ssl" not in line
        assert "check-ssl" in line
        assert " ".join(line[10:]) == (
            "check-ssl check-sni kubernetes verify required verifyhost kubernetes"
            " ca-file /etc/certweaver/kubeadm-lb/api-ca.crt"
        )


@pytest.mark.skipif(
    not os.environ.get("CERTWEAVER_TEST_HAPROXY"), reason="Trusted HAProxy required"
)
def test_generated_haproxy_configuration_with_real_haproxy(profile, tmp_path):
    binary = os.environ["CERTWEAVER_TEST_HAPROXY"]
    for node in ("server-1", "server-2", "server-3"):
        output = tmp_path / f"{node}.cfg"
        output.write_text(render_managed_load_balancer(profile, node)["haproxy"], encoding="utf-8")
        result = subprocess.run(
            [binary, "-c", "-f", str(output)], capture_output=True, text=True, check=False
        )
        assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(
    not os.environ.get("CERTWEAVER_TEST_HAPROXY") or not shutil.which("openssl"),
    reason="Trusted HAProxy and OpenSSL required",
)
def test_native_proxy_evicts_a_tls_backend_that_keeps_accepting_connections(profile, tmp_path):
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=kubernetes", "-addext", "subjectAltName=DNS:kubernetes,IP:127.0.0.1",
         "-keyout", "key.pem", "-out", "cert.pem"],
        cwd=tmp_path, check=True, capture_output=True,
    )
    certificate = tmp_path / "cert.pem"
    ready = threading.Event()
    ready.set()

    class API(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(503 if self.path == "/readyz" and not ready.is_set() else 200)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, tmp_path / "key.pem")
    client_context = ssl.create_default_context(cafile=str(certificate))
    runtime_socket = tmp_path / "observe.sock"
    tmp_path.chmod(0o700)
    query = runpy.run_path(str(
        project_root() / "roles/kubeadm_lb_install/files/verify-backends.py"
    ))["query"]

    def status(port):
        connection = HTTPSConnection("127.0.0.1", port, timeout=1, context=client_context)
        try:
            connection.request("GET", "/client")
            return connection.getresponse().status
        finally:
            connection.close()

    def await_route(proxy_port, should_route):
        deadline = time.monotonic() + 6
        result = "L7OK,200" if should_route else "L7STS,503"
        while time.monotonic() < deadline:
            try:
                health_ready = query(runtime_socket).count(result) == 3
            except FileNotFoundError:
                health_ready = False
            if health_ready:
                try:
                    accessible = status(proxy_port) == 200
                except OSError:
                    accessible = False
                if accessible == should_route:
                    return
            time.sleep(0.15)
        pytest.fail(f"Expected managed proxy accessibility to become {should_route}")

    with HTTPServer(("127.0.0.1", 0), API) as api:
        api.socket = context.wrap_socket(api.socket, server_side=True)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            proxy_port = listener.getsockname()[1]
        rendered = render_managed_load_balancer(profile, "server-1", api_readiness=True)["haproxy"]
        rendered = rendered.replace("10.0.0.20:8443", f"127.0.0.1:{proxy_port}")
        rendered = rendered.replace("/etc/certweaver/kubeadm-lb/api-ca.crt", str(certificate))
        rendered = rendered.replace(
            "/run/certweaver-kubeadm-haproxy/observe.sock", str(runtime_socket)
        )
        for node in profile["nodes"][:3]:
            rendered = rendered.replace(f'{node["address"]}:6443', f"127.0.0.1:{api.server_port}")
        rendered = rendered.replace("inter 2s", "inter 200ms")
        config = tmp_path / "haproxy.cfg"
        config.write_text(rendered, encoding="utf-8")
        binary = os.environ["CERTWEAVER_TEST_HAPROXY"]
        subprocess.run([binary, "-c", "-f", config], check=True, capture_output=True, timeout=10)
        server = threading.Thread(target=api.serve_forever)
        server.start()
        with subprocess.Popen([binary, "-db", "-f", config], stdout=subprocess.DEVNULL) as proxy:
            try:
                await_route(proxy_port, True)
                ready.clear()
                await_route(proxy_port, False)
                assert status(api.server_port) == 200
                ready.set()
                await_route(proxy_port, True)
            finally:
                proxy.terminate()
                try:
                    proxy.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proxy.kill()
                api.shutdown()
                server.join(timeout=5)


@pytest.mark.skipif(
    not os.environ.get("CERTWEAVER_TEST_KEEPALIVED"), reason="Trusted Keepalived required"
)
def test_generated_keepalived_configuration_with_real_binary(profile, tmp_path):
    binary = os.environ["CERTWEAVER_TEST_KEEPALIVED"]
    profile["loadBalancer"]["interface"] = os.environ.get(
        "CERTWEAVER_TEST_KEEPALIVED_INTERFACE", "eth0"
    )
    for node in ("server-1", "server-2", "server-3"):
        output = tmp_path / f"{node}.conf"
        output.write_text(
            render_managed_load_balancer(profile, node)["keepalived"], encoding="utf-8"
        )
        output.chmod(0o600)
        result = subprocess.run(
            [binary, "--config-test", "--use-file", str(output)],
            capture_output=True, text=True, check=False, timeout=30,
        )
        combined = result.stdout + result.stderr
        assert result.returncode == 0, combined
        assert "skipping" not in combined.lower(), combined
        assert "disabling track script" not in combined.lower(), combined


def test_managed_lb_command_renders_example_without_contacting_hosts(capsys):
    from certweaver.cli import build_parser
    from certweaver.registry import project_root

    path = project_root() / "examples/kubeadm/managed-ha.example.yml"
    args = build_parser().parse_args(
        ["kubeadm-lb-config", "-c", str(path), "--node", "kubeadm-02", "--component", "keepalived"]
    )
    assert args.func(args) == 0
    output = capsys.readouterr().out
    assert "unicast_src_ip 192.0.2.12" in output
    assert "192.0.2.20/24 dev eth0" in output


@pytest.mark.skipif(
    not os.environ.get("CERTWEAVER_TEST_KUBEADM"),
    reason="Set CERTWEAVER_TEST_KUBEADM to a trusted kubeadm v1.34.0 executable",
)
@pytest.mark.parametrize(
    "kind", ["single-init", "single-schedulable", "ha-init", "ha-schedulable-init",
             "control-join", "ha-schedulable-join", "worker-join"]
)
def test_generated_configuration_with_real_kubeadm(profile, tmp_path, kind):
    profile["kubernetesVersion"] = "v1.34.0"
    if kind.startswith("ha-schedulable"):
        profile["nodes"] = [node for node in profile["nodes"] if node["role"] == "control-plane"]
        profile["allowControlPlaneWorkloads"] = True
    if kind in {"single-init", "single-schedulable"}:
        profile["nodes"] = profile["nodes"][:1]
        profile["loadBalancer"] = {"type": "none", "endpoint": "10.0.0.11", "port": 6443}
        profile["allowControlPlaneWorkloads"] = kind == "single-schedulable"
        config = render_init(profile, TOKEN)
    elif kind in {"ha-init", "ha-schedulable-init"}:
        config = render_init(profile, TOKEN, KEY)
    elif kind in {"control-join", "ha-schedulable-join"}:
        config = render_join(profile, "server-2", TOKEN, PIN, KEY)
    else:
        config = render_join(profile, "worker-1", TOKEN, PIN)
    if kind.endswith("join"):
        config = json.dumps(yaml.safe_load(config))
    file = tmp_path / "synthetic-kubeadm.yaml"
    file.write_text(config, encoding="utf-8")
    file.chmod(0o600)
    result = subprocess.run(
        [os.environ["CERTWEAVER_TEST_KUBEADM"], "config", "validate", "--config", str(file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    if "schedulable" in kind:
        migrated = subprocess.run(
            [os.environ["CERTWEAVER_TEST_KUBEADM"], "config", "migrate", "--old-config", str(file)],
            capture_output=True, text=True, check=False,
        )
        assert migrated.returncode == 0, migrated.stdout + migrated.stderr
        documents = list(yaml.safe_load_all(migrated.stdout))
        document_kind = "JoinConfiguration" if kind.endswith("join") else "InitConfiguration"
        config = next(doc for doc in documents if doc and doc.get("kind") == document_kind)
        assert config["nodeRegistration"]["taints"] == []
