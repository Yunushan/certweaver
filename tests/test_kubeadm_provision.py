"""Exercise the CLI provisioning sequence without contacting target hosts."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import yaml

from certweaver.cli import build_parser
from certweaver.errors import ConfigurationError
from certweaver.registry import project_root

PIN = "f" * 64
UID = "bf66e204-7ec5-4c29-b8fa-de6c30bf88a4"


def build_profile(tmp_path, example, cni, os_name=None):
    root = project_root()
    profile = yaml.safe_load((root / f"examples/kubeadm/{example}.example.yml").read_text())
    if example != "single-node":
        profile["nodes"].append({
            "name": "worker-one", "address": "192.0.2.27", "os": "ubuntu-26.04", "role": "worker",
        })
    if os_name:
        for node in profile["nodes"]:
            node["os"] = os_name
            node["sshUser"] = "rocky" if os_name == "rocky-10" else "ubuntu"
    image = "registry.example.org/test/network@sha256:" + PIN
    agent_name = {"cilium": "cilium", "calico": "calico-node", "custom": "custom"}[cni]
    container = "calico-node" if cni == "calico" else "fixture"
    resources = [{
        "apiVersion": "apps/v1", "kind": "DaemonSet",
        "metadata": {"name": agent_name, "namespace": "kube-system"},
        "spec": {"template": {"spec": {
            "containers": [{"name": container, "image": image}],
            "hostNetwork": True,
            "tolerations": [{"operator": "Exists", "effect": "NoSchedule"}],
        }}},
    }]
    if cni == "cilium":
        resources.append({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "cilium-config", "namespace": "kube-system"},
            "data": {"ipam": "kubernetes", "kube-proxy-replacement": "false",
                     "enable-ipv4": "true", "enable-ipv6": "false"},
        })
    manifest = yaml.safe_dump_all(resources).encode()
    (tmp_path / "network.yml").write_bytes(manifest)
    profile["cni"] = {
        "type": cni, "manifest": "network.yml", "sha256": hashlib.sha256(manifest).hexdigest(),
        "approvedImages": [image],
    }
    settings = {}
    for idx, node in enumerate(profile["nodes"]):
        tool_names = ["kubeadm", "kubelet", "kubectl", "crictl"]
        if idx == 0:
            tool_names += ["etcdctl", "openssl"]
        item = {"tools": {tool: {"path": f"/usr/bin/{tool}", "sha256": PIN}
                          for tool in tool_names}}
        if example == "managed-ha" and node["role"] == "control-plane":
            item["managedLB"] = {"haproxySHA256": PIN, "keepalivedSHA256": PIN}
        settings[node["name"]] = item
    profile["provisioning"] = {"nodes": settings}
    filename = tmp_path / "topology.yml"
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    return profile, filename


def reviewed_host_keys(profile, filename):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    records = []
    for node in profile["nodes"]:
        address, port = node["address"], node.get("sshPort", 22)
        endpoint = address if port == 22 else f"[{address}]:{port}"
        key = Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        records.append(endpoint.encode() + b" " + key + b"\n")
    raw = b"".join(records)
    settings = profile["provisioning"]
    settings["sshKnownHostsSHA256"] = hashlib.sha256(raw).hexdigest()
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    path = filename.with_name("approved_hosts")
    path.write_bytes(raw)
    return path


@pytest.fixture(params=["single-node", "preflight", "managed-ha"])
def plan_fixture(tmp_path, request):
    return build_profile(tmp_path, request.param, "custom")


def run_cli(phase, filename, *args):
    parsed = build_parser().parse_args(
        ["kubeadm-provision", phase, "-c", str(filename), *map(str, args)]
    )
    return parsed.func(parsed)


@pytest.mark.parametrize("os_name", ["rocky-10", "ubuntu-26.04"])
@pytest.mark.parametrize("example", ["single-node", "external-ha", "managed-ha"])
@pytest.mark.parametrize("cni", ["cilium", "calico", "custom"])
def test_plan_reviews_local_bytes_and_renders_both_phases(
    tmp_path, example, cni, os_name, capsys, monkeypatch,
):
    profile, filename = build_profile(tmp_path, example, cni, os_name)

    def no_ansible(*args, **kwargs):
        pytest.fail("Ansible was invoked by the local plan")

    monkeypatch.setattr("certweaver.kubeadm_provision.subprocess.run", no_ansible)
    assert run_cli("plan", filename) == 0
    result = json.loads(capsys.readouterr().out)
    agent_container = "calico-node" if cni == "calico" else "fixture"
    assert len(result["subjectSHA256"]) == 64
    assert not result["executionAuthorized"]
    assert result["topology"]["kubernetesVersion"] == profile["kubernetesVersion"]
    assert result["topology"]["loadBalancer"] == profile["loadBalancer"]
    assert [node["address"] for node in result["topology"]["nodes"]] == [
        node["address"] for node in profile["nodes"]
    ]
    assert {node["os"] for node in result["topology"]["nodes"]} == {os_name}
    bootstrap = result["topology"]["nodes"][0]
    assert bootstrap["sshUser"] == ("rocky" if os_name == "rocky-10" else "ubuntu")
    assert bootstrap["sshPort"] == 22
    if example == "managed-ha":
        assert bootstrap["lbInterface"] == profile["loadBalancer"]["interface"]
        assert "lbInterface" not in result["topology"]["nodes"][-1]
    assert result["allowControlPlaneWorkloads"] is profile.get("allowControlPlaneWorkloads", False)
    assert result["kubeProxyMode"] == "iptables"
    assert result["cni"] == {
        "type": cni,
        "agentDaemonSet": {
            "name": {"cilium": "cilium", "calico": "calico-node", "custom": "custom"}[cni],
            "namespace": "kube-system",
            "containers": {agent_container: profile["cni"]["approvedImages"][0]},
            "initContainers": {},
        },
        "stages": [{
            "path": "network.yml",
            "sha256": profile["cni"]["sha256"],
            "images": profile["cni"]["approvedImages"],
            "crds": [],
        }],
    }
    assert result["begin"][-2:] == ["kubeadm-bootstrap", "kubeadm-observe-identity"]
    assert result["finish"][0] == "kubeadm-cni"
    topology = profile["loadBalancer"]["type"]
    after_cleanup = [
        *(["kubeadm-activate-lb-readiness"] if topology == "managed" else []),
        "kubeadm-verify-endpoint",
    ]
    assert result["finish"][-(1 + len(after_cleanup)):] == [
        "kubeadm-revoke-join-credentials", *after_cleanup,
    ]
    assert result["verify"] == [
        *(["kubeadm-endpoint-preflight"] if topology == "managed" else []),
        "kubeadm-verify-cluster", "kubeadm-verify-endpoint",
    ]
    assert result["preflight"] == (
        ["kubeadm-endpoint-preflight", "kubeadm-prepare-hosts"]
        if topology == "external" else ["kubeadm-prepare-hosts"]
    )
    if topology == "none":
        assert len(result["finish"]) == 3
    else:
        assert "kubeadm-endpoint-preflight" in result["begin"]
        assert result["finish"][1:3] == ["kubeadm-control-plane-join", "kubeadm-worker-join"]
        assert ("kubeadm-managed-lb" in result["begin"]) == (topology == "managed")


@pytest.mark.parametrize("example", ["preflight", "managed-ha"])
def test_workerless_ha_with_addons_requires_explicit_scheduling(tmp_path, example, capsys):
    profile, filename = build_profile(tmp_path, example, "cilium")
    skipped = {node["name"] for node in profile["nodes"] if node["role"] == "worker"}
    profile["nodes"] = [node for node in profile["nodes"] if node["role"] != "worker"]
    for name in skipped:
        del profile["provisioning"]["nodes"][name]
    addons = yaml.safe_load(
        (project_root() / "examples/configs/existing-kubernetes.yml").read_text(encoding="utf-8")
    )
    platform = addons["spec"]["platform"]
    platform["existingKubeconfig"] = "/etc/kubernetes/admin.conf"
    first_node = profile["nodes"][0]
    platform["nodes"] = [{key: first_node[key] for key in ("name", "address", "sshUser")}]
    addons_path = tmp_path / "addons.yml"
    addons_path.write_text(yaml.safe_dump(addons), encoding="utf-8")
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="add-ons on clusters without workers"):
        run_cli("plan", filename, "--addons-config", addons_path)
    with pytest.raises(ConfigurationError, match="allowControlPlaneWorkloads: true for system DNS"):
        run_cli("plan", filename)
    profile["allowControlPlaneWorkloads"] = True
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    assert run_cli("plan", filename, "--addons-config", addons_path) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["allowControlPlaneWorkloads"]
    assert plan["finish"] == [
        "kubeadm-cni", "kubeadm-control-plane-join", "kubeadm-revoke-join-credentials",
        *(["kubeadm-activate-lb-readiness"] if example == "managed-ha" else []),
        "kubeadm-verify-endpoint", "addons",
    ]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux controller required")
@pytest.mark.parametrize("os_name", ["rocky-10", "ubuntu-26.04"])
@pytest.mark.parametrize("example", ["single-node", "preflight", "managed-ha"])
@pytest.mark.parametrize("cni", ["cilium", "calico", "custom"])
def test_private_two_phase_run(example, cni, os_name, monkeypatch, capsys, tmp_path):
    profile, filename = build_profile(tmp_path, example, cni, os_name)
    first = profile["nodes"][0]
    lb = profile["loadBalancer"]
    ha = lb["type"] != "none"
    state = tmp_path / "attempt"
    repository = "registry.example.org:5443/kubernetes"
    images = {"repository": repository, "digests": {f"{repository}/pause:3.10.1": PIN}}
    profile["provisioning"]["kubernetesImages"] = images
    profile["nodes"][-1]["sshPort"] = 2222
    trust = reviewed_host_keys(profile, filename)
    trust_bytes = trust.read_bytes()
    ssh_options = ("--ssh-known-hosts", trust)
    trace = []
    private_snapshots = []
    verifying = False
    fail_at = None
    agent_container = "calico-node" if cni == "calico" else "fixture"
    monkeypatch.setattr("certweaver.kubeadm_provision.shutil.which", lambda _: "/fake/ansible")

    def fake_ansible(argv, **kwargs):
        from pathlib import Path

        inventory_path = Path(argv[2])
        assert stat.S_IMODE(inventory_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(inventory_path.parent.stat().st_mode) == 0o700
        inventory = yaml.safe_load(inventory_path.read_bytes())["all"]
        phase = Path(argv[-1]).stem
        trace.append(phase)
        variables = inventory["vars"]
        hosts = inventory["children"]["kubeadm_nodes"]["hosts"]
        assert kwargs["env"]["ANSIBLE_HOST_KEY_CHECKING"] == "True"
        assert kwargs["env"]["ANSIBLE_SSH_EXECUTABLE"] == "/usr/bin/ssh"
        ssh_args = shlex.split(kwargs["env"]["ANSIBLE_SSH_ARGS"])
        snapshot = inventory_path.parent / "known_hosts"
        assert f"UserKnownHostsFile={snapshot}" in ssh_args
        assert {
            "ControlPath=none", "GlobalKnownHostsFile=none", "UpdateHostKeys=no",
        } <= set(ssh_args)
        assert snapshot.read_bytes() == trust_bytes
        assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
        private_snapshots.append(snapshot)
        assert hosts[first["name"]]["ansible_connection"] == "ssh"
        assert {host["certweaver_kubeadm_expected_os"] for host in hosts.values()} == {os_name}
        assert variables["certweaver_kubeadm_api_kubectl_path"] == "/usr/bin/kubectl"
        assert variables["certweaver_kubeadm_cni_type"] == cni
        assert variables["certweaver_kubeadm_images"] == images
        if phase == "kubeadm-bootstrap":
            init, cluster, _ = yaml.safe_load_all(
                hosts[first["name"]]["certweaver_kubeadm_init_configuration"]
            )
            assert init["nodeRegistration"]["imagePullPolicy"] == "Never"
            assert cluster["imageRepository"] == repository
        if phase == "kubeadm-cni":
            (stage,) = variables["certweaver_kubeadm_cni_stages"]
            manifest = filename.with_name("network.yml")
            assert Path(stage["path"]).read_bytes() == manifest.read_bytes()
        if phase == "kubeadm-observe-identity":
            assert "certweaver_kubeadm_init_configuration" not in hosts[first["name"]]
            candidate = {
                "schema": "certweaver.kubeadm-identity-candidate.v1",
                "status": "OBSERVED_NOT_APPROVED",
                "bootstrapNode": first["name"],
                "bootstrapAddress": first["address"],
                "apiEndpoint": f"https://{lb['endpoint']}:{lb['port']}",
                "etcdEndpoint": f"https://{first['address']}:2379",
                "caCertificateSHA256": PIN,
                "caSPKIPin": "sha256:" + PIN,
                "etcdClusterID": 9223372036854775809,
                "etcdMemberID": 77,
            }
            if ha:
                candidate["uploadSecretUID"] = UID
            identity = state / "identity-candidate.json"
            identity.write_text(json.dumps(candidate), encoding="utf-8")
            identity.chmod(0o600)
        if phase == "kubeadm-control-plane-join":
            assert variables["certweaver_etcd_expected_cluster_id"] == 9223372036854775809
            for node in profile["nodes"][1:]:
                join = hosts[node["name"]]["certweaver_kubeadm_join_configuration"]
                assert join["discovery"]["bootstrapToken"]["caCertHashes"] == ["sha256:" + PIN]
                assert join["nodeRegistration"]["imagePullPolicy"] == "Never"
                assert ("controlPlane" in join) == (node["role"] == "control-plane")
            assert hosts[first["name"]]["certweaver_kubeadm_upload_secret_uid"] == UID
        if phase == "kubeadm-revoke-join-credentials":
            assert variables["certweaver_kubeadm_cni_agent"]["containers"] == {
                agent_container: profile["cni"]["approvedImages"][0]
            }
        if verifying:
            assert phase in {"kubeadm-endpoint-preflight", "kubeadm-verify-cluster",
                             "kubeadm-verify-endpoint"}
            assert {key for key in variables if key.endswith("_authorized")} == {
                "certweaver_kubeadm_endpoint_authorized"
            }
            assert "certweaver_kubeadm_cni_stages" not in variables
        if phase == "kubeadm-activate-lb-readiness":
            assert variables["certweaver_kubeadm_lb_authorized"] is True
            assert "uri /readyz" in variables["certweaver_kubeadm_lb_ready_config"]
        if verifying or phase in {"kubeadm-activate-lb-readiness", "kubeadm-verify-endpoint"}:
            assert variables["certweaver_kubeadm_ca_certificate_sha256"] == PIN
            assert not (state / "attempt.json").exists()
            for host in hosts.values():
                assert not any("token" in key or "upload_secret" in key or
                               "join_configuration" in key for key in host)
        return subprocess.CompletedProcess(argv, 29 if phase == fail_at else 0)

    monkeypatch.setattr("certweaver.kubeadm_provision.subprocess.run", fake_ansible)
    assert run_cli("begin", filename, "--state", state, *ssh_options) == 0
    assert trace[-2:] == ["kubeadm-bootstrap", "kubeadm-observe-identity"]
    candidate = state / "identity-candidate.json"
    approval = hashlib.sha256(candidate.read_bytes()).hexdigest()
    assert approval in capsys.readouterr().out
    verify_args = ("--state", state, "--approve-identity", approval, *ssh_options)
    with pytest.raises(ConfigurationError, match="completed finish successfully"):
        run_cli("verify", filename, *verify_args)
    with pytest.raises(ConfigurationError, match="approval digest"):
        run_cli("finish", filename, "--state", state, "--approve-identity", "a" * 64, *ssh_options)
    assert trace[-1] == "kubeadm-observe-identity"
    trust.write_bytes(trust_bytes + b"# changed after approval\n")
    with pytest.raises(ConfigurationError, match="SHA-256 differs"):
        run_cli("finish", filename, "--state", state, "--approve-identity", approval, *ssh_options)
    assert not (state / "finish-started").exists()
    assert trace[-1] == "kubeadm-observe-identity"
    trust.write_bytes(trust_bytes)
    assert run_cli(
        "finish", filename, "--state", state, "--approve-identity", approval, *ssh_options
    ) == 0
    assert all(not path.exists() for path in private_snapshots)
    if lb["type"] == "external":
        assert trace[:2] == ["kubeadm-endpoint-preflight", "kubeadm-prepare-hosts"]
    elif lb["type"] == "managed":
        assert trace[:3] == [
            "kubeadm-prepare-hosts", "kubeadm-managed-lb", "kubeadm-endpoint-preflight",
        ]
    else:
        assert trace[:2] == ["kubeadm-prepare-hosts", "kubeadm-bootstrap"]
    assert trace[trace.index("kubeadm-cni"):] == [
        "kubeadm-cni", *(["kubeadm-control-plane-join", "kubeadm-worker-join"] if ha else []),
        "kubeadm-revoke-join-credentials",
        *(["kubeadm-activate-lb-readiness"] if lb["type"] == "managed" else []),
        "kubeadm-verify-endpoint",
    ]
    assert not (state / "attempt.json").exists()
    assert (state / "finish-started").is_file()
    receipt = state / "completed.json"
    receipt_bytes = receipt.read_bytes()
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o600
    completion = json.loads(receipt_bytes)
    assert set(completion) == {"schema", "subjectSHA256", "identitySHA256"}
    assert completion["identitySHA256"] == approval
    candidate_bytes = candidate.read_bytes()
    candidate.write_bytes(candidate_bytes + b" ")
    with pytest.raises(ConfigurationError, match="approval digest"):
        run_cli("verify", filename, *verify_args)
    candidate.write_bytes(candidate_bytes)
    profile["serviceCIDR"] = "10.97.0.0/16"
    profile_bytes = filename.read_bytes()
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="completed attempt does not match"):
        run_cli("verify", filename, *verify_args)
    filename.write_bytes(profile_bytes)
    verifying = True
    verify_steps = [
        *(["kubeadm-endpoint-preflight"] if lb["type"] == "managed" else []),
        "kubeadm-verify-cluster", "kubeadm-verify-endpoint",
    ]
    trace.clear()
    fail_at = "kubeadm-verify-cluster"
    assert run_cli("verify", filename, *verify_args) == 29
    assert trace == verify_steps[:-1]
    trace.clear()
    fail_at = None
    for _ in range(2):
        assert run_cli("verify", filename, *verify_args) == 0
    assert trace == verify_steps * 2
    assert receipt.read_bytes() == receipt_bytes
    assert all(not path.exists() for path in private_snapshots)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux controller required")
def test_read_only_preflight_uses_check_mode_without_attempt_state(
    plan_fixture, monkeypatch, tmp_path,
):
    profile, filename = plan_fixture
    trace = []
    monkeypatch.setattr("certweaver.kubeadm_provision.shutil.which", lambda _: "/fake/ansible")

    def fake_ansible(argv, **kwargs):
        from pathlib import Path

        assert argv[-1] == "--check"
        trace.append(Path(argv[-2]).stem)
        inventory = Path(argv[2])
        assert stat.S_IMODE(inventory.stat().st_mode) == 0o600
        variables = yaml.safe_load(inventory.read_bytes())["all"]["vars"]
        assert not any(value for key, value in variables.items() if key.endswith("_authorized"))
        assert "certweaver_kubeadm_init_configuration" not in inventory.read_text()
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr("certweaver.kubeadm_provision.subprocess.run", fake_ansible)
    assert run_cli("preflight", filename) == 0
    prefix = ["kubeadm-endpoint-preflight"] if profile["loadBalancer"]["type"] == "external" else []
    assert trace == [*prefix, "kubeadm-prepare-hosts"]
    with pytest.raises(ConfigurationError, match="does not use --state"):
        run_cli("preflight", filename, "--state", tmp_path / "attempt")
    assert not (tmp_path / "attempt").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux controller required")
def test_prepare_runs_only_host_preparation_without_bootstrap_inputs(tmp_path, monkeypatch):
    _, filename = build_profile(tmp_path, "managed-ha", "cilium", "rocky-10")
    monkeypatch.setattr("certweaver.kubeadm_provision.shutil.which", lambda _: "/fake/ansible")

    def fake_ansible(argv, **kwargs):
        from pathlib import Path

        assert Path(argv[-1]).name == "kubeadm-prepare-hosts.yml"
        inventory = yaml.safe_load(Path(argv[2]).read_bytes())["all"]
        assert inventory["vars"]["certweaver_kubeadm_host_preparation_authorized"]
        assert "certweaver_kubeadm_init_configuration" not in json.dumps(inventory)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr("certweaver.kubeadm_provision.subprocess.run", fake_ansible)
    assert run_cli("prepare", filename) == 0
    with pytest.raises(ConfigurationError, match="prepare does not use --state"):
        run_cli("prepare", filename, "--state", tmp_path / "attempt")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux controller required")
def test_plan_reviews_host_keys_and_pinned_preflight_requires_file(tmp_path, monkeypatch, capsys):
    profile, filename = build_profile(tmp_path, "preflight", "cilium")
    trust = reviewed_host_keys(profile, filename)
    monkeypatch.setattr(
        "certweaver.kubeadm_provision.subprocess.run",
        lambda *args, **kwargs: pytest.fail("Ansible invoked when offline or unapproved"),
    )
    assert run_cli("plan", filename) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["sshKnownHostsVerified"] is False
    assert run_cli("plan", filename, "--ssh-known-hosts", trust) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["subjectSHA256"] == plan["subjectSHA256"]
    assert verified["sshKnownHostsVerified"] is True
    assert verified["sshKnownHostsSHA256"] == hashlib.sha256(trust.read_bytes()).hexdigest()
    with pytest.raises(ConfigurationError, match="required via --ssh-known-hosts"):
        run_cli("preflight", filename)
    del profile["provisioning"]["sshKnownHostsSHA256"]
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="requires provisioning.sshKnownHostsSHA256"):
        run_cli("plan", filename, "--ssh-known-hosts", trust)


@pytest.mark.parametrize("case", ["foreign-tag", "invalid-digest", "sandbox-drift"])
def test_plan_rejects_invalid_kubernetes_image_policy(tmp_path, case):
    profile, filename = build_profile(tmp_path, "single-node", "calico", "rocky-10")
    repository = "registry.example.org/kubernetes"
    tag = "foreign.example.org/kubernetes/pause:3.10.1" if case == "foreign-tag" else (
        f"{repository}/pause:3.10.1"
    )
    digest = "invalid" if case == "invalid-digest" else PIN
    settings = profile["provisioning"]
    settings["kubernetesImages"] = {"repository": repository, "digests": {tag: digest}}
    if case == "sandbox-drift":
        settings["nodes"][profile["nodes"][0]["name"]]["runtime"] = {
            "directory": "/reviewed/bundle", "architecture": "x86_64",
            "pins": {
                "containerdVersion": "2.4.0", "runcVersion": "1.4.0", "binarySHA256": {},
                "sandboxImage": f"{repository}/pause@sha256:{'b' * 64}",
            },
        }
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Kubernetes images require|sandbox image"):
        run_cli("plan", filename)


@pytest.fixture
def proxy_endpoint():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            node = self.headers["X-Fixture-Node"]
            mode = self.headers["X-Fixture-Mode"]
            requests.append((node, self.path, self.headers.get("Authorization")))
            if mode == "redirect":
                self.send_response(302)
                self.send_header("Location", "/unapproved")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(mode.encode())

        def log_message(self, format, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_port, requests
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"),
    reason="Linux Ansible required",
)
@pytest.mark.parametrize(
    "scenario", ["success", "check", "limited", "unreachable", "dns-unreachable",
                 "nftables", "wrong-proxy-mode", "proxy-redirect"],
)
def test_endpoint_playbook_checks_every_node_without_client_credentials(
    tmp_path, scenario, proxy_endpoint,
):
    from certweaver.kubeadm import preflight_inventory

    profile, _ = build_profile(tmp_path, "preflight", "cilium", "ubuntu-26.04")
    profile["kubeProxyMode"] = "nftables" if scenario == "nftables" else "iptables"
    inventory = preflight_inventory(profile)
    variables = inventory["all"]["vars"]
    variables.update(
        ansible_connection="local",
        ansible_python_interpreter=sys.executable,
        certweaver_kubeadm_ca_certificate_sha256=PIN,
        proxy_fixture_failure={"wrong-proxy-mode": "ipvs", "proxy-redirect": "redirect"}.get(
            scenario, profile["kubeProxyMode"],
        ),
    )
    inventory_path = tmp_path / "inventory.yml"
    inventory_path.write_text(yaml.safe_dump(inventory), encoding="utf-8")
    ca = tmp_path / "ca.crt"
    ca.write_text("test public CA data", encoding="utf-8")
    log = tmp_path / "endpoint-probes.jsonl"
    playbook = yaml.safe_load(
        (project_root() / "playbooks/kubeadm-verify-endpoint.yml").read_text(encoding="utf-8")
    )
    _, slurp, run, _, proxy, dns = playbook[0]["tasks"]
    slurp["ansible.builtin.slurp"]["src"] = str(ca)
    slurp["become"] = False
    run["ansible.builtin.command"]["argv"] = [
        sys.executable, "-c",
        "import json, pathlib, sys\n"
        "assert len(sys.argv) == 4\n"
        "with pathlib.Path(sys.argv[1]).open('a') as log:\n"
        "    log.write(json.dumps([sys.argv[2], json.load(sys.stdin)]) + '\\n')\n"
        "sys.exit(sys.argv[2] == 'worker-one' and sys.argv[3] == 'unreachable')\n",
        str(log), "{{ inventory_hostname }}", scenario,
    ]
    run["retries"] = 0
    port, requests = proxy_endpoint
    uri = proxy["ansible.builtin.uri"]
    assert uri["url"] == "http://127.0.0.1:10249/proxyMode"
    uri["url"] = f"http://127.0.0.1:{port}/proxyMode"
    uri["headers"] = {
        "X-Fixture-Node": "{{ inventory_hostname }}",
        "X-Fixture-Mode": "{{ proxy_fixture_failure if inventory_hostname == 'worker-one' "
                          "else certweaver_kubeadm_proxy_mode }}",
    }
    proxy["retries"] = 0
    dns_log = tmp_path / "dns-probes.jsonl"
    dns_network = dns["ansible.builtin.command"]["argv"][-1]
    dns["ansible.builtin.command"]["argv"] = [
        sys.executable, "-c",
        "import json, pathlib, sys\n"
        "with pathlib.Path(sys.argv[1]).open('a') as log:\n"
        "    log.write(json.dumps(sys.argv[2:4]) + '\\n')\n"
        "sys.exit(sys.argv[2] == 'worker-one' and sys.argv[4] == 'dns-unreachable')\n",
        str(dns_log), "{{ inventory_hostname }}", dns_network, scenario,
    ]
    dns["retries"] = 0
    path = tmp_path / "endpoint.yml"
    path.write_text(yaml.safe_dump(playbook), encoding="utf-8")
    command = ["ansible-playbook", "-i", str(inventory_path), str(path)]
    if scenario == "check":
        command.append("--check")
    if scenario == "limited":
        command.extend(["--limit", profile["nodes"][0]["name"]])
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert (result.returncode == 0) == (scenario in {"success", "check", "nftables"}), (
        result.stdout + result.stderr
    )
    if scenario in {"check", "limited"}:
        assert not log.exists()
        assert not dns_log.exists()
        assert not requests
        return
    probes = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(probes) == len(profile["nodes"])
    assert {name for name, _ in probes} == {node["name"] for node in profile["nodes"]}
    for _, inputs in probes:
        inputs["nodeAddresses"].sort()
        assert inputs == {
            "host": profile["loadBalancer"]["endpoint"],
            "port": profile["loadBalancer"]["port"],
            "caPEM": "dGVzdCBwdWJsaWMgQ0EgZGF0YQ==",
            "caSHA256": PIN,
            "direct": False,
            "nodeAddresses": sorted(node["address"] for node in profile["nodes"]),
            "clusterNetworks": [profile["podCIDR"], profile["serviceCIDR"]],
        }
    if scenario == "unreachable":
        assert not requests
    else:
        assert sorted(requests) == sorted(
            (node["name"], "/proxyMode", None) for node in profile["nodes"]
        )
    if scenario in {"unreachable", "wrong-proxy-mode", "proxy-redirect"}:
        assert not dns_log.exists()
    else:
        dns_probes = [json.loads(line) for line in dns_log.read_text(encoding="utf-8").splitlines()]
        assert sorted(dns_probes) == sorted(
            [node["name"], profile["serviceCIDR"]] for node in profile["nodes"]
        )


@pytest.mark.skipif(sys.platform != "linux", reason="Linux controller required")
def test_failed_prepare_never_generates_bootstrap_credentials(plan_fixture, monkeypatch, tmp_path):
    _, filename = plan_fixture
    state = tmp_path / "attempt"
    trace = []
    monkeypatch.setattr("certweaver.kubeadm_provision.shutil.which", lambda _: "/fake/ansible")

    def fail(argv, **kwargs):
        trace.append(argv[-1])
        return subprocess.CompletedProcess(argv, 2)

    monkeypatch.setattr("certweaver.kubeadm_provision.subprocess.run", fail)
    assert run_cli("begin", filename, "--state", state) == 2
    assert len(trace) == 1
    assert not (state / "attempt.json").exists()
    assert not (state / "identity-candidate.json").exists()


def test_plan_rejects_tampered_manifest_and_extra_transport(plan_fixture):
    profile, filename = plan_fixture
    profile["nodes"][0]["ansible_connection"] = "local"
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="node requires fields"):
        run_cli("plan", filename)
    del profile["nodes"][0]["ansible_connection"]
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    (filename.parent / "network.yml").write_text("changed", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="manifest SHA-256 mismatch"):
        run_cli("plan", filename)


@pytest.mark.parametrize(
    ("cni", "field", "value", "error"),
    [
        ("cilium", "ipam", "cluster-pool", "Cilium requires"),
        ("cilium", "kube-proxy-replacement", "true", "Cilium requires"),
        ("cilium", "enable-ipv6", "true", "Cilium requires"),
        ("calico", "CALICO_IPV4POOL_CIDR", "172.16.0.0/16", "inside podCIDR"),
        ("calico", "CALICO_IPV4POOL_CIDR", "10.244.1.1/24", "canonical IPv4"),
        ("calico", "FELIX_BPFENABLED", "true", "eBPF service handling"),
        ("calico", "FELIX_NFTABLESMODE", "Enabled", "must match"),
        ("custom", "hostNetwork", False, "requires hostNetwork"),
        ("custom", "nodeSelector", ["linux"], "must map label names to strings"),
        ("custom", "nodeSelector", {"kubernetes.io/os": "windows"}, "must admit Linux nodes"),
        ("custom", "nodeSelector", {"node-role.kubernetes.io/control-plane": ""},
         "excludes approved"),
        ("custom", "nodeName", "kubeadm-01", "run on every approved"),
        ("custom", "tolerations", [{"key": "unused", "operator": "Exists"}], "NoSchedule taint"),
    ],
)
def test_incompatible_cni_is_rejected_during_plan(tmp_path, cni, field, value, error):
    profile, filename = build_profile(tmp_path, "managed-ha", cni)
    manifest = tmp_path / profile["cni"]["manifest"]
    resources = list(yaml.safe_load_all(manifest.read_bytes()))
    pod = resources[0]["spec"]["template"]["spec"]
    if cni == "cilium":
        resources[1]["data"][field] = value
    elif cni == "calico":
        pod["containers"][0]["env"] = [{"name": field, "value": value}]
    else:
        pod[field] = value
    raw = yaml.safe_dump_all(resources).encode()
    manifest.write_bytes(raw)
    profile["cni"]["sha256"] = hashlib.sha256(raw).hexdigest()
    filename.write_text(yaml.safe_dump(profile))
    with pytest.raises(ConfigurationError, match=error):
        run_cli("plan", filename)


def test_cni_linux_selector_allows_all_approved_nodes(tmp_path, capsys):
    profile, filename = build_profile(tmp_path, "preflight", "custom")
    manifest = tmp_path / profile["cni"]["manifest"]
    daemon_set = yaml.safe_load(manifest.read_bytes())
    daemon_set["spec"]["template"]["spec"]["nodeSelector"] = {"kubernetes.io/os": "linux"}
    raw = yaml.safe_dump(daemon_set).encode()
    manifest.write_bytes(raw)
    profile["cni"]["sha256"] = hashlib.sha256(raw).hexdigest()
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    assert run_cli("plan", filename) == 0
    assert json.loads(capsys.readouterr().out)["executionAuthorized"] is False


def test_calico_nftables_requires_compatible_reviewed_felix_settings(tmp_path, capsys):
    profile, filename = build_profile(tmp_path, "managed-ha", "calico", "rocky-10")
    profile["kubeProxyMode"] = "nftables"
    filename.write_text(yaml.safe_dump(profile))
    with pytest.raises(ConfigurationError, match="FELIX_NFTABLESMODE"):
        run_cli("plan", filename)
    manifest = tmp_path / profile["cni"]["manifest"]
    document = yaml.safe_load(manifest.read_bytes())
    pod = document["spec"]["template"]["spec"]
    pod["containers"][0]["env"] = [
        {"name": "FELIX_NFTABLESMODE", "value": "Auto"},
        {"name": "CALICO_IPV4POOL_CIDR", "value": "10.244.0.0/16"},
    ]
    raw = yaml.safe_dump(document).encode()
    manifest.write_bytes(raw)
    profile["cni"]["sha256"] = hashlib.sha256(raw).hexdigest()
    filename.write_text(yaml.safe_dump(profile))
    assert run_cli("plan", filename) == 0
    assert json.loads(capsys.readouterr().out)["kubeProxyMode"] == "nftables"


def test_custom_agent_selection_spans_stages_and_rejects_ambiguity(tmp_path, capsys):
    profile, filename = build_profile(tmp_path, "single-node", "custom")
    manifest = filename.with_name("network.yml")
    controller = yaml.safe_load(manifest.read_bytes())
    controller["metadata"]["name"] = "other"
    other = filename.with_name("other.yml")
    other.write_bytes(yaml.safe_dump({
        "apiVersion": "v1", "kind": "List", "items": [controller],
    }).encode())
    cni = profile["cni"]
    images = cni.pop("approvedImages")
    cni["stages"] = [
        {"path": cni["manifest"], "sha256": cni["sha256"], "approvedImages": images},
        {"path": other.name, "sha256": hashlib.sha256(other.read_bytes()).hexdigest(),
         "approvedImages": images},
    ]
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="requires a reviewed agentDaemonSet"):
        run_cli("plan", filename)
    cni["agentDaemonSet"] = {"namespace": "kube-system", "name": "other"}
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    assert run_cli("plan", filename) == 0
    assert json.loads(capsys.readouterr().out)["cni"]["agentDaemonSet"]["name"] == "other"
    cni["agentDaemonSet"]["name"] = "missing"
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="exactly one matching"):
        run_cli("plan", filename)


@pytest.mark.parametrize(
    ("order", "version", "error"),
    [
        ((0, 1), "v1", None),
        ((1, 0), "v1", "requires its CRD in an earlier stage"),
        ((2,), "v1", "requires its CRD in an earlier stage"),
        ((0, 1), "v2", "uses a version its CRD does not serve"),
        ((0, 1, 3), "v1", "repeat a CRD definition"),
    ],
)
def test_plan_validates_cni_custom_resource_stage_order(tmp_path, order, version, error):
    profile, filename = build_profile(tmp_path, "managed-ha", "custom")
    image = profile["cni"]["approvedImages"][0]
    agent = yaml.safe_load((tmp_path / "network.yml").read_bytes())
    crd = {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "routes.example.invalid"},
        "spec": {
            "group": "example.invalid",
            "names": {"plural": "routes", "kind": "Route"},
            "versions": [{"name": "v1", "served": True}, {"name": "v2", "served": False}],
        },
    }
    custom = {"apiVersion": f"example.invalid/{version}", "kind": "Route"}
    workload = {"apiVersion": "v1", "kind": "List", "items": [agent, custom]}
    stages = []
    for index, documents in enumerate(([crd], [workload], [crd, workload], [crd])):
        path = tmp_path / f"stage-{index}.yml"
        raw = yaml.safe_dump_all(documents).encode()
        path.write_bytes(raw)
        stages.append({
            "path": path.name, "sha256": hashlib.sha256(raw).hexdigest(),
            "approvedImages": [image] if index in (1, 2) else [],
        })
    profile["cni"] = {
        "type": "custom", "manifest": stages[order[0]]["path"],
        "sha256": stages[order[0]]["sha256"], "stages": [stages[index] for index in order],
    }
    filename.write_text(yaml.safe_dump(profile), encoding="utf-8")
    if error:
        with pytest.raises(ConfigurationError, match=error):
            run_cli("plan", filename)
    else:
        assert run_cli("plan", filename) == 0


@pytest.mark.parametrize("address", ["192.0.2.11", "10.244.0.1", "10.96.0.1", "127.0.0.1"])
def test_endpoint_dns_rejects_overlapping_targets_before_connecting(tmp_path, monkeypatch, address):
    playbook = project_root() / "playbooks/kubeadm-endpoint-preflight.yml"
    tasks = yaml.safe_load(playbook.read_text())[0]["tasks"]
    probe = tasks[1]["ansible.builtin.command"]["argv"][2]
    script = tmp_path / "probe.py"
    script.write_text(probe, encoding="utf-8")
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *args: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, 6443))],
    )
    monkeypatch.setattr(socket, "socket", lambda *args: pytest.fail("Unapproved connection"))
    monkeypatch.setattr(
        sys, "argv",
        ["probe", "api.example.org", "6443", "external", '["192.0.2.11"]',
         "10.244.0.0/16", "10.96.0.0/16"],
    )
    with pytest.raises(SystemExit, match="overlapping IPv4 address"):
        runpy.run_path(str(script))


@pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"), reason="Linux Ansible required"
)
@pytest.mark.parametrize(
    "scenario", ["correct", "absent", "duplicate", "wrong-interface", "wrong-prefix", "worker"]
)
def test_managed_vip_placement_with_real_ansible(tmp_path, scenario):
    from certweaver.kubeadm import preflight_inventory

    profile, _ = build_profile(tmp_path, "managed-ha", "custom")
    endpoint = profile["loadBalancer"]
    layout = {
        "correct": {"kubeadm-01": "eth0"},
        "absent": {},
        "duplicate": {"kubeadm-01": "eth0", "kubeadm-02": "eth0"},
        "wrong-interface": {"kubeadm-01": "eth1"},
        "wrong-prefix": {"kubeadm-01": "eth0"},
        "worker": {"worker-one": "eth0"},
    }[scenario]
    inventory = preflight_inventory(profile)
    inventory["all"]["vars"].update({
        "ansible_connection": "local",
        "ansible_python_interpreter": sys.executable,
        "certweaver_kubeadm_endpoint_host": endpoint["endpoint"],
        "certweaver_kubeadm_endpoint_port": endpoint["port"],
        "certweaver_kubeadm_endpoint_type": "managed",
        "certweaver_kubeadm_endpoint_node_addresses": [
            node["address"] for node in profile["nodes"]
        ],
    })
    for name, interface in layout.items():
        inventory["all"]["children"]["kubeadm_nodes"]["hosts"][name]["vip_interfaces"] = [{
            "ifname": interface,
            "addr_info": [{
                "local": endpoint["endpoint"],
                "prefixlen": 32 if scenario == "wrong-prefix" else endpoint["vipPrefix"],
            }],
        }]
    inventory_path = tmp_path / "inventory.yml"
    inventory_path.write_text(yaml.safe_dump(inventory), encoding="utf-8")
    root = project_root()
    playbook = yaml.safe_load((root / "playbooks/kubeadm-endpoint-preflight.yml").read_text())
    tasks = playbook[0]["tasks"]
    # Model a reachable endpoint while exercising the production ownership logic in Ansible.
    tasks[1]["ansible.builtin.command"]["argv"] = [sys.executable, "-c", "pass"]
    tasks[2]["block"][0]["ansible.builtin.command"]["argv"] = [
        sys.executable, "-c", "import sys; print(sys.argv[1])",
        "{{ vip_interfaces | default([]) | to_json }}",
    ]
    playbook_path = tmp_path / "play.yml"
    playbook_path.write_text(yaml.safe_dump(playbook), encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    result = subprocess.run(
        ["ansible-playbook", "-i", str(inventory_path), str(playbook_path), "--check"],
        env={**os.environ, "ANSIBLE_CONFIG": str(config)}, capture_output=True, text=True,
        timeout=60,
    )
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (scenario == "correct"), output
    if scenario in {"absent", "duplicate"}:
        assert "exactly one owner" in output
    if scenario in {"wrong-interface", "wrong-prefix", "worker"}:
        assert "unapproved interface, node or prefix" in output
