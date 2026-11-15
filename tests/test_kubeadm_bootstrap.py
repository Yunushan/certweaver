"""Exercise the bootstrap helper with a fake kubeadm; no cluster is touched."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import secrets
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.kubeadm import render_init
from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Bootstrap helper requires Linux")
SECRET = b"synthetic-bootstrap-secret-0647c2e8"
JOIN_TOKEN = f"{secrets.token_hex(3)}.{secrets.token_hex(8)}"


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    module = runpy.run_path(str(project_root() / "roles/kubeadm_bootstrap/files/bootstrap.py"))
    executable = tmp_path / "kubeadm"
    executable.write_text(
        f"#!{sys.executable}\n"
        + """import json, os, pathlib, stat, sys
args = sys.argv[1:]
if args == ['version', '-o', 'short']:
    print(os.environ.get('FAKE_VERSION', 'v1.34.0'))
    sys.exit(0)
config = pathlib.Path(args[args.index('--config') + 1])
record = {'args': args, 'private': stat.S_IMODE(config.stat().st_mode) == 0o600,
          'secret_present': (b'synthetic-bootstrap-secret-0647c2e8' in config.read_bytes() or
                             os.environ['FAKE_JOIN_TOKEN'].encode() in config.read_bytes())}
with open(os.environ['FAKE_LOG'], 'a') as stream:
    stream.write(json.dumps(record) + '\\n')
if os.environ.get('FAKE_FAIL') == args[0]:
    print('synthetic-bootstrap-secret-0647c2e8', file=sys.stderr)
    sys.exit(1)
""",
        encoding="utf-8",
    )
    executable.chmod(0o700)
    log = tmp_path / "calls.jsonl"
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.setenv("FAKE_JOIN_TOKEN", JOIN_TOKEN)
    state = tmp_path / "existing-state"
    kwargs = {
        "config": SECRET,
        "executable": str(executable),
        "digest": hashlib.sha256(executable.read_bytes()).hexdigest(),
        "version": "v1.34.0",
        "upload_certs": True,
        "runtime_dir": str(tmp_path),
        "state_paths": (str(state),),
        "package_directories": (str(tmp_path / "package-config"),),
    }
    return module, kwargs, executable, log, state


def records(log):
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def test_validates_then_bootstraps_with_private_ephemeral_config(fixture, tmp_path):
    module, kwargs, _, log, _ = fixture
    module["bootstrap"](**kwargs)
    calls = records(log)
    assert [call["args"][0] for call in calls] == ["config", "init"]
    assert all(call["private"] and call["secret_present"] for call in calls)
    assert "--upload-certs" in calls[1]["args"]
    assert SECRET.decode() not in log.read_text()
    assert not list(tmp_path.glob("certweaver-kubeadm-*/configuration.yaml"))


@pytest.mark.parametrize(
    "failure", ["digest", "version", "state", "permissions", "validate", "init"]
)
def test_failures_do_not_leak_secrets_and_remove_private_config(
    fixture, tmp_path, monkeypatch, failure
):
    module, kwargs, executable, log, state = fixture
    if failure == "digest":
        kwargs["digest"] = "0" * 64
    elif failure == "version":
        monkeypatch.setenv("FAKE_VERSION", "v1.33.0")
    elif failure == "state":
        state.mkdir()
    elif failure == "permissions":
        executable.chmod(0o722)
    else:
        monkeypatch.setenv("FAKE_FAIL", "config" if failure == "validate" else "init")
    with pytest.raises(module["BootstrapError"]) as error:
        module["bootstrap"](**kwargs)
    assert SECRET.decode() not in str(error.value)
    calls = records(log)
    if failure == "validate":
        assert [call["args"][0] for call in calls] == ["config"]
    if failure not in {"validate", "init"}:
        assert not calls
    assert not list(tmp_path.glob("certweaver-kubeadm-*/configuration.yaml"))


def test_refuses_concurrent_bootstrap(fixture, tmp_path):
    import fcntl

    module, kwargs, _, log, _ = fixture
    lock = tmp_path / "certweaver-kubeadm-bootstrap.lock"
    lock.touch(mode=0o600)
    with lock.open("r+") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(module["BootstrapError"], match="Another"):
            module["bootstrap"](**kwargs)
    assert not records(log)


def test_single_node_does_not_upload_certificates(fixture):
    module, kwargs, _, log, _ = fixture
    kwargs["upload_certs"] = False
    module["bootstrap"](**kwargs)
    assert "--upload-certs" not in records(log)[1]["args"]


@pytest.mark.parametrize("scenario", ["empty", "hidden-entry", "writable", "symlink"])
def test_rechecks_package_directories_inside_the_kubeadm_lock(fixture, tmp_path, scenario):
    module, kwargs, _, log, _ = fixture
    directory = tmp_path / "package-config"
    if scenario == "symlink":
        target = tmp_path / "other"
        target.mkdir()
        directory.symlink_to(target)
    else:
        directory.mkdir(mode=0o755)
    if scenario == "hidden-entry":
        (directory / ".old").touch()
    elif scenario == "writable":
        directory.chmod(0o775)
    if scenario == "empty":
        module["bootstrap"](**kwargs)
        assert [call["args"][0] for call in records(log)] == ["config", "init"]
    else:
        with pytest.raises(module["BootstrapError"]):
            module["bootstrap"](**kwargs)
        assert not records(log)


@pytest.mark.parametrize("scenario", ["empty", "etc-state", "later-dir-not-empty", "unsafe-mode"])
def test_prepares_only_empty_package_created_directories(fixture, tmp_path, scenario):
    module, _, _, _, state = fixture
    directories = [tmp_path / "kubernetes", tmp_path / "kubelet"]
    for directory in directories:
        directory.mkdir()
        directory.chmod(0o775)
    if scenario == "etc-state":
        state.mkdir()
    elif scenario == "later-dir-not-empty":
        (directories[-1] / ".hidden").touch()
    elif scenario == "unsafe-mode":
        directories[-1].chmod(0o777)
    kwargs = {
        "runtime_dir": str(tmp_path),
        "state_paths": (str(state),),
        "package_directories": tuple(map(str, directories)),
    }
    prepare = module["prepare_package_directories"]
    if scenario == "empty":
        assert prepare(**kwargs)
        assert all(directory.stat().st_mode & 0o777 == 0o755 for directory in directories)
        assert not prepare(**kwargs)
    else:
        with pytest.raises(module["BootstrapError"]):
            prepare(**kwargs)
        assert directories[0].stat().st_mode & 0o777 == 0o775


@pytest.mark.parametrize("form", ["empty", "payload", "link", "hardlink"])
def test_package_placeholder_must_be_an_empty_regular_file(fixture, tmp_path, monkeypatch, form):
    module, _, _, _, _ = fixture
    directory = tmp_path / "kubernetes"
    directory.mkdir(mode=0o700)
    marker = directory / ".kubelet-keep"
    if form in {"link", "hardlink"}:
        target = tmp_path / "target"
        target.touch()
        target.chmod(0o644)
        (marker.symlink_to if form == "link" else marker.hardlink_to)(target)
    else:
        marker.write_text("foreign configuration" if form == "payload" else "")
        marker.chmod(0o644)
    checker = module["_check_directory_entries"]
    monkeypatch.setitem(checker.__globals__, "PACKAGE_MARKERS", {str(directory): marker.name})
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if form == "empty":
            checker(str(directory), fd)
        else:
            with pytest.raises(module["BootstrapError"]):
                checker(str(directory), fd)
    finally:
        os.close(fd)


def join_envelope(role="worker"):
    pin = "sha256:" + "a" * 64
    config = {
        "apiVersion": "kubeadm.k8s.io/v1beta4",
        "kind": "JoinConfiguration",
        "discovery": {
            "bootstrapToken": {
                "apiServerEndpoint": "api.example.invalid:6443",
                "token": JOIN_TOKEN,
                "caCertHashes": [pin],
            }
        },
        "nodeRegistration": {
            "name": "node-2",
            "criSocket": "unix:///run/containerd.sock",
            "kubeletExtraArgs": [{"name": "node-ip", "value": "10.0.0.12"}],
        },
    }
    if role == "control-plane":
        config["controlPlane"] = {
            "certificateKey": "b" * 64,
            "localAPIEndpoint": {
                "advertiseAddress": "10.0.0.12",
                "bindPort": 6443,
            },
        }
    return {
        "configuration": config,
        "expectedNode": "node-2",
        "expectedAddress": "10.0.0.12",
        "expectedCRISocket": "unix:///run/containerd.sock",
        "expectedRole": role,
        "expectedEndpoint": "api.example.invalid:6443",
        "expectedCAPin": pin,
    }


@pytest.mark.parametrize(
    ("role", "schedulable"), [("worker", False), ("control-plane", False), ("control-plane", True)]
)
def test_join_requires_and_uses_pinned_discovery(fixture, tmp_path, role, schedulable):
    module, kwargs, _, log, _ = fixture
    kwargs.pop("config")
    kwargs.pop("upload_certs")
    data = join_envelope(role)
    if schedulable:
        data["allowControlPlaneWorkloads"] = True
        data["configuration"]["nodeRegistration"]["taints"] = []
    kwargs["envelope"] = json.dumps(data).encode()
    module["join"](**kwargs)
    calls = records(log)
    assert [call["args"][0] for call in calls] == ["config", "join"]
    assert all(call["private"] and call["secret_present"] for call in calls)
    assert "--upload-certs" not in calls[1]["args"]
    assert JOIN_TOKEN not in log.read_text()
    assert not list(tmp_path.glob("certweaver-kubeadm-*/configuration.yaml"))


@pytest.mark.parametrize(
    "failure",
    ["pin", "skip", "endpoint", "node", "role", "file", "key", "address",
     "wrong-node-ip", "duplicate-node-ip", "socket", "extra-phase", "unexpected-taints",
     "missing-taints", "worker-taints", "scheduling-string"],
)
def test_join_rejects_unapproved_discovery_before_invoking_kubeadm(fixture, failure):
    module, kwargs, _, log, _ = fixture
    data = join_envelope("worker" if failure == "worker-taints" else "control-plane")
    registration = data["configuration"]["nodeRegistration"]
    if failure == "pin":
        data["configuration"]["discovery"]["bootstrapToken"]["caCertHashes"] = []
    elif failure == "skip":
        data["configuration"]["discovery"]["bootstrapToken"]["unsafeSkipCAVerification"] = True
    elif failure == "endpoint":
        data["expectedEndpoint"] = "other.example.invalid:6443"
    elif failure == "node":
        data["expectedNode"] = "different"
    elif failure == "role":
        data["expectedRole"] = "worker"
    elif failure == "file":
        data["configuration"]["discovery"]["file"] = {"kubeConfigPath": "/tmp/untrusted"}
    elif failure == "key":
        data["configuration"]["controlPlane"]["certificateKey"] = "bad"
    elif failure == "wrong-node-ip":
        registration["kubeletExtraArgs"][0]["value"] = "10.0.0.99"
    elif failure == "duplicate-node-ip":
        registration["kubeletExtraArgs"].append({"name": "node-ip", "value": "10.0.0.99"})
    elif failure == "socket":
        registration["criSocket"] = "unix:///run/foreign.sock"
    elif failure == "extra-phase":
        data["configuration"]["skipPhases"] = ["preflight"]
    elif failure == "unexpected-taints":
        registration["taints"] = []
    elif failure == "missing-taints":
        data["allowControlPlaneWorkloads"] = True
    elif failure == "worker-taints":
        data["allowControlPlaneWorkloads"] = True
        registration["taints"] = []
    elif failure == "scheduling-string":
        data["allowControlPlaneWorkloads"] = "true"
        registration["taints"] = []
    else:
        data["expectedAddress"] = "10.0.0.99"
    kwargs.pop("config")
    kwargs.pop("upload_certs")
    kwargs["envelope"] = json.dumps(data).encode()
    with pytest.raises(module["BootstrapError"]):
        module["join"](**kwargs)
    assert not records(log)


def test_join_rejects_duplicate_json_keys_before_invoking_kubeadm(fixture):
    module, kwargs, _, log, _ = fixture
    kwargs.pop("config")
    kwargs.pop("upload_certs")
    kwargs["envelope"] = b'{"expectedNode":"first","expectedNode":"second"}'
    with pytest.raises(module["BootstrapError"], match="Duplicate"):
        module["join"](**kwargs)
    assert not records(log)


@pytest.mark.skipif(not os.environ.get("CERTWEAVER_TEST_KUBEADM"), reason="Trusted kubeadm needed")
def test_pinned_real_kubeadm_can_run_through_open_file_descriptor():
    module = runpy.run_path(str(project_root() / "roles/kubeadm_bootstrap/files/bootstrap.py"))
    executable = os.environ["CERTWEAVER_TEST_KUBEADM"]
    with open(executable, "rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    result = module["_run_pinned"](executable, digest, ["version", "-o", "short"], capture=True)
    assert result.returncode == 0
    assert result.stdout.strip() == "v1.34.0"


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible required")
@pytest.mark.parametrize("operation", ["bootstrap", "join"])
@pytest.mark.parametrize(
    "scenario",
    [
        "run",
        "ha-run",
        "check",
        "unauthorized",
        "helper-fails",
        "wrong-init",
        "runtime-fails",
        "cri-fails",
        "binary-fails",
        "single-schedulable",
        "single-with-worker",
    ],
)
def test_ansible_wrapper_keeps_secret_private_and_removes_helper(tmp_path, scenario, operation):
    if operation == "join" and scenario in {
        "wrong-init",
        "ha-run",
        "single-schedulable",
        "single-with-worker",
    }:
        pytest.skip("Bootstrap configuration validation is not used by join")
    tasks = yaml.safe_load(
        (project_root() / f"roles/kubeadm_{operation}/tasks/main.yml").read_text(encoding="utf-8")
    )
    # The real preflight role is exercised independently against synthetic facts.
    preflight_index = 2 if operation == "bootstrap" else 1
    tasks[preflight_index] = {
        "name": "Synthetic preflight",
        "ansible.builtin.debug": {"msg": "passed"},
    }
    # Runtime prerequisites are also tested independently with isolated sockets.
    tasks[preflight_index + 1] = {
        "name": "Synthetic runtime preflight",
        "ansible.builtin.assert": {"that": [scenario != "runtime-fails"]},
    }
    tasks[preflight_index + 2] = {
        "name": "Synthetic CRI health check",
        "ansible.builtin.assert": {"that": [scenario != "cri-fails"]},
    }
    tasks[preflight_index + 3] = {
        "name": "Synthetic binary preflight",
        "ansible.builtin.assert": {"that": [scenario != "binary-fails"]},
    }
    block = tasks[preflight_index + 4]["block"]
    block[0]["ansible.builtin.tempfile"]["path"] = str(tmp_path)
    fake = tmp_path / "bootstrap.py"
    secret = JOIN_TOKEN
    fake.write_text(
        "import os, pathlib, sys\n"
        "data = sys.stdin.buffer.read()\n"
        f"assert {secret.encode()!r} in data\n"
        f"assert {secret.encode()!r} not in str(sys.argv).encode()\n"
        "pathlib.Path(os.environ['FAKE_MARKER']).write_text('called')\n"
        "print(data.decode())\n"
        "sys.exit(1 if os.environ.get('FAKE_FAILURE') else 0)\n",
        encoding="utf-8",
    )
    block[1]["ansible.builtin.copy"]["src"] = str(fake)
    block[1]["ansible.builtin.copy"].pop("owner")
    block[1]["ansible.builtin.copy"].pop("group")
    block[2]["ansible.builtin.command"]["argv"][0] = sys.executable
    service = block[3].pop("ansible.builtin.systemd_service")
    assert service == {"name": "kubelet.service", "enabled": True}
    block[3]["ansible.builtin.copy"] = {
        "dest": str(tmp_path / "kubelet-enabled"),
        "content": service["name"],
        "mode": "0600",
    }
    role_root = tmp_path / "roles" / f"kubeadm_{operation}"
    (role_root / "tasks").mkdir(parents=True)
    tasks_file = role_root / "tasks" / "main.yml"
    tasks_file.write_text(yaml.safe_dump(tasks), encoding="utf-8")
    if operation == "bootstrap":
        (role_root / "filter_plugins").mkdir()
        shutil.copyfile(
            project_root() / "roles/kubeadm_bootstrap/filter_plugins/kubeadm.py",
            role_root / "filter_plugins/kubeadm.py",
        )
    profile = yaml.safe_load(
        (project_root() / "examples/kubeadm/preflight.example.yml").read_text()
    )
    if scenario != "ha-run":
        profile["nodes"] = profile["nodes"][:1]
        profile["loadBalancer"] = {"type": "none", "endpoint": "192.0.2.11", "port": 6443}
    profile["allowControlPlaneWorkloads"] = scenario in {"single-schedulable", "single-with-worker"}
    init = render_init(profile, secret, "b" * 64 if scenario == "ha-run" else None).replace(
        "kubeadm-01", "localhost"
    )
    if scenario == "wrong-init":
        init = init.replace("10.244.0.0/16", "10.245.0.0/16")
    playbook = tmp_path / "fixture.yml"
    playbook.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Exercise bootstrap wrapper with synthetic helper",
                    "hosts": "localhost",
                    "connection": "local",
                    "gather_facts": False,
                    "become": False,
                    "vars": {
                        "ansible_python_interpreter": sys.executable,
                        "certweaver_kubeadm_bootstrap_authorized": scenario != "unauthorized",
                        "certweaver_kubeadm_binary": "/fake/kubeadm",
                        "certweaver_kubeadm_binary_sha256": "a" * 64,
                        "certweaver_kubeadm_expected_version": "v1.34.0",
                        "certweaver_kubeadm_upload_certs": scenario == "ha-run",
                        "certweaver_kubeadm_init_configuration": init,
                        "certweaver_kubeadm_join_authorized": scenario != "unauthorized",
                        "certweaver_kubeadm_join_configuration": join_envelope()["configuration"],
                        "certweaver_kubeadm_expected_endpoint": "192.0.2.11:6443"
                        if operation == "bootstrap" and scenario != "ha-run"
                        else "api.example.invalid:6443",
                        "certweaver_kubeadm_expected_ca_pin": "sha256:" + "a" * 64,
                        "certweaver_kubeadm_expected_role": "worker",
                        "certweaver_kubeadm_expected_address": "192.0.2.11"
                        if operation == "bootstrap"
                        else "10.0.0.12",
                        "certweaver_kubeadm_expected_san": "api.example.invalid"
                        if scenario == "ha-run"
                        else "192.0.2.11",
                        "certweaver_kubeadm_pod_cidr": "10.244.0.0/16",
                        "certweaver_kubeadm_service_cidr": "10.96.0.0/16",
                        "certweaver_kubeadm_allow_control_plane_workloads": profile[
                            "allowControlPlaneWorkloads"
                        ],
                        "certweaver_kubeadm_cri_socket": "unix:///run/containerd/containerd.sock",
                    },
                    "tasks": [{"ansible.builtin.include_role": {"name": f"kubeadm_{operation}"}}],
                }
            ]
        ),
        encoding="utf-8",
    )
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    marker = tmp_path / "marker"
    environment = os.environ.copy()
    environment.update(
        {
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_LOCAL_TEMP": str(tmp_path),
            "FAKE_MARKER": str(marker),
            "ANSIBLE_ROLES_PATH": str(tmp_path / "roles"),
            "PYTHONPATH": str(project_root() / "src"),
        }
    )
    environment.pop("ANSIBLE_FILTER_PLUGINS", None)
    if scenario == "helper-fails":
        environment["FAKE_FAILURE"] = "1"
    inventory = tmp_path / "inventory.yml"
    control_planes = {"localhost": {}}
    if scenario == "ha-run":
        control_planes.update({"peer-2": {}, "peer-3": {}})
    all_nodes = dict(control_planes)
    if scenario == "single-with-worker":
        all_nodes["worker-1"] = {}
    inventory.write_text(
        yaml.safe_dump(
            {
                "all": {
                    "children": {
                        "kubeadm_control_planes": {"hosts": control_planes},
                        "kubeadm_nodes": {"hosts": all_nodes},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    command = ["ansible-playbook", "-i", str(inventory), str(playbook)]
    if scenario == "check":
        command.append("--check")
    completed = subprocess.run(
        command, env=environment, capture_output=True, text=True, check=False
    )
    output = completed.stdout + completed.stderr
    assert (completed.returncode == 0) == (
        scenario in {"run", "ha-run", "check", "single-schedulable"}
    ), output
    assert marker.exists() == (scenario in {"run", "ha-run", "helper-fails", "single-schedulable"})
    assert (tmp_path / "kubelet-enabled").exists() == (
        scenario in {"run", "ha-run", "single-schedulable"}
    )
    assert secret not in output
    assert not list(tmp_path.glob("certweaver-kubeadm-helper-*"))
