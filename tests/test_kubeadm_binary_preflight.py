"""Verify Kubernetes binary pins and versions without creating a cluster."""

import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux procfs required")
spec = importlib.util.spec_from_file_location(
    "verify_binaries", project_root() / "roles/kubeadm_binary_preflight/files/verify-binaries.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


@pytest.mark.parametrize("scenario", [
    "valid", "bad-kubeadm-hash", "bad-kubelet-hash", "bad-kubeadm-version",
    "bad-kubelet-version", "unsafe-mode", "symlink", "bad-version", "failed-command",
])
def test_binary_identity_and_version_checks(tmp_path, scenario):
    binaries = {}
    for name in ("kubeadm", "kubelet"):
        path = tmp_path / name
        version = "v1.33.0" if scenario == f"bad-{name}-version" else "v1.34.0"
        expected_args = ["version", "-o", "short"] if name == "kubeadm" else ["--version"]
        output = version if name == "kubeadm" else "Kubernetes " + version
        path.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            f"assert sys.argv[1:] == {expected_args!r}\n"
            f"print({output!r})\n"
            f"sys.exit({1 if scenario == 'failed-command' else 0})\n"
        )
        path.chmod(0o777 if scenario == "unsafe-mode" and name == "kubelet" else 0o755)
        binaries[name] = path
    request = {
        "kubeadm": str(binaries["kubeadm"]), "kubelet": str(binaries["kubelet"]),
        "kubeadmSHA256": hashlib.sha256(binaries["kubeadm"].read_bytes()).hexdigest(),
        "kubeletSHA256": hashlib.sha256(binaries["kubelet"].read_bytes()).hexdigest(),
        "version": "v1.34.0",
    }
    if scenario in {"bad-kubeadm-hash", "bad-kubelet-hash"}:
        request[scenario.removeprefix("bad-").replace("-hash", "SHA256")] = "0" * 64
    if scenario == "symlink":
        link = tmp_path / "link"
        link.symlink_to(binaries["kubelet"])
        request["kubelet"] = str(link)
    if scenario == "bad-version":
        request["version"] = "latest"
    if scenario == "valid":
        module.verify(request)
    else:
        with pytest.raises(module.VerificationError):
            module.verify(request)


@pytest.mark.skipif(
    not os.environ.get("CERTWEAVER_TEST_KUBEADM"), reason="Trusted kubeadm required"
)
def test_real_kubeadm_version_probe(tmp_path):
    binary = tmp_path / "kubeadm"
    shutil.copyfile(os.environ["CERTWEAVER_TEST_KUBEADM"], binary)
    binary.chmod(0o755)
    module.check_binary(str(binary), hashlib.sha256(binary.read_bytes()).hexdigest(),
                        ["version", "-o", "short"], "v1.34.0")


@pytest.mark.skipif(
    not os.environ.get("CERTWEAVER_TEST_KUBELET"), reason="Trusted kubelet required"
)
def test_real_kubelet_version_probe(tmp_path):
    binary = tmp_path / "kubelet"
    shutil.copyfile(os.environ["CERTWEAVER_TEST_KUBELET"], binary)
    binary.chmod(0o755)
    module.check_binary(str(binary), hashlib.sha256(binary.read_bytes()).hexdigest(),
                        ["--version"], "Kubernetes v1.34.0")


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible required")
@pytest.mark.parametrize("scenario", ["valid", "failure", "check", "service-bad",
                                      "service-stale", "service-missing", "two-exec"])
def test_binary_ansible_wrapper_cleans_up(tmp_path, scenario):
    root = project_root()
    tasks = yaml.safe_load((root / "roles/kubeadm_binary_preflight/tasks/main.yml").read_text())
    block = next(task["block"] for task in tasks if "block" in task)
    systemctl = tmp_path / "systemctl.py"
    systemctl.write_text(
        "import os, sys\n"
        "kind, scenario = sys.argv[1], os.environ['SCENARIO']\n"
        "if kind == 'load': print('not-found' if scenario == 'service-missing' else 'loaded')\n"
        "elif kind == 'reload': print('yes' if scenario == 'service-stale' else 'no')\n"
        "else:\n"
        "    path = '/wrong/kubelet' if scenario == 'service-bad' else '/fake/kubelet'\n"
        "    item = '{ path=' + path + ' ; argv[]=' + path + ' ; status=0/0 }'\n"
        "    print(item + (' ' + item if scenario == 'two-exec' else ''))\n"
    )
    command_names = {
        "Inspect the loaded kubelet service state": "load",
        "Inspect whether the kubelet service needs a daemon reload": "reload",
        "Inspect the loaded kubelet service executable": "exec",
    }
    for task in tasks:
        if task["name"] in command_names:
            task["ansible.builtin.command"]["argv"] = [
                sys.executable, str(systemctl), command_names[task["name"]]
            ]
    block[0]["ansible.builtin.tempfile"]["path"] = str(tmp_path)
    fake = tmp_path / "fake.py"
    fake.write_text(
        "import json, os, pathlib, sys\n"
        "data = json.load(sys.stdin)\n"
        "assert data['version'] == 'v1.34.0'\n"
        "pathlib.Path(os.environ['MARKER']).write_text('called')\n"
        "print('synthetic-private-detail')\n"
        "sys.exit(1 if os.environ['SCENARIO'] == 'failure' else 0)\n"
    )
    copy = block[1]["ansible.builtin.copy"]
    copy.update(src=str(fake))
    copy.pop("owner")
    copy.pop("group")
    block[2]["ansible.builtin.command"]["argv"][0] = sys.executable
    taskfile = tmp_path / "tasks.yml"
    taskfile.write_text(yaml.safe_dump(tasks, sort_keys=False))
    play = tmp_path / "play.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"ansible_python_interpreter": sys.executable,
                 "certweaver_kubeadm_binary": "/fake/kubeadm",
                 "certweaver_kubeadm_binary_sha256": "a" * 64,
                 "certweaver_kubelet_binary": "/fake/kubelet",
                 "certweaver_kubelet_binary_sha256": "b" * 64,
                 "certweaver_kubeadm_expected_version": "v1.34.0"},
        "tasks": [{"ansible.builtin.import_tasks": str(taskfile)}],
    }]))
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n")
    marker = tmp_path / "marker"
    env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(tmp_path / "ansible"),
               MARKER=str(marker), SCENARIO=scenario)
    command = ["ansible-playbook", "-i", "localhost,", str(play)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=120)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (scenario in {"valid", "check"}), output
    assert marker.exists() == (scenario in {"valid", "failure"})
    assert "synthetic-private-detail" not in output
    assert not list(tmp_path.glob("certweaver-binary-verifier-*"))


@pytest.mark.skipif(
    not os.environ.get("CERTWEAVER_TEST_SYSTEMD") or not shutil.which("ansible-playbook"),
    reason="Opt-in local systemd test required",
)
def test_loaded_real_systemd_service_exec_format(tmp_path):
    unit = "systemd-logind.service"
    result = subprocess.run(
        ["systemctl", "show", "--property=ExecStart", "--value", unit],
        capture_output=True, text=True, check=True, timeout=15,
    )
    match = re.match(r"^\{ path=([^ ;]+) ; argv\[\]=", result.stdout.strip())
    assert match, result.stdout
    tasks = yaml.safe_load(
        (project_root() / "roles/kubeadm_binary_preflight/tasks/main.yml").read_text()
    )[:5]
    for task in tasks:
        if "ansible.builtin.command" in task:
            task["ansible.builtin.command"]["argv"][-1] = unit
    taskfile = tmp_path / "tasks.yml"
    taskfile.write_text(yaml.safe_dump(tasks, sort_keys=False))
    play = tmp_path / "play.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"ansible_python_interpreter": sys.executable,
                 "certweaver_kubeadm_binary": "/fake/kubeadm",
                 "certweaver_kubeadm_binary_sha256": "a" * 64,
                 "certweaver_kubelet_binary": match.group(1),
                 "certweaver_kubelet_binary_sha256": "b" * 64,
                 "certweaver_kubeadm_expected_version": "v1.34.0"},
        "tasks": [{"ansible.builtin.import_tasks": str(taskfile)}],
    }]))
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n")
    env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(tmp_path / "ansible"))
    completed = subprocess.run(["ansible-playbook", "-i", "localhost,", str(play), "--check"],
                               capture_output=True, text=True, env=env, timeout=120)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "changed=0" in completed.stdout
