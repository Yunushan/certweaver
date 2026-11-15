"""Exercise the read-only preflight role against isolated synthetic host facts."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"),
    reason="The real Ansible fixture requires a Linux controller",
)


def test_rendered_inventory_is_accepted_by_real_ansible(tmp_path: Path):
    root = project_root()
    profile = root / "examples/kubeadm/preflight.example.yml"
    environment = os.environ.copy()
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    environment["ANSIBLE_CONFIG"] = str(config)
    environment["PYTHONPATH"] = str(root / "src")
    rendered = subprocess.run(
        [sys.executable, "-m", "certweaver.cli", "kubeadm-preflight-inventory", "-c", str(profile)],
        capture_output=True,
        text=True,
        env=environment,
        check=True,
    )
    inventory = tmp_path / "inventory.yml"
    inventory.write_text(rendered.stdout, encoding="utf-8")
    listing = subprocess.run(
        ["ansible-inventory", "-i", str(inventory), "--list"],
        capture_output=True,
        text=True,
        env=environment,
        check=True,
    )
    parsed = json.loads(listing.stdout)
    assert set(parsed["kubeadm_nodes"]["hosts"]) == {"kubeadm-01", "kubeadm-02", "kubeadm-03"}
    assert parsed["_meta"]["hostvars"]["kubeadm-03"]["certweaver_kubeadm_expected_os"] == (
        "ubuntu-26.04"
    )


@pytest.mark.parametrize(
    ("source", "fault"), [("preinstalled", None), ("preinstalled", "digest"),
                          ("preinstalled", "mode"), ("packages", None), ("packages", "missing")]
)
def test_preparation_checks_only_baseline_tools_in_check_mode(tmp_path, source, fault):
    root = project_root()
    tasks = yaml.safe_load(
        (root / "roles/kubeadm_bootstrap/tasks/review-host-tools.yml").read_text(encoding="utf-8")
    )
    # Verify actual filesystem checks with disposable files owned by the fixture user.
    tasks[0]["block"][2]["ansible.builtin.assert"]["that"][3] = f"item.stat.uid == {os.geteuid()}"
    tasks[1].pop("ansible.builtin.include_role")
    tasks[1]["ansible.builtin.debug"] = {"msg": "would check loaded kubelet unit"}
    tasks_path = tmp_path / "review.yml"
    tasks_path.write_text(yaml.safe_dump(tasks), encoding="utf-8")
    variables = {"ansible_python_interpreter": sys.executable}
    if source == "packages":
        variables["certweaver_kubeadm_packages"] = {}
    tool_fields = [("etcdctl_path", "etcdctl_sha256"), ("openssl_path", "openssl_sha256")]
    if source == "preinstalled":
        tool_fields.extend([
            ("kubeadm_binary", "kubeadm_binary_sha256"),
            ("kubelet_binary", "kubelet_binary_sha256"),
            ("kubectl_path", "kubectl_sha256"),
            ("kubeadm_crictl_path", "kubeadm_crictl_sha256"),
        ])
    for path_field, hash_field in tool_fields:
        tool = tmp_path / path_field
        if fault != "missing" or path_field != "etcdctl_path":
            tool.write_bytes(b"fixture tool")
            tool.chmod(0o775 if fault == "mode" and path_field == "kubectl_path" else 0o755)
        variables[f"certweaver_{path_field}"] = str(tool)
        variables[f"certweaver_{hash_field}"] = (
            "0" * 64 if fault == "digest" and path_field == "kubeadm_crictl_path"
            else hashlib.sha256(b"fixture tool").hexdigest()
        )
    play_path = tmp_path / "play.yml"
    play_path.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "become": False, "gather_facts": False,
        "vars": variables, "tasks": [{"ansible.builtin.import_tasks": str(tasks_path)}],
    }]), encoding="utf-8")
    inventory = tmp_path / "inventory.yml"
    inventory.write_text("kubeadm_bootstrap:\n  hosts:\n    localhost:\n", encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    result = subprocess.run(
        ["ansible-playbook", "-i", str(inventory), str(play_path), "--check"],
        env={**os.environ, "ANSIBLE_CONFIG": str(config)},
        capture_output=True, text=True, timeout=60,
    )
    output = result.stdout + result.stderr
    if fault:
        assert result.returncode != 0, output
        assert "A required baseline tool is missing, unsafe, or differs" in output
    else:
        assert result.returncode == 0, output
        assert "changed=0" in output
        assert ("would check loaded kubelet unit" in output) == (source == "preinstalled")


@pytest.mark.parametrize(
    ("os_name", "scenario", "check_mode"),
    [
        ("rocky-10", "clean", False),
        ("ubuntu-26.04", "clean", True),
        ("rocky-10", "wrong-os", False),
        ("ubuntu-26.04", "wrong-address", False),
        ("rocky-10", "swap", True),
        ("ubuntu-26.04", "existing-state", False),
        ("ubuntu-26.04", "empty-package-directory", True),
        ("ubuntu-26.04", "hidden-state", False),
        ("rocky-10", "symlink-directory", False),
        ("rocky-10", "writable-directory", True),
        ("rocky-10", "preparation-inspection", True),
        ("ubuntu-26.04", "preparation-foreign-state", False),
    ],
)
def test_real_preflight_role_with_synthetic_node(tmp_path: Path, os_name, scenario, check_mode):
    tasks = yaml.safe_load(
        (project_root() / "roles/kubeadm_preflight/tasks/main.yml").read_text(encoding="utf-8")
    )
    swaps = tmp_path / "swaps"
    swaps.write_text("Filename Type Size Used Priority\n", encoding="utf-8")
    if scenario == "swap":
        swaps.write_text(swaps.read_text() + "/swapfile file 4096 0 -2\n", encoding="utf-8")
    tasks[3]["ansible.builtin.command"]["argv"][1] = str(swaps)
    etcd_dir = tmp_path / "etcd"
    tasks[5]["ansible.builtin.stat"]["path"] = str(etcd_dir)
    config_dir = tmp_path / "kubernetes"
    tasks[7]["loop"] = [str(config_dir), str(tmp_path / "cni"), str(tmp_path / "kubelet")]
    if os.geteuid() != 0:
        # Exercise the same checks on a controller-owned disposable path.
        tasks[8]["ansible.builtin.assert"]["that"][2:4] = [
            f"item.stat.uid == {os.geteuid()}",
            f"item.stat.gid == {os.getegid()}",
        ]
    if scenario == "existing-state":
        etcd_dir.mkdir()
    elif scenario in {"empty-package-directory", "hidden-state", "writable-directory",
                      "preparation-inspection", "preparation-foreign-state"}:
        config_dir.mkdir()
        mode = 0o755 if scenario in {"empty-package-directory", "hidden-state"} else 0o775
        config_dir.chmod(mode)
        if scenario in {"hidden-state", "preparation-foreign-state"}:
            (config_dir / ".old-config").touch()
    elif scenario == "symlink-directory":
        target = tmp_path / "real-config"
        target.mkdir()
        config_dir.symlink_to(target)
    tasks_file = tmp_path / "tasks.yml"
    tasks_file.write_text(yaml.safe_dump(tasks), encoding="utf-8")
    rocky = os_name == "rocky-10"
    facts = {
        "distribution": "Rocky" if rocky else "Ubuntu",
        "distribution_major_version": "10" if rocky else "26",
        "distribution_version": "10.0" if rocky else "26.04",
        "service_mgr": "systemd",
        "architecture": "x86_64",
        "all_ipv4_addresses": ["192.0.2.12" if scenario == "wrong-address" else "192.0.2.11"],
    }
    if scenario == "wrong-os":
        facts["distribution_major_version"] = "9"
    playbook = tmp_path / "fixture.yml"
    playbook.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Exercise preflight with synthetic facts and isolated paths",
                    "hosts": "localhost",
                    "connection": "local",
                    "gather_facts": False,
                    "become": False,
                    "vars": {
                        "ansible_python_interpreter": sys.executable,
                        "ansible_facts": facts,
                        "certweaver_kubeadm_expected_os": os_name,
                        "certweaver_kubeadm_expected_address": "192.0.2.11",
                        "certweaver_kubeadm_preparation_inspection": (
                            scenario.startswith("preparation-")
                        ),
                    },
                    "tasks": [{"ansible.builtin.import_tasks": str(tasks_file)}],
                }
            ]
        ),
        encoding="utf-8",
    )
    environment = os.environ.copy()
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    environment.update({"ANSIBLE_CONFIG": str(config), "ANSIBLE_LOCAL_TEMP": str(tmp_path)})
    command = ["ansible-playbook", "-i", "localhost,", str(playbook)]
    if check_mode:
        command.append("--check")
    completed = subprocess.run(
        command, capture_output=True, text=True, env=environment, check=False
    )
    output = completed.stdout + completed.stderr
    if scenario in {"clean", "empty-package-directory", "preparation-inspection"}:
        assert completed.returncode == 0, output
        assert "changed=0" in output
    else:
        assert completed.returncode != 0, output
        expected = {
            "wrong-os": "does not match",
            "wrong-address": "not assigned",
            "swap": "Active swap",
            "existing-state": "Existing Kubernetes",
            "hidden-state": "Existing Kubernetes or CNI configuration",
            "symlink-directory": "unsafe ownership, permissions or file type",
            "writable-directory": "unsafe ownership, permissions or file type",
            "preparation-foreign-state": "Existing Kubernetes or CNI configuration",
        }
        assert expected[scenario] in output
