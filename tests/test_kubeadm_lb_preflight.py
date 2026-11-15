"""Run the real load-balancer preflight against isolated synthetic host state."""

import hashlib
import os
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.kubeadm import preflight_inventory
from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"),
    reason="Linux Ansible required",
)


@pytest.mark.parametrize(
    "scenario",
    ["clean", "check", "wrong-prefix", "nonlocal-disabled", "wrong-pin", "existing-file",
     "active-service", "occupied-port", "wrong-interface", "unsafe-parent", "missing-systemctl",
     "unsafe-systemctl"],
)
def test_load_balancer_preflight_rejects_unsafe_host_state(tmp_path, scenario):
    root = project_root()
    profile = yaml.safe_load((root / "examples/kubeadm/managed-ha.example.yml").read_text())
    inventory = preflight_inventory(profile)
    inventory["all"]["vars"].update({
        "ansible_connection": "local", "ansible_python_interpreter": sys.executable,
    })
    node = inventory["all"]["children"]["kubeadm_nodes"]["hosts"]["kubeadm-01"]
    if scenario == "wrong-interface":
        node["certweaver_kubeadm_lb_interface"] = "eth1"
    digest = hashlib.sha256(b"synthetic executable\n").hexdigest()
    inventory["all"]["vars"].update({
        "certweaver_kubeadm_lb_haproxy_sha256": "0" * 64 if scenario == "wrong-pin" else digest,
        "certweaver_kubeadm_lb_keepalived_sha256": digest,
    })
    inventory_path = tmp_path / "inventory.yml"
    inventory_path.write_text(yaml.safe_dump(inventory, sort_keys=False))

    bindir = tmp_path / "usr" / "sbin"
    bindir.mkdir(parents=True)
    for name in ("haproxy", "keepalived"):
        executable = bindir / name
        executable.write_bytes(b"synthetic executable\n")
        executable.chmod(0o755)
    systemctl = tmp_path / "systemctl"
    if scenario != "missing-systemctl":
        systemctl.write_text("synthetic systemctl")
        systemctl.chmod(0o777 if scenario == "unsafe-systemctl" else 0o755)
    existing = tmp_path / "existing-lb"
    if scenario == "existing-file":
        existing.mkdir()
    parent = tmp_path / "certweaver-parent"
    if scenario == "unsafe-parent":
        parent.mkdir(mode=0o777)
        parent.chmod(0o777)
    fake = tmp_path / "fake_command.py"
    fake.write_text(
        "import json, os, sys\n"
        "kind = sys.argv[1]\n"
        "scenario = os.environ['SCENARIO']\n"
        "if kind == 'ip':\n"
        "    print(json.dumps([{'addr_info': [{'local': '192.0.2.11', "
        "'prefixlen': 25 if scenario == 'wrong-prefix' else 24}]}]))\n"
        "elif kind == 'sysctl': print('0' if scenario == 'nonlocal-disabled' else '1')\n"
        "elif kind == 'service': sys.exit(0 if scenario == 'active-service' else 3)\n"
        "elif kind == 'port' and scenario == 'occupied-port': print('LISTEN synthetic')\n"
    )
    tasks = yaml.safe_load((root / "roles/kubeadm_lb_preflight/tasks/main.yml").read_text())
    for task in tasks:
        name = task["name"]
        if name == "Recheck the fresh host platform and address":
            task.pop("ansible.builtin.include_role")
            task["ansible.builtin.debug"] = {"msg": "host preflight tested separately"}
        if name in {"Inspect the approved interface and IPv4 addresses",
                    "Read the existing nonlocal bind setting",
                    "Check for active conflicting load-balancer services",
                    "Inspect the proposed HAProxy listening port"}:
            kind = {"Inspect the approved interface and IPv4 addresses": "ip",
                    "Read the existing nonlocal bind setting": "sysctl",
                    "Check for active conflicting load-balancer services": "service",
                    "Inspect the proposed HAProxy listening port": "port"}[name]
            task["ansible.builtin.command"]["argv"] = [sys.executable, str(fake), kind]
        if name == "Inspect pinned installed load-balancer executables":
            for item in task["loop"]:
                item["path"] = str(bindir / item["path"].rsplit("/", 1)[-1])
        if name == "Inspect system executable directories":
            task["loop"] = [str(bindir.parent), str(bindir)]
        if name == "Inspect the Keepalived health-check executable":
            task["ansible.builtin.stat"]["path"] = str(systemctl)
        if name == "Require a safe systemctl for the Keepalived health check":
            task["ansible.builtin.assert"]["that"] = [
                condition.replace("certweaver_kubeadm_lb_systemctl.stat.uid == 0",
                                  f"certweaver_kubeadm_lb_systemctl.stat.uid == {os.getuid()}")
                for condition in task["ansible.builtin.assert"]["that"]
            ]
        if name in {"Require root-owned executable files matching the approved digests",
                    "Require root-owned non-writable executable directories"}:
            task["ansible.builtin.assert"]["that"] = [
                condition.replace("item.stat.uid == 0", f"item.stat.uid == {os.getuid()}")
                for condition in task["ansible.builtin.assert"]["that"]
            ]
        if name == "Check for existing dedicated load-balancer files":
            task["loop"] = [str(existing), str(tmp_path / "unit1"), str(tmp_path / "unit2")]
        if name == "Inspect the CertWeaver configuration parent":
            task["ansible.builtin.stat"]["path"] = str(parent)
        if name == "Refuse an unsafe pre-existing configuration parent":
            task["ansible.builtin.assert"]["that"] = [
                condition.replace("certweaver_kubeadm_lb_parent.stat.uid == 0",
                                  f"certweaver_kubeadm_lb_parent.stat.uid == {os.getuid()}")
                for condition in task["ansible.builtin.assert"]["that"]
            ]
    taskfile = tmp_path / "tasks.yml"
    taskfile.write_text(yaml.safe_dump(tasks, sort_keys=False))
    plugins = tmp_path / "filter_plugins"
    plugins.mkdir()
    shutil.copy(root / "roles/kubeadm_lb_preflight/filter_plugins/load_balancer.py", plugins)
    play = tmp_path / "play.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "kubeadm-01", "gather_facts": False,
        "tasks": [{"ansible.builtin.import_tasks": str(taskfile)}],
    }]))
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n")
    env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(tmp_path / "ansible"),
               PYTHONPATH=str(root / "src"), SCENARIO=scenario)
    command = ["ansible-playbook", "-i", str(inventory_path), str(play)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=120)
    output = result.stdout + result.stderr
    if scenario in {"clean", "check"}:
        assert result.returncode == 0, output
        assert "changed=0" in output
    else:
        assert result.returncode != 0, output
        expected = {
            "wrong-prefix": "approved address and prefix",
            "nonlocal-disabled": "Configure and review net.ipv4.ip_nonlocal_bind",
            "wrong-pin": "does not match its pin",
            "existing-file": "Existing dedicated load-balancer files",
            "active-service": "service is active",
            "occupied-port": "port is already in use",
            "wrong-interface": "host identity does not match",
            "unsafe-parent": "configuration parent is unsafe",
            "missing-systemctl": "health-check executable is missing or unsafe",
            "unsafe-systemctl": "health-check executable is missing or unsafe",
        }
        assert expected[scenario] in output
