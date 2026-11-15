from __future__ import annotations

import json
import runpy
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.registry import project_root

tools = runpy.run_path(str(project_root() / "scripts/check-managed-strategy.py"))
POSITIONS = [
    (name, index)
    for name in tools["MANAGED_PLAYBOOKS"]
    for index, _ in enumerate(tools["load"](project_root() / f"playbooks/{name}.yml"))
]


def test_all_managed_plays_pin_the_builtin_strategy_and_fatal_failure_policy():
    tools["guard"](project_root())


@pytest.mark.parametrize("filename,index", POSITIONS)
@pytest.mark.parametrize("change", ["missing", "free"])
def test_no_managed_phase_can_inherit_or_select_nonfatal_scheduling(
    tmp_path, filename, index, change
):
    shutil.copytree(project_root() / "playbooks", tmp_path / "playbooks")
    tools["guard"](tmp_path)
    path = tmp_path / f"playbooks/{filename}.yml"
    plays = tools["load"](path)
    if change == "missing":
        del plays[index]["strategy"]
    else:
        plays[index]["strategy"] = "free"
    path.write_text(yaml.safe_dump(plays), encoding="utf-8")
    with pytest.raises(ValueError, match="built-in linear strategy"):
        tools["guard"](tmp_path)


@pytest.mark.parametrize("strategy", ["linear", "{{ requested_strategy }}"])
def test_strategy_is_literal_and_uses_the_builtin_namespace(tmp_path, strategy):
    shutil.copytree(project_root() / "playbooks", tmp_path / "playbooks")
    path = tmp_path / "playbooks/rke2-ha.yml"
    plays = tools["load"](path)
    plays[0]["strategy"] = strategy
    path.write_text(yaml.safe_dump(plays), encoding="utf-8")
    with pytest.raises(ValueError, match="built-in linear strategy"):
        tools["guard"](tmp_path)


@pytest.mark.parametrize("change", ["github-missing", "github-conditional", "gitlab-missing"])
def test_managed_strategy_execution_is_required_in_both_ci_providers(tmp_path, change):
    root = project_root()
    shutil.copytree(root / ".github", tmp_path / ".github")
    shutil.copytree(root / "ci", tmp_path / "ci")
    shutil.copyfile(root / ".gitlab-ci.yml", tmp_path / ".gitlab-ci.yml")
    workflows = runpy.run_path(str(root / "scripts/check-release-workflows.py"))
    assert workflows["check_workflows"](tmp_path) == []
    if change.startswith("github"):
        path = tmp_path / ".github/workflows/ci.yml"
        document = workflows["load"](path)
        steps = document["jobs"]["test"]["steps"]
        selected = next(s for s in steps if "check-managed-strategy.py" in s.get("run", ""))
        if change == "github-missing":
            steps.remove(selected)
        else:
            selected["if"] = "false"
    else:
        path = tmp_path / ".gitlab-ci.yml"
        document = workflows["load"](path)
        document["lint-test"]["script"] = [
            s for s in document["lint-test"]["script"] if "check-managed-strategy.py" not in s
        ]
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    assert any("check-managed-strategy.py" in e for e in workflows["check_workflows"](tmp_path))


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Linux Ansible required")
@pytest.mark.parametrize("case", ["valid", "wrong-prefix", "wrong-address", "invalid-auth"])
def test_managed_vip_host_preflight_checks_the_reviewed_interface(tmp_path, case, monkeypatch):
    auth = tmp_path / "credential"
    auth.write_text(
        "fiction1\nunexpected directive" if case == "invalid-auth" else "fiction1-safe\n",
        encoding="utf-8",
    )
    source = project_root() / "roles/haproxy_keepalived/tasks/main.yml"
    preflight = tools["load"](source)[:5]
    argv = preflight[3]["ansible.builtin.command"]["argv"]
    assert argv == ["/usr/sbin/ip", "-j", "-4", "address", "show", "dev",
                    "{{ certweaver_node_interface }}"]
    # Replace the host probe with its iproute2 JSON shape. All actual mutations are excluded.
    interface = [{"addr_info": [{
        "local": "192.0.2.99" if case == "wrong-address" else "192.0.2.10",
        "prefixlen": 25 if case == "wrong-prefix" else 24,
    }]}]
    preflight[3]["ansible.builtin.command"]["argv"] = [
        sys.executable, "-c", "import json,sys; print(json.dumps(json.loads(sys.argv[1])))",
        json.dumps(interface),
    ]
    playbook = tmp_path / "test.yml"
    playbook.write_text(yaml.safe_dump([{
        "name": "Validate managed VIP inputs using local fixtures",
        "hosts": "fixture", "connection": "local", "gather_facts": False, "become": False,
        "vars": {
            "ansible_host": "192.0.2.10",
            "ansible_python_interpreter": sys.executable,
            "certweaver_keepalived_auth_file": str(auth),
            "certweaver_node_interface": "eth1",
            "certweaver_vip": "192.0.2.50",
            "certweaver_vip_prefix_length": 24,
        },
        "tasks": preflight,
    }]), encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    monkeypatch.setenv("ANSIBLE_CONFIG", str(config))
    result = subprocess.run(
        ["ansible-playbook", "-i", "fixture,", "--check", str(playbook)],
        cwd=tmp_path, capture_output=True, text=True, check=False, timeout=60,
    )
    log = result.stdout + result.stderr
    assert (result.returncode == 0) == (case == "valid"), log
    assert "fiction1" not in log
    if case == "valid":
        assert "changed=0" in log
    elif case != "invalid-auth":
        assert "must be present on the selected interface" in log


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Linux Ansible required")
@pytest.mark.parametrize("product", ["rke2", "k3s"])
@pytest.mark.parametrize("case", ["managed", "external", "unmanaged-firewall"])
def test_coordination_vip_firewall_admits_cluster_servers_only(
    tmp_path, product, case, monkeypatch,
):
    from certweaver.config import load_config
    from certweaver.render import inventory_from_config

    config = load_config(project_root() / f"examples/configs/{product}-ha.yml")
    platform = config["spec"]["platform"]
    node_addresses = ["192.0.2.11", "192.0.2.12", "192.0.2.13"]
    for node, address in zip(platform["nodes"], node_addresses, strict=True):
        node["address"] = address
    platform["vip"]["address"] = "192.0.2.50"
    platform["vip"]["ports"].update(registration=19446, api=18443)
    platform["network"]["managementCidrs"] = ["198.51.100.10/32"]
    platform["network"]["manageFirewalld"] = case != "unmanaged-firewall"
    platform["loadBalancer"].update(enabled=case != "external", colocated=case != "external")

    data = inventory_from_config(config)
    inventory = tmp_path / "inventory.yml"
    inventory.write_text(yaml.safe_dump(data), encoding="utf-8")
    tasks = tools["load"](project_root() / "roles/common/tasks/main.yml")
    task_name = "Permit cluster servers to reach the managed coordination VIP ports"
    task = next(task for task in tasks if task["name"] == task_name)
    options = task.pop("ansible.posix.firewalld")
    assert options["state"] == "enabled" and options["permanent"] and options["immediate"]
    # Evaluate the shipped rule, loop and conditions without invoking the firewall module.
    task["ansible.builtin.debug"] = {"msg": options["rich_rule"]}
    playbook = tmp_path / "fixture.yml"
    playbook.write_text(yaml.safe_dump([{
        "name": "Inspect the actual coordination firewall task",
        "hosts": "cluster_bootstrap",
        "connection": "local",
        "gather_facts": False,
        "tasks": [task],
    }]), encoding="utf-8")
    ansible_config = tmp_path / "ansible.cfg"
    ansible_config.write_text("[defaults]\n", encoding="utf-8")
    monkeypatch.setenv("ANSIBLE_CONFIG", str(ansible_config))
    result = subprocess.run(
        ["ansible-playbook", "-i", str(inventory), "--check", str(playbook)],
        cwd=tmp_path, capture_output=True, text=True, check=True, timeout=30,
    )
    actual = [
        line.split('"msg": ', 1)[1] for line in result.stdout.splitlines()
        if '"msg": ' in line
    ]
    rules = [json.loads(line.rstrip(",")) for line in actual]
    ports = [19446, 18443] if product == "rke2" else [19446]
    assert rules == ([
        f'rule family="ipv4" source address="{address}/32" destination address="192.0.2.50/32" '
        f'port port="{port}" protocol="tcp" accept'
        for address in node_addresses for port in ports
    ] if case == "managed" else [])
    assert "changed=0" in result.stdout
