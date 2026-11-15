"""Exercise bootstrap playbook ordering with synthetic local roles only."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.kubeadm import preflight_inventory
from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"), reason="Linux Ansible required"
)


@pytest.mark.parametrize(
    "scenario", ["healthy", "bootstrap-fails", "check", "unauthorized", "wrong-role",
                 "duplicate-id", "invalid-id", "preflight-fails", "wrong-security",
                 "no-forwarding", "cgroup-v1", "nftables", "nftables-old-kernel",
                 "nftables-old-tool", "cidr-overlap", "missing-peer-route", "local-peer-route",
                 "low-memory", "low-cpu", "storage-read-only",
                 "clock-ahead", "clock-behind", "clock-malformed", "occupied-port",
                 "runtime-fails", "cri-fails",
                 "cni-fails", "binary-fails", "cni-real-valid", "cni-real-bad", "cni-real-check",
                 "limited"]
)
def test_bootstrap_sequence_has_lock_and_fails_closed(tmp_path, scenario):
    root = project_root()
    profile = yaml.safe_load((root / "examples/kubeadm/preflight.example.yml").read_text())
    profile["nodes"].append({
        "name": "kubeadm-worker", "address": "192.0.2.14", "role": "worker", "os": "ubuntu-26.04",
    })
    inventory = preflight_inventory(profile)
    inventory["all"]["vars"].update(
        {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
            "certweaver_kubeadm_orchestration_authorized": scenario != "unauthorized",
        }
    )
    if scenario.startswith("nftables"):
        inventory["all"]["vars"]["certweaver_kubeadm_proxy_mode"] = "nftables"
    if scenario.startswith("cni-real-"):
        image = "registry.example.invalid/network/agent@sha256:" + "a" * 64
        manifest = yaml.safe_dump({"apiVersion": "apps/v1", "kind": "DaemonSet",
                                   "metadata": {"name": "cni"}, "spec": {"template": {
                                       "spec": {"containers": [{"name": "agent", "image": image}]}
                                   }}})
        manifest_path = tmp_path / "manifest.yml"
        manifest_path.write_text(manifest)
        inventory["all"]["vars"].update({
            "certweaver_kubeadm_cni_authorized": True,
            "certweaver_kubeadm_cni_manifest_path": str(manifest_path),
            "certweaver_kubeadm_cni_manifest_sha256": "0" * 64 if scenario == "cni-real-bad"
            else hashlib.sha256(manifest.encode()).hexdigest(),
            "certweaver_kubeadm_cni_approved_images": [image],
        })
    if scenario == "wrong-role":
        inventory["all"]["children"]["kubeadm_nodes"]["hosts"]["kubeadm-01"][
            "certweaver_kubeadm_expected_role"
        ] = "worker"
    inv = tmp_path / "inventory.yml"
    inv.write_text(yaml.safe_dump(inventory), encoding="utf-8")
    play = yaml.safe_load((root / "playbooks/kubeadm-bootstrap.yml").read_text())
    for section in play:
        section["gather_facts"] = False
        section["become"] = False
    play[0]["vars"] = {
        "ansible_facts": {
            "memtotal_mb": "{{ 1699 if inventory_hostname == 'kubeadm-02' and "
                           "lookup('env', 'SCENARIO') == 'low-memory' else 2048 }}",
            "kernel": "5.12.18-test" if scenario == "nftables-old-kernel" else "6.17.0-test",
        },
    }
    identity = tmp_path / "machine.py"
    identity.write_text(
        "import os, sys\n"
        "node = sys.argv[1]\n"
        "scenario = os.environ.get('SCENARIO')\n"
        "value = {'kubeadm-01': '1', 'kubeadm-02': '2', 'kubeadm-03': '3', "
        "'kubeadm-worker': '4'}[node]\n"
        "if scenario == 'duplicate-id': value = '1'\n"
        "print('uninitialized' if scenario == 'invalid-id' else value * 32)\n"
    )
    platform_tasks = yaml.safe_load(
        (root / "roles/kubeadm_bootstrap/tasks/preflight-hosts.yml").read_text()
    )
    identity_task = next(task for task in platform_tasks if "register" in task
                         and task["register"] == "certweaver_kubeadm_machine_id")
    identity_task["ansible.builtin.command"]["argv"] = [
        sys.executable, str(identity), "{{ inventory_hostname }}"
    ]
    for task in platform_tasks:
        if task.get("register") == "certweaver_kubeadm_cpus":
            task["ansible.builtin.command"]["argv"] = [
                sys.executable, "-c",
                "import os, sys; print(1 if sys.argv[1] == 'kubeadm-02' "
                "and os.environ['SCENARIO'] == 'low-cpu' else 2)",
                "{{ inventory_hostname }}",
            ]
        if task.get("register") == "certweaver_kubeadm_host_clock":
            task["ansible.builtin.command"]["argv"] = [
                sys.executable, "-c",
                "import os, sys, time; scenario = os.environ['SCENARIO'] "
                "if sys.argv[1] == 'kubeadm-02' else 'healthy'; "
                "offset = {'clock-ahead': 300, 'clock-behind': -300}.get(scenario, 0); "
                "print('broken' if scenario == 'clock-malformed' else int(time.time()) + offset)",
                "{{ inventory_hostname }}",
            ]
        if task.get("register") == "certweaver_kubeadm_bootstrap_listeners":
            arguments = task["ansible.builtin.command"]["argv"]
            arguments[:] = [
                sys.executable, "-c",
                "import os, sys; node, executable, ports = sys.argv[1:]; "
                "assert executable == ('/usr/sbin/ss' if node in ('kubeadm-01', 'kubeadm-02') "
                "else '/usr/bin/ss'); "
                "assert ('sport = :6443' in ports) == (node != 'kubeadm-worker'); "
                "assert all(f'sport = :{port}' in ports for port in (10248, 10249)); "
                "print('LISTEN 0 128 0.0.0.0:6443') if node == 'kubeadm-02' "
                "and os.environ['SCENARIO'] == 'occupied-port' else None",
                "{{ inventory_hostname }}", arguments[0], arguments[-1],
            ]
        if task.get("register") == "certweaver_kubeadm_nft":
            version = "1.0.0" if scenario == "nftables-old-tool" else "1.1.5"
            task["ansible.builtin.command"]["argv"] = [
                sys.executable, "-c", f"print('nftables v{version} (fixture)')",
            ]
        if task["name"] == "Check filesystems used for fresh kubeadm provisioning":
            task["ansible.builtin.script"]["cmd"] += " {{ inventory_hostname }}"
        if task["name"] == (
            "Verify pod and Service CIDRs do not overlap directly attached IPv4 networks"
        ):
            arguments = task["ansible.builtin.command"]["argv"]
            interfaces = [{"addr_info": [{
                "local": "10.244.11.11" if scenario == "cidr-overlap" else "192.0.2.11",
                "prefixlen": 24,
            }]}]
            arguments[0] = sys.executable
            print_fixture = f"print({json.dumps(interfaces)!r})"
            arguments[2] = arguments[2].replace(
                '"/usr/sbin/ip", "-j", "-4", "address", "show"',
                f"sys.executable, '-c', {print_fixture!r}",
            )
        if task["name"] == "Check the kernel route from the approved node address to each peer":
            arguments = task["ansible.builtin.command"]["argv"]
            fixture = tmp_path / "route.py"
            fixture.write_text(
                "import json, os, sys\n"
                "peer, source = sys.argv[1:]\n"
                "assert source != peer and peer.startswith('192.0.2.')\n"
                "scenario = os.environ['SCENARIO'] if peer == '192.0.2.12' else 'healthy'\n"
                "if scenario == 'missing-peer-route': sys.exit(2)\n"
                "route = {'type': 'local', 'dev': 'lo'} if scenario == 'local-peer-route' "
                "else {'dev': 'fixture0'}\n"
                "print(json.dumps([route]))\n",
                encoding="utf-8",
            )
            arguments[0] = sys.executable
            arguments[2] = arguments[2].replace(
                '"/usr/sbin/ip", "-j", "-4", "route", "get", peer, "from", source',
                f"sys.executable, {str(fixture)!r}, peer, source",
            )
        if task.get("register") == "certweaver_kubeadm_kernel_checks":
            task["loop"] = [[sys.executable, "-c", f"print({value!r})"] for value in (
                "cgroupfs" if scenario == "cgroup-v1" else "cgroup2fs",
                "0" if scenario == "no-forwarding" else "1",
            )]
        if task.get("register") == "certweaver_kubeadm_security_mode":
            expression = (
                "print('Y' if sys.argv[1] == 'ubuntu-26.04' else 'Enforcing')"
                if scenario != "wrong-security" else "print('Disabled')"
            )
            task["ansible.builtin.command"]["argv"] = [
                sys.executable, "-c", f"import sys; {expression}",
                "{{ certweaver_kubeadm_expected_os }}",
            ]
    book = tmp_path / "play.yml"
    book.write_text(yaml.safe_dump(play), encoding="utf-8")
    logger = tmp_path / "record.py"
    logger.write_text(
        "import json, os, sys\n"
        "event = sys.argv[1:]\n"
        "with open(os.environ['EVENT_LOG'], 'a') as out: out.write(json.dumps(event) + '\\n')\n"
        "if event[0] == os.environ.get('FAKE_FAILURE'): sys.exit(1)\n",
        encoding="utf-8",
    )
    roles = tmp_path / "roles"
    boot_tasks = roles / "kubeadm_bootstrap" / "tasks"
    boot_tasks.mkdir(parents=True)
    (boot_tasks / "preflight-hosts.yml").write_text(yaml.safe_dump(platform_tasks))
    boot_files = boot_tasks.parent / "files"
    boot_files.mkdir()
    (boot_files / "check-storage.py").write_text(
        "import os, sys\n"
        "required = {'/run', '/etc/kubernetes', '/etc/cni/net.d', '/opt/cni/bin', "
        "'/etc/systemd/system', '/var/lib/kubelet'}\n"
        "assert required <= set(sys.argv[1:])\n"
        "assert ('/var/lib/etcd' in sys.argv[1:]) == (sys.argv[-1] != 'kubeadm-worker')\n"
        "if os.environ['SCENARIO'] == 'storage-read-only': sys.exit('read-only storage fixture')\n",
        encoding="utf-8",
    )
    for role, failure in (("kubeadm_preflight", "preflight-fails"),
                          ("kubeadm_runtime_preflight", "runtime-fails"),
                          ("kubeadm_cri_health", "cri-fails"),
                          ("kubeadm_binary_preflight", "binary-fails")):
        folder = roles / role / "tasks"
        folder.mkdir(parents=True)
        (folder / "main.yml").write_text(yaml.safe_dump([{
            "ansible.builtin.assert": {
                "that": [f"not (lookup('env', 'SCENARIO') == '{failure}' and "
                         "inventory_hostname == 'kubeadm-02')"]
            }
        }]))
    cni = roles / "kubeadm_cni" / "tasks"
    cni.mkdir(parents=True)
    if scenario.startswith("cni-real-"):
        for filename in ("review.yml", "_inspect-stage.yml"):
            shutil.copyfile(root / "roles/kubeadm_cni/tasks" / filename, cni / filename)
        filters = cni.parent / "filter_plugins"
        filters.mkdir()
        shutil.copyfile(root / "roles/kubeadm_cni/filter_plugins/cni.py", filters / "cni.py")
    else:
        (cni / "review.yml").write_text(yaml.safe_dump([{
            "ansible.builtin.assert": {"that": ["lookup('env', 'SCENARIO') != 'cni-fails'"]}
        }]))
    for role, filename, event in (
        ("kubeadm_join_lock", "acquire.yml", "acquire"),
        ("kubeadm_join_lock", "release.yml", "release"),
        ("kubeadm_bootstrap", "main.yml", "bootstrap"),
    ):
        folder = roles / role / "tasks"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / filename).write_text(
            yaml.safe_dump(
                [
                    {
                        "name": "Record synthetic execution",
                        "ansible.builtin.command": {"argv": [sys.executable, str(logger), event]},
                        "changed_when": False,
                    }
                ]
            ),
            encoding="utf-8",
        )
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    log = tmp_path / "events.jsonl"
    env = os.environ.copy()
    env.update(
        {
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_LOCAL_TEMP": str(tmp_path),
            "ANSIBLE_ROLES_PATH": str(roles),
            "EVENT_LOG": str(log),
            "SCENARIO": scenario,
        }
    )
    if scenario == "bootstrap-fails":
        env["FAKE_FAILURE"] = "bootstrap"
    command = ["ansible-playbook", "-i", str(inv), str(book)]
    if scenario in {"check", "cni-real-check"}:
        command.append("--check")
    if scenario == "limited":
        command.extend(["--limit", "kubeadm-01"])
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (
        scenario in {"healthy", "check", "cni-real-valid", "cni-real-check", "nftables"}
    ), output
    events = [json.loads(line)[0] for line in log.read_text().splitlines()] if log.exists() else []
    if scenario in {"healthy", "bootstrap-fails", "cni-real-valid", "nftables"}:
        assert events == ["acquire", "bootstrap", "release"]
    else:
        assert not events
    if scenario == "healthy":
        assert "readiness is not established" in output
    if scenario == "nftables-old-kernel":
        assert "requires a Linux kernel of at least version 5.13" in output
    if scenario == "nftables-old-tool":
        assert "requires nft version 1.0.1 or newer" in output
    if scenario == "cidr-overlap":
        assert "overlaps a locally assigned IPv4 subnet" in output
    if scenario in {"missing-peer-route", "local-peer-route"}:
        assert "to approved kubeadm peer 192.0.2.12" in output
    if scenario == "low-memory":
        assert "1700 MiB of OS-visible memory" in output
    if scenario == "low-cpu":
        assert "at least two available CPUs" in output
    if scenario == "storage-read-only":
        assert "read-only storage fixture" in output
    if scenario.startswith("clock-"):
        assert "Cannot verify the kubeadm host clock" in output
    if scenario == "occupied-port":
        assert "existing TCP listener occupies a Kubernetes bootstrap port" in output
