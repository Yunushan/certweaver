"""Run real Ansible sequencing with fake health and join roles, never a cluster."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from certweaver.kubeadm import preflight_inventory
from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"), reason="Linux Ansible required"
)


@pytest.mark.parametrize(
    "scenario",
    [
        "healthy",
        "pre-gate-fails",
        "post-gate-fails",
        "api-fails",
        "join-fails",
        "check",
        "unauthorized",
        "bad-membership",
        "lock-contention",
        "release-fails",
        "joined-not-ready",
        "existing-not-ready",
    ],
)
def test_serial_join_order_and_fail_closed_gates(tmp_path: Path, scenario):
    root = project_root()
    profile = yaml.safe_load((root / "examples/kubeadm/preflight.example.yml").read_text())
    inventory = preflight_inventory(profile)
    all_vars = inventory["all"]["vars"]
    all_vars.update(
        {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
            "certweaver_kubeadm_orchestration_authorized": scenario != "unauthorized",
        }
    )
    hosts = inventory["all"]["children"]["kubeadm_nodes"]["hosts"]
    if scenario == "bad-membership":
        hosts["kubeadm-02"]["certweaver_etcd_expected_members_after"]["kubeadm-02"] = (
            "https://10.9.9.9:2379"
        )
    inventory_file = tmp_path / "inventory.yml"
    inventory_file.write_text(yaml.safe_dump(inventory, sort_keys=False), encoding="utf-8")
    play = yaml.safe_load((root / "playbooks/kubeadm-control-plane-join.yml").read_text())
    play[0]["gather_facts"] = False
    play[0]["become"] = False
    book = tmp_path / "play.yml"
    book.write_text(yaml.safe_dump(play, sort_keys=False), encoding="utf-8")
    logger = tmp_path / "record.py"
    logger.write_text(
        "import json, os, pathlib, sys\n"
        "event = sys.argv[1:]\n"
        "with open(os.environ['EVENT_LOG'], 'a') as stream:\n"
        "    stream.write(json.dumps(event) + '\\n')\n"
        "if event[0] == os.environ.get('FAKE_ROLE_FAILURE'): sys.exit(1)\n"
        "if event[0] == 'api' and ':'.join(event[1:3]) == os.environ.get('FAKE_API_FAILURE'):\n"
        "    sys.exit(1)\n"
        "if event[0] == 'join' and os.environ.get('FAKE_DIRTY_LOCK'):\n"
        "    pathlib.Path(os.environ['FAKE_DIRTY_LOCK'], 'unexpected').write_text('retain')\n"
        "if event[0] == 'etcd':\n"
        "    identifier = event[1] + ':' + str(len(json.loads(event[2])))\n"
        "    if identifier == os.environ.get('FAKE_GATE_FAILURE'): sys.exit(1)\n",
        encoding="utf-8",
    )
    roles = tmp_path / "roles"
    definitions = {
        "kubeadm_api_health": [
            "api",
            "{{ inventory_hostname }}",
            "{{ certweaver_kubeadm_health_node }}",
            "{{ certweaver_kubeadm_health_phase }}",
            "{{ ansible_delegated_vars.keys() | list | first | default('none') }}",
        ],
        "kubeadm_etcd_health": [
            "etcd",
            "{{ inventory_hostname }}",
            "{{ certweaver_etcd_expected_members | to_json }}",
            "{{ ansible_delegated_vars.keys() | list | first | default('none') }}",
        ],
        "kubeadm_join": ["join", "{{ inventory_hostname }}"],
    }
    for name, args in definitions.items():
        role_tasks = roles / name / "tasks"
        role_tasks.mkdir(parents=True)
        role_tasks.joinpath("main.yml").write_text(
            yaml.safe_dump(
                [
                    {
                        "name": "Record synthetic role execution",
                        "ansible.builtin.command": {"argv": [sys.executable, str(logger), *args]},
                        "changed_when": False,
                    }
                ]
            ),
            encoding="utf-8",
        )
    lock_role = roles / "kubeadm_join_lock"
    (lock_role / "tasks").mkdir(parents=True)
    (lock_role / "files").mkdir()
    lock_path = tmp_path / "shared-transition.lock"
    lock_source = (root / "roles/kubeadm_join_lock/files/join-lock.py").read_text(encoding="utf-8")
    lock_source = lock_source.replace(
        '"/run/lock/certweaver-kubeadm-control-plane.lock"', repr(str(lock_path))
    ).replace("or os.geteuid() != 0:", "or False:")
    (lock_role / "files" / "join-lock.py").write_text(lock_source, encoding="utf-8")
    for filename in ("acquire.yml", "release.yml"):
        lock_tasks = yaml.safe_load(
            (root / "roles/kubeadm_join_lock/tasks" / filename).read_text(encoding="utf-8")
        )
        for task in lock_tasks:
            if "ansible.builtin.tempfile" in task:
                task["ansible.builtin.tempfile"]["path"] = str(tmp_path)
            if "ansible.builtin.copy" in task:
                task["ansible.builtin.copy"].pop("owner")
                task["ansible.builtin.copy"].pop("group")
            if "ansible.builtin.command" in task:
                task["ansible.builtin.command"]["argv"][0] = sys.executable
        (lock_role / "tasks" / filename).write_text(yaml.safe_dump(lock_tasks), encoding="utf-8")
    if scenario == "lock-contention":
        lock_path.mkdir(mode=0o700)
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
        }
    )
    if scenario == "pre-gate-fails":
        env["FAKE_GATE_FAILURE"] = "kubeadm-02:1"
    elif scenario == "post-gate-fails":
        env["FAKE_GATE_FAILURE"] = "kubeadm-02:2"
    elif scenario in {"api-fails", "join-fails"}:
        env["FAKE_ROLE_FAILURE"] = scenario.removesuffix("-fails")
    elif scenario == "release-fails":
        env["FAKE_DIRTY_LOCK"] = str(lock_path)
    elif scenario == "joined-not-ready":
        env["FAKE_API_FAILURE"] = "kubeadm-02:kubeadm-02"
    elif scenario == "existing-not-ready":
        env["FAKE_API_FAILURE"] = "kubeadm-03:kubeadm-02"
    command = ["ansible-playbook", "-i", str(inventory_file), str(book)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    assert (result.returncode == 0) == (scenario in {"healthy", "check"}), (
        result.stdout + result.stderr
    )
    events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    if scenario in {"check", "unauthorized", "bad-membership", "lock-contention"}:
        assert not events
    elif scenario == "pre-gate-fails":
        assert [event[0] for event in events] == ["api", "etcd"]
    elif scenario == "api-fails":
        assert [event[0] for event in events] == ["api"]
    elif scenario == "join-fails":
        assert [event[0] for event in events] == ["api", "etcd", "join"]
    elif scenario in {"post-gate-fails", "release-fails"}:
        assert [event[0] for event in events] == ["api", "etcd", "join", "api", "etcd"]
        assert all(event[1] == "kubeadm-02" for event in events)
    elif scenario == "joined-not-ready":
        assert [event[0] for event in events] == ["api", "etcd", "join", "api"]
        assert all(event[1] == "kubeadm-02" for event in events)
    elif scenario == "existing-not-ready":
        assert [event[0] for event in events] == [
            "api", "etcd", "join", "api", "etcd", "api", "api"
        ]
        assert events[-1][1:4] == ["kubeadm-03", "kubeadm-02", "ready"]
        assert ["join", "kubeadm-03"] not in events
    else:
        assert [event[0] for event in events] == [
            "api", "etcd", "join", "api", "etcd", "api", "api", "etcd", "join", "api", "etcd"
        ]
        assert [event[1] for event in events] == ["kubeadm-02"] * 5 + ["kubeadm-03"] * 6
        assert all(event[-1] == "kubeadm-01" for event in events if event[0] in {"api", "etcd"})
        assert all(event[3] == "ready" for event in events if event[0] == "api")
    assert lock_path.exists() == (scenario in {"lock-contention", "release-fails"})
    assert not list(tmp_path.glob("certweaver-join-lock-helper-*"))
