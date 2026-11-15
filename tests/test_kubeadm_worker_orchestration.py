"""Test worker sequencing with synthetic Ansible roles and no cluster."""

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
        "control-plane-unready",
        "etcd-fails",
        "join-fails",
        "worker-unready",
        "check",
        "unauthorized",
        "incomplete-membership",
    ],
)
def test_worker_sequence_fails_closed(tmp_path: Path, scenario):
    root = project_root()
    profile = yaml.safe_load((root / "examples/kubeadm/preflight.example.yml").read_text())
    profile["nodes"].extend(
        [
            {"name": "worker-1", "address": "192.0.2.14", "role": "worker", "os": "ubuntu-26.04"},
            {"name": "worker-2", "address": "192.0.2.15", "role": "worker", "os": "rocky-10"},
        ]
    )
    inventory = preflight_inventory(profile)
    inventory["all"]["vars"].update(
        {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
            "certweaver_kubeadm_orchestration_authorized": scenario != "unauthorized",
        }
    )
    if scenario == "incomplete-membership":
        inventory["all"]["children"]["kubeadm_nodes"]["hosts"]["worker-1"][
            "certweaver_etcd_expected_members"
        ].pop("kubeadm-03")
    inventory_file = tmp_path / "inventory.yml"
    inventory_file.write_text(yaml.safe_dump(inventory, sort_keys=False), encoding="utf-8")
    play = yaml.safe_load((root / "playbooks/kubeadm-worker-join.yml").read_text())
    play[0]["gather_facts"] = False
    play[0]["become"] = False
    book = tmp_path / "play.yml"
    book.write_text(yaml.safe_dump(play, sort_keys=False), encoding="utf-8")
    logger = tmp_path / "record.py"
    logger.write_text(
        "import json, os, sys\n"
        "event = sys.argv[1:]\n"
        "with open(os.environ['EVENT_LOG'], 'a') as out: out.write(json.dumps(event) + '\\n')\n"
        "failure = os.environ.get('FAKE_FAILURE', '')\n"
        "if failure == event[0] or (event[0] == 'api' and failure == event[2]): sys.exit(1)\n",
        encoding="utf-8",
    )
    roles = tmp_path / "roles"
    definitions = {
        ("kubeadm_join_lock", "acquire.yml"): ["acquire", "{{ inventory_hostname }}"],
        ("kubeadm_join_lock", "release.yml"): ["release", "{{ inventory_hostname }}"],
        ("kubeadm_api_health", "main.yml"): [
            "api",
            "{{ inventory_hostname }}",
            "{{ certweaver_kubeadm_health_node }}",
            "{{ certweaver_kubeadm_expected_role }}",
            "{{ certweaver_kubeadm_health_phase }}",
            "{{ ansible_delegated_vars.keys() | list | first | default('none') }}",
        ],
        ("kubeadm_etcd_health", "main.yml"): ["etcd", "{{ inventory_hostname }}"],
        ("kubeadm_join", "main.yml"): ["join", "{{ inventory_hostname }}"],
    }
    for (role, filename), args in definitions.items():
        task_dir = roles / role / "tasks"
        task_dir.mkdir(parents=True, exist_ok=True)
        (task_dir / filename).write_text(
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
    failure = {
        "control-plane-unready": "kubeadm-02",
        "etcd-fails": "etcd",
        "join-fails": "join",
        "worker-unready": "worker-1",
    }.get(scenario)
    if failure:
        env["FAKE_FAILURE"] = failure
    command = ["ansible-playbook", "-i", str(inventory_file), str(book)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    assert (result.returncode == 0) == (scenario in {"healthy", "check"}), (
        result.stdout + result.stderr
    )
    events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    if scenario in {"check", "unauthorized", "incomplete-membership"}:
        assert not events
    elif scenario == "healthy":
        sequence = ["acquire", "api", "api", "api", "etcd", "join", "api", "etcd", "release"]
        assert [event[0] for event in events] == sequence * 2
        assert [event[1] for event in events] == ["worker-1"] * 9 + ["worker-2"] * 9
        api = [event for event in events if event[0] == "api"]
        assert all(event[4] == "ready" and event[5] == "kubeadm-01" for event in api)
        assert [event[3] for event in api[:4]] == ["control-plane"] * 3 + ["worker"]
    else:
        assert events[0][0] == "acquire"
        assert events[-1][0] == "release"
        assert all(event[1] == "worker-1" for event in events)
        if scenario in {"control-plane-unready", "etcd-fails"}:
            assert not any(event[0] == "join" for event in events)
