"""Exercise CNI sequencing with synthetic local roles and no Kubernetes API."""

from __future__ import annotations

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
    "kind,scenario",
    [
        ("cilium", "healthy"),
        ("calico", "healthy"),
        ("custom", "healthy"),
        ("custom", "api-before-fails"),
        ("custom", "etcd-fails"),
        ("custom", "apply-fails"),
        ("custom", "api-after-fails"),
        ("custom", "check"),
        ("custom", "unauthorized"),
    ],
)
def test_cni_sequence_requires_health_and_releases_lock(tmp_path, kind, scenario):
    root = project_root()
    profile = yaml.safe_load((root / "examples/kubeadm/preflight.example.yml").read_text())
    profile["cni"]["type"] = kind
    inventory = preflight_inventory(profile)
    inventory["all"]["vars"].update(
        {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
            "certweaver_kubeadm_orchestration_authorized": scenario != "unauthorized",
        }
    )
    inv = tmp_path / "inventory.yml"
    inv.write_text(yaml.safe_dump(inventory), encoding="utf-8")
    play = yaml.safe_load((root / "playbooks/kubeadm-cni.yml").read_text())
    play[0]["become"] = False
    book = tmp_path / "play.yml"
    book.write_text(yaml.safe_dump(play), encoding="utf-8")
    logger = tmp_path / "record.py"
    logger.write_text(
        "import json, os, sys\n"
        "event = sys.argv[1:]\n"
        "with open(os.environ['EVENT_LOG'], 'a') as out: out.write(json.dumps(event) + '\\n')\n"
        "failure = os.environ.get('FAKE_FAILURE', '')\n"
        "if failure == event[0] or (event[0] == 'api' and failure == event[1]): sys.exit(1)\n",
        encoding="utf-8",
    )
    roles = tmp_path / "roles"
    for role, filename, arguments in (
        ("kubeadm_join_lock", "acquire.yml", ["acquire"]),
        ("kubeadm_join_lock", "release.yml", ["release"]),
        ("kubeadm_api_health", "main.yml", ["api", "{{ certweaver_kubeadm_health_phase }}"]),
        ("kubeadm_etcd_health", "main.yml", ["etcd"]),
        ("kubeadm_cni", "main.yml", ["cni"]),
    ):
        folder = roles / role / "tasks"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / filename).write_text(
            yaml.safe_dump(
                [
                    {
                        "name": "Record synthetic execution",
                        "ansible.builtin.command": {
                            "argv": [sys.executable, str(logger), *arguments]
                        },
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
        "api-before-fails": "registered",
        "etcd-fails": "etcd",
        "apply-fails": "cni",
        "api-after-fails": "ready",
    }.get(scenario)
    if failure:
        env["FAKE_FAILURE"] = failure
    command = ["ansible-playbook", "-i", str(inv), str(book)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    assert (result.returncode == 0) == (scenario in {"healthy", "check"}), (
        result.stdout + result.stderr
    )
    events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    if scenario in {"check", "unauthorized"}:
        assert not events
    elif scenario == "healthy":
        assert events == [
            ["acquire"],
            ["api", "registered"],
            ["etcd"],
            ["cni"],
            ["api", "ready"],
            ["etcd"],
            ["release"],
        ]
    else:
        assert events[0] == ["acquire"] and events[-1] == ["release"]
        if scenario in {"api-before-fails", "etcd-fails"}:
            assert ["cni"] not in events
