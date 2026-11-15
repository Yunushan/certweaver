"""Exercise identity observation sequencing with isolated local roles."""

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


@pytest.mark.parametrize("scenario", ["healthy", "observation-fails", "check", "unauthorized"])
def test_identity_observation_uses_lock_without_approving(tmp_path, scenario):
    root = project_root()
    profile = yaml.safe_load((root / "examples/kubeadm/preflight.example.yml").read_text())
    inventory = preflight_inventory(profile)
    inventory["all"]["vars"].update(
        {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
            "certweaver_kubeadm_identity_observation_authorized": scenario != "unauthorized",
        }
    )
    inv = tmp_path / "inventory.yml"
    inv.write_text(yaml.safe_dump(inventory), encoding="utf-8")
    play = yaml.safe_load((root / "playbooks/kubeadm-observe-identity.yml").read_text())
    play[0]["become"] = False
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
    for role, filename, event in (
        ("kubeadm_join_lock", "acquire.yml", "acquire"),
        ("kubeadm_join_lock", "release.yml", "release"),
        ("kubeadm_identity", "main.yml", "observe"),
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
        }
    )
    if scenario == "observation-fails":
        env["FAKE_FAILURE"] = "observe"
    command = ["ansible-playbook", "-i", str(inv), str(book)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (scenario in {"healthy", "check"}), output
    events = [json.loads(line)[0] for line in log.read_text().splitlines()] if log.exists() else []
    if scenario in {"healthy", "observation-fails"}:
        assert events == ["acquire", "observe", "release"]
    else:
        assert not events
    if scenario == "check":
        assert "does not observe or approve" in output
