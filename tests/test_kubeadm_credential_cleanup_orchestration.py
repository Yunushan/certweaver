"""Exercise kubeadm cleanup ordering with synthetic roles and local inventory."""

from __future__ import annotations

import json
import os
import secrets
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
    "scenario",
    ["single", "ha", "check", "unauthorized", "ha-missing-uid", "etcd-failure",
     "worker-unready", "backend-unready", "network-unready", "verify-only"],
)
def test_credential_cleanup_sequence(tmp_path, scenario):
    root = project_root()
    single = scenario == "single"
    example = "single-node.example.yml" if single else "preflight.example.yml"
    profile = yaml.safe_load((root / "examples/kubeadm" / example).read_text())
    if not single:
        profile["nodes"].append(
            {"name": "worker-1", "address": "192.0.2.14", "role": "worker", "os": "rocky-10"}
        )
    inventory = preflight_inventory(profile)
    variables = inventory["all"]["vars"]
    token_secret = secrets.token_hex(8)
    bootstrap_token = f"{secrets.token_hex(3)}.{token_secret}"
    variables.update(
        {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
            "certweaver_kubeadm_credential_cleanup_authorized": scenario != "unauthorized",
            "certweaver_kubeadm_bootstrap_token": bootstrap_token,
            "certweaver_kubeadm_cni_agent": {
                "name": "synthetic-cni", "namespace": "kube-system", "initContainers": {},
                "containers": {"agent": "registry.example.invalid/cni@sha256:" + "a" * 64},
            },
        }
    )
    if not single and scenario != "ha-missing-uid":
        variables["certweaver_kubeadm_upload_secret_uid"] = "2f5fe78a-c01c-45c4-b9d4-a3512c9f4975"
    inventory_path = tmp_path / "inventory.yml"
    inventory_path.write_text(yaml.safe_dump(inventory), encoding="utf-8")
    filename = (
        "kubeadm-verify-cluster.yml" if scenario == "verify-only"
        else "kubeadm-revoke-join-credentials.yml"
    )
    book = yaml.safe_load((root / "playbooks" / filename).read_text())
    book[0]["become"] = False
    playbook = tmp_path / "play.yml"
    playbook.write_text(yaml.safe_dump(book), encoding="utf-8")
    logger = tmp_path / "record.py"
    logger.write_text(
        "import json, os, sys\n"
        "event = sys.argv[1:]\n"
        "with open(os.environ['EVENT_LOG'], 'a') as out: out.write(json.dumps(event) + '\\n')\n"
        "if os.environ['SCENARIO'] == 'etcd-failure' and event == ['etcd']: sys.exit(1)\n"
        "if os.environ['SCENARIO'] == 'worker-unready' and event[:2] == ['health', 'worker-1']:\n"
        "    sys.exit(1)\n"
        "if os.environ['SCENARIO'] == 'backend-unready' and "
        "event[:2] == ['backend', 'kubeadm-03']: sys.exit(1)\n"
        "if os.environ['SCENARIO'] == 'network-unready' and event[0] == 'network': sys.exit(1)\n",
        encoding="utf-8",
    )
    roles = tmp_path / "roles"
    shared = roles / "kubeadm_api_health" / "tasks"
    shared.mkdir(parents=True)
    for filename in ("require-fleet.yml", "verify-fleet.yml", "verify-network.yml"):
        shutil.copy(root / "roles/kubeadm_api_health/tasks" / filename, shared)
    for role, filename, event in [
        ("kubeadm_join_lock", "acquire.yml", ["acquire"]),
        ("kubeadm_join_lock", "release.yml", ["release"]),
        ("kubeadm_etcd_health", "main.yml", ["etcd"]),
        (
            "kubeadm_api_health",
            "main.yml",
            [
                "{{ 'cleanup' if certweaver_kubeadm_cleanup_request is defined else "
                "'network' if certweaver_kubeadm_system_network_nodes is defined else "
                "'backend' if certweaver_kubeadm_direct_backend | default(false) else 'health' }}",
                "{{ certweaver_kubeadm_health_node }}",
                "{{ certweaver_kubeadm_expected_role }}",
                "{{ certweaver_kubeadm_health_phase }}",
                "{{ (certweaver_kubeadm_cleanup_request | default({})).get('uploadSecretUID')"
                " is none | string }}",
                "{{ certweaver_kubeadm_system_network_nodes | default([]) | join(',') }}",
                "{{ (certweaver_kubeadm_network_rollout_agent | default({})).get('name', '') }}",
                "{{ certweaver_kubeadm_pod_cidr }}",
                "{{ certweaver_kubeadm_service_cidr }}",
            ],
        ),
    ]:
        directory = roles / role / "tasks"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / filename).write_text(
            yaml.safe_dump(
                [
                    {
                        "name": "Record the synthetic role execution",
                        "ansible.builtin.command": {"argv": [sys.executable, str(logger), *event]},
                        "changed_when": False,
                    }
                ],
            ),
            encoding="utf-8",
        )
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    log = tmp_path / "events.jsonl"
    env = {
        **os.environ,
        "ANSIBLE_CONFIG": str(config),
        "ANSIBLE_LOCAL_TEMP": str(tmp_path),
        "ANSIBLE_ROLES_PATH": str(roles),
        "EVENT_LOG": str(log),
        "SCENARIO": scenario,
    }
    command = ["ansible-playbook", "-i", str(inventory_path), str(playbook)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    assert (result.returncode == 0) == (scenario in {"single", "ha", "check", "verify-only"}), (
        result.stdout + result.stderr
    )
    assert token_secret not in result.stdout + result.stderr
    events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    if scenario == "verify-only":
        assert [event[0] for event in events] == [
            "etcd", "health", "health", "health", "health", "backend", "backend", "backend",
            "network",
        ]
        assert events[-1][-2:] == [profile["podCIDR"], profile["serviceCIDR"]]
        return
    if scenario in {"check", "unauthorized", "ha-missing-uid"}:
        assert not events
        return
    assert events[:2] == [["acquire"], ["etcd"]]
    assert events[-1] == ["release"]
    if scenario == "etcd-failure":
        assert len(events) == 3
        return
    health = [event[1:4] for event in events if event[0] == "health"]
    assert health == [[node["name"], node["role"], "ready"] for node in profile["nodes"]]
    if scenario == "worker-unready":
        assert len(events) == len(health) + 3
        return
    backends = [event[1:4] for event in events if event[0] == "backend"]
    assert backends == [
        [node["name"], node["role"], "ready"]
        for node in profile["nodes"]
        if not single and node["role"] == "control-plane"
    ]
    if scenario == "backend-unready":
        assert not any(event[0] in {"cleanup", "network"} for event in events)
    else:
        assert events[-3] == [
            "cleanup",
            profile["nodes"][0]["name"],
            "control-plane",
            "ready",
            str(single),
            "",
            "",
            profile["podCIDR"],
            profile["serviceCIDR"],
        ]
        assert events[-2][:4] == ["network", profile["nodes"][0]["name"], "control-plane", "ready"]
        network_nodes = ",".join(sorted(node["name"] for node in profile["nodes"]))
        assert events[-2][5:] == [
            network_nodes, "synthetic-cni", profile["podCIDR"], profile["serviceCIDR"],
        ]
