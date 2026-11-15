"""Test etcd quorum evidence using isolated synthetic etcdctl data."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.registry import project_root


@pytest.fixture
def verifier():
    return runpy.run_path(str(project_root() / "roles/kubeadm_etcd_health/files/verify-etcd.py"))


@pytest.fixture
def evidence():
    names = ["node-1", "node-2", "node-3"]
    expected = {name: f"https://10.0.0.{i}:2379" for i, name in enumerate(names, 1)}
    members = [
        {"ID": i, "name": name, "clientURLs": [expected[name]]} for i, name in enumerate(names, 1)
    ]
    statuses = [
        {
            "Endpoint": expected[name],
            "Status": {
                "header": {"cluster_id": 12345, "member_id": i},
                "leader": 1,
            },
        }
        for i, name in enumerate(names, 1)
    ]
    return {
        "phase": "complete",
        "expectedClusterID": 12345,
        "expectedMembers": expected,
        "membership": {"header": {"cluster_id": 12345}, "members": members},
        "statuses": statuses,
        "health": [{"endpoint": endpoint, "health": True} for endpoint in expected.values()],
    }


def test_verified_membership_and_all_endpoints(verifier, evidence):
    verifier["verify"](evidence)
    evidence["phase"] = "membership"
    evidence.pop("statuses")
    evidence.pop("health")
    verifier["verify"](evidence)


@pytest.mark.parametrize(
    "problem",
    [
        "wrong-cluster",
        "missing-member",
        "extra-member",
        "learner",
        "wrong-endpoint",
        "insecure-endpoint",
        "duplicate-endpoint",
        "status-cluster",
        "status-id-swap",
        "unknown-leader",
        "split-leader",
        "status-error",
        "missing-status",
        "bad-health",
        "missing-health",
        "duplicate-health",
        "health-error",
    ],
)
def test_rejects_unsafe_or_inconsistent_cluster(verifier, evidence, problem):
    data = copy.deepcopy(evidence)
    members = data["membership"]["members"]
    statuses = data["statuses"]
    health = data["health"]
    if problem == "wrong-cluster":
        data["expectedClusterID"] = 111
    elif problem == "missing-member":
        members.pop()
    elif problem == "extra-member":
        members.append(copy.deepcopy(members[0]))
    elif problem == "learner":
        members[1]["isLearner"] = True
    elif problem == "wrong-endpoint":
        members[0]["clientURLs"] = ["https://10.0.0.99:2379"]
    elif problem == "insecure-endpoint":
        data["expectedMembers"]["node-1"] = "http://10.0.0.1:2379"
    elif problem == "duplicate-endpoint":
        data["expectedMembers"]["node-2"] = data["expectedMembers"]["node-1"]
    elif problem == "status-cluster":
        statuses[1]["Status"]["header"]["cluster_id"] = 999
    elif problem == "status-id-swap":
        statuses[0]["Status"]["header"]["member_id"] = 2
        statuses[1]["Status"]["header"]["member_id"] = 1
    elif problem == "unknown-leader":
        statuses[0]["Status"]["leader"] = 99
    elif problem == "split-leader":
        statuses[0]["Status"]["leader"] = 2
    elif problem == "status-error":
        statuses[0]["Status"]["errors"] = ["NOSPACE"]
    elif problem == "missing-status":
        statuses.pop()
    elif problem == "bad-health":
        health[0]["health"] = False
    elif problem == "missing-health":
        health.pop()
    elif problem == "duplicate-health":
        health[1] = copy.deepcopy(health[0])
    else:
        health[0]["error"] = "failed"
    with pytest.raises(verifier["HealthError"]):
        verifier["verify"](data)


@pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"), reason="Linux Ansible required"
)
@pytest.mark.parametrize("scenario", ["healthy", "foreign-cluster", "check"])
def test_ansible_gate_uses_approved_members_before_peers(tmp_path, evidence, scenario):
    root = project_root()
    tasks = yaml.safe_load(
        (root / "roles/kubeadm_etcd_health/tasks/main.yml").read_text(encoding="utf-8")
    )
    tasks[2]["ansible.builtin.assert"]["that"] = [
        condition.replace("stat.uid == 0", f"stat.uid == {os.getuid()}")
        for condition in tasks[2]["ansible.builtin.assert"]["that"]
    ]
    block = tasks[3]["block"]
    block[0]["ansible.builtin.tempfile"]["path"] = str(tmp_path)
    copy_task = block[1]["ansible.builtin.copy"]
    copy_task["src"] = str(root / "roles/kubeadm_etcd_health/files/verify-etcd.py")
    copy_task.pop("owner")
    copy_task.pop("group")
    block[2]["ansible.builtin.command"]["argv"][0] = sys.executable
    block[3]["ansible.builtin.command"]["argv"][0] = sys.executable
    block[4]["ansible.builtin.command"]["argv"] = block[4]["ansible.builtin.command"][
        "argv"
    ].replace("/usr/bin/python3", sys.executable)
    block[5]["ansible.builtin.command"]["argv"][0] = sys.executable
    if scenario == "foreign-cluster":
        evidence["membership"]["header"]["cluster_id"] = 999
    data_path = tmp_path / "data.json"
    data_path.write_text(json.dumps(evidence), encoding="utf-8")
    fake = tmp_path / "etcdctl"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "data = json.load(open(os.environ['FAKE_ETCD_DATA']))\n"
        "args = sys.argv[1:]\n"
        "with open(os.environ['FAKE_ETCD_LOG'], 'a') as stream:\n"
        "    stream.write(json.dumps(args) + '\\n')\n"
        "key = 'membership' if args[-2:] == ['member', 'list'] else "
        "('statuses' if args[-1] == 'status' else 'health')\n"
        "print(json.dumps(data[key]))\n",
        encoding="utf-8",
    )
    fake.chmod(0o700)
    digest = hashlib.sha256(fake.read_bytes()).hexdigest()
    tasks_file = tmp_path / "tasks.yml"
    tasks_file.write_text(yaml.safe_dump(tasks), encoding="utf-8")
    book = tmp_path / "book.yml"
    book.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Test etcd health gate without etcd",
                    "hosts": "localhost",
                    "connection": "local",
                    "gather_facts": False,
                    "become": False,
                    "vars": {
                        "ansible_python_interpreter": sys.executable,
                        "certweaver_etcdctl_path": str(fake),
                        "certweaver_etcdctl_sha256": digest,
                        "certweaver_etcd_expected_cluster_id": 12345,
                        "certweaver_etcd_expected_members": evidence["expectedMembers"],
                    },
                    "tasks": [{"ansible.builtin.import_tasks": str(tasks_file)}],
                }
            ]
        ),
        encoding="utf-8",
    )
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    log = tmp_path / "calls.jsonl"
    environment = os.environ.copy()
    environment.update(
        {
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_LOCAL_TEMP": str(tmp_path),
            "FAKE_ETCD_DATA": str(data_path),
            "FAKE_ETCD_LOG": str(log),
        }
    )
    command = ["ansible-playbook", "-i", "localhost,", str(book)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, env=environment, capture_output=True, text=True, check=False)
    assert (result.returncode == 0) == (scenario != "foreign-cluster"), (
        result.stdout + result.stderr
    )
    calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    assert len(calls) == {"healthy": 3, "foreign-cluster": 1, "check": 0}[scenario]
    if calls:
        assert "--endpoints=https://127.0.0.1:2379" in calls[0]
    if scenario == "healthy":
        assert all(
            any(arg.startswith("--endpoints=https://10.0.0.") for arg in call) for call in calls[1:]
        )
    assert not list(tmp_path.glob("certweaver-etcd-verifier-*"))
