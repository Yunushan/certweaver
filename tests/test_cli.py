from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from certweaver import cli
from certweaver.registry import project_root

CONFIG = project_root() / "config" / "certweaver.example.yml"


def invoke_cli(monkeypatch: pytest.MonkeyPatch, args: list[str]) -> int:
    monkeypatch.setattr(sys, "argv", ["certweaver", *args])
    with pytest.raises(SystemExit) as result:
        cli.main()
    return result.value.code


def test_cli_reports_validation_matrix_plan_and_score(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert invoke_cli(monkeypatch, ["validate", "-c", str(CONFIG)]) == 0
    assert "Configuration is valid" in capsys.readouterr().out

    assert invoke_cli(monkeypatch, ["matrix"]) == 0
    assert "cert-manager" in capsys.readouterr().out

    assert invoke_cli(monkeypatch, ["plan", "-c", str(CONFIG)]) == 0
    assert "Bootstrap first RKE2 server" in capsys.readouterr().out

    assert invoke_cli(monkeypatch, ["score"]) == 0
    assert "Repo-local production maturity" in capsys.readouterr().out


def test_cli_renders_inventory_and_evidence(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path
) -> None:
    inventory = tmp_path / "inventory.yml"
    assert (
        invoke_cli(monkeypatch, ["render-inventory", "-c", str(CONFIG), "-o", str(inventory)]) == 0
    )
    assert inventory.exists()
    assert str(inventory) in capsys.readouterr().out

    evidence = tmp_path / "evidence"
    assert invoke_cli(monkeypatch, ["evidence", "-c", str(CONFIG), "-o", str(evidence)]) == 0
    assert (evidence / "manifest.json").exists()
    assert "Evidence bundle written" in capsys.readouterr().out


def test_cli_deploy_builds_expected_ansible_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path
) -> None:
    captured: list[list[str]] = []

    def fake_run(command: list[str], check: bool, env: dict[str, str]) -> SimpleNamespace:
        captured.append(command)
        assert check is False
        assert Path(command[2]).is_absolute()
        assert env["ANSIBLE_ROLES_PATH"].split(cli.os.pathsep)[0] == str(project_root() / "roles")
        assert env["ANSIBLE_CONFIG"] == str(project_root() / "ansible.cfg")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr(cli.shutil, "which", lambda _: "ansible-playbook")
    monkeypatch.setattr(cli, "_required_secret_files", lambda _: {})
    monkeypatch.delenv("ANSIBLE_CONFIG", raising=False)
    inventory = tmp_path / "inventory.yml"
    assert (
        invoke_cli(
            monkeypatch,
            [
                "deploy",
                "-c",
                str(CONFIG),
                "-i",
                str(inventory),
                "--check",
                "--limit",
                "rke2-01",
                "--tags",
                "rke2",
            ],
        )
        == 0
    )
    assert captured[0][-5:] == ["--check", "--limit", "rke2-01", "--tags", "rke2"]
    assert "Executing: ansible-playbook" in capsys.readouterr().out


@pytest.mark.skipif(cli.os.name != "posix", reason="POSIX Ansible controller required")
@pytest.mark.parametrize("scenario", [
    "valid", "limit", "tags", "check", "missing-option", "unapproved", "closed", "wrong-purpose",
    "deadline", "command-failure", "timeout", "scope-cleanup", "changed-targets",
    "occupied-evidence", "unsafe-parent", "activation", "activation-without-approval",
])
def test_staging_deploy_requires_exact_approved_run(monkeypatch, capsys, tmp_path, scenario):
    monkeypatch.setattr("certweaver.staging_deployment._controller_home", lambda: tmp_path)
    inputs = [
        "--staging-directory", str(tmp_path), "--source-checkout", str(tmp_path / "source"),
        "--provenance-inputs", str(tmp_path / "provenance.json"),
        "--authority-config", str(tmp_path / "authority.json"),
        "--run-plan", str(tmp_path / "run.json"),
        "--staging-evidence-dir", str(tmp_path / "evidence"),
    ]
    options = {"limit": ["--limit", "rke2-02"], "tags": ["--tags", "addons"], "check": ["--check"]}
    if scenario == "missing-option":
        inputs = inputs[:-2]
    if scenario == "occupied-evidence":
        existing = tmp_path / "evidence"
        existing.mkdir()
        (existing / "prior").write_bytes(b"unchanged")
    if scenario == "unsafe-parent":
        tmp_path.chmod(0o777)
    activation = scenario.startswith("activation")
    if scenario == "activation-without-approval":
        inputs = []
    if activation:
        inputs += ["--rke2-readiness"]
    argv = ["deploy", "-c", str(CONFIG), *inputs, *options.get(scenario, [])]
    entrypoint = "playbooks/rke2-api-readiness.yml" if activation else "playbooks/rke2-ha.yml"
    monkeypatch.setenv("ANSIBLE_CONFIG", str(tmp_path / "unapproved.cfg"))
    monkeypatch.setenv("ANSIBLE_RUN_TAGS", "addons")
    monkeypatch.setenv("ANSIBLE_BECOME", "false")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    calls = []
    workspaces = []
    authority = object()
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda path: authority)

    def verify(directory, *, deployment_root, backend, **kwargs):
        calls.append("verify")
        assert directory == tmp_path and backend is authority
        assert kwargs["source_checkout"] == tmp_path / "source"
        assert kwargs["rke2_readiness"] is activation
        workspaces.append(deployment_root)
        entry = deployment_root / entrypoint
        entry.parent.mkdir()
        entry.write_bytes(b"fixture committed playbook")
        (deployment_root / "inventory.yml").write_bytes(b"fixture checked inventory")
        (deployment_root / "known_hosts").write_bytes(b"fixture checked host keys")
        offset = -1 if scenario == "deadline" else 120
        from certweaver.enterprise import canonical_digest
        from certweaver.staging_deployment import deployment_digest

        targeting = {"entrypoint": entrypoint, "plays": []}
        inventory_bytes = (deployment_root / "inventory.yml").read_bytes()
        if scenario == "changed-targets":
            inventory_bytes += b" different"
        return {
            "inputsComplete": True,
            "authorizationVerified": scenario != "unapproved",
            "deploymentEntrypoint": entrypoint,
            "stagingDeploySha256": deployment_digest(
                "b" * 64, targeting["entrypoint"], retain_targets=True,
            ),
            "executionAuthorizationSha256": "b" * 64,
            "localInventorySha256": hashlib.sha256(inventory_bytes).hexdigest(),
            "sshKnownHostsSha256": hashlib.sha256(b"fixture checked host keys").hexdigest(),
            "playbookTargeting": targeting,
            "playbookTargetingSha256": canonical_digest(targeting),
            "ansibleCoreVersion": "2.21.5",
            "run": {
                "runId": "fixture", "subjectBindingSha256": "e" * 64,
                "authorizationSha256": "f" * 64,
                "authorizationVerified": True, "windowOpen": scenario != "closed",
                "deploymentPlanVerified": scenario != "wrong-purpose",
                "windowStart": (datetime.now(UTC) - timedelta(minutes=5)).isoformat(),
                "windowEnd": (datetime.now(UTC) + timedelta(seconds=offset)).isoformat(),
            },
        }

    def launch(command, *, cwd, env, timeout, check, stdin, stdout, stderr):
        calls.append("launch")
        assert command[1:3] == ["-I", "-c"]
        assert command[-3] == "-i"
        assert Path(command[-2]).read_bytes() == b"fixture checked inventory"
        assert Path(command[-1]).read_bytes() == b"fixture committed playbook"
        assert Path(command[-1]).relative_to(cwd).as_posix() == entrypoint
        assert env["ANSIBLE_CONFIG"] == str(cwd / "ansible.cfg")
        assert env["ANSIBLE_HOST_KEY_CHECKING"] == "True"
        assert env["PYTHONPATH"] == str(cwd / "src")
        assert "-F /dev/null" in env["ANSIBLE_SSH_ARGS"]
        assert "-o ControlPath=none" in env["ANSIBLE_SSH_ARGS"]
        assert "-o UserKnownHostsFile=./known_hosts" in env["ANSIBLE_SSH_ARGS"]
        assert "-o GlobalKnownHostsFile=none" in env["ANSIBLE_SSH_ARGS"]
        assert env["ANSIBLE_SSH_EXECUTABLE"] == "/usr/bin/ssh"
        assert not {"ANSIBLE_RUN_TAGS", "ANSIBLE_BECOME"} & env.keys()
        assert 0 < timeout <= 120 and not check
        assert stdin == subprocess.DEVNULL and stderr == subprocess.STDOUT
        stdout.write(b"synthetic transcript\n")
        if scenario == "timeout":
            raise subprocess.TimeoutExpired(command, timeout)
        if scenario == "scope-cleanup":
            from certweaver.staging_deployment import _ScopeCleanupError

            raise _ScopeCleanupError("Staging process scope did not stop")
        return SimpleNamespace(returncode=4 if scenario == "command-failure" else 0)

    monkeypatch.setattr(cli, "check_staging", verify)

    def fake_scope(command, workspace, environment, transcript, remaining, *, unit):
        attempt = json.loads((tmp_path / "evidence" / "attempt.json").read_bytes())
        assert attempt["controllerScopeUnit"] == unit
        assert re.fullmatch(r"certweaver-staging-[0-9a-f]{32}\.scope", unit)
        return launch(command, cwd=workspace, env=environment, timeout=remaining,
                      check=False, stdin=subprocess.DEVNULL, stdout=transcript,
                      stderr=subprocess.STDOUT).returncode

    monkeypatch.setattr("certweaver.staging_deployment._run_in_scope", fake_scope)
    code = {"valid": 0, "activation": 0, "command-failure": 4}.get(scenario, 2)
    assert invoke_cli(monkeypatch, argv) == code
    if scenario in {"valid", "activation", "command-failure", "timeout"}:
        assert calls == ["verify", "launch"]
        evidence = tmp_path / "evidence"
        receipt = json.loads((evidence / "receipt.json").read_bytes())
        assert receipt["status"] == {
            "valid": "ANSIBLE_EXITED_ZERO",
            "activation": "ANSIBLE_EXITED_ZERO", "command-failure": "ANSIBLE_FAILED",
            "timeout": "WINDOW_EXCEEDED",
        }[scenario]
        assert receipt["transcriptSha256"] == hashlib.sha256(b"synthetic transcript\n").hexdigest()
        assert receipt["transcriptBytes"] == len(b"synthetic transcript\n")
        assert (evidence / "known_hosts").read_bytes() == b"fixture checked host keys"
        inventory_snapshot = (evidence / "inventory.yml").read_bytes()
        targeting_snapshot = (evidence / "playbook-targeting.json").read_bytes()
        assert inventory_snapshot == b"fixture checked inventory"
        assert json.loads(targeting_snapshot) == {
            "entrypoint": entrypoint, "plays": [],
        }
        for label, content in (("inventoryFile", inventory_snapshot),
                               ("playbookTargeting", targeting_snapshot)):
            assert receipt[label + "Bytes"] == len(content)
            assert receipt[label + "Sha256"] == hashlib.sha256(content).hexdigest()
        assert receipt["schema"] == "certweaver.staging-deployment-receipt.v2"
        assert receipt["sshKnownHostsSha256"] == hashlib.sha256(
            b"fixture checked host keys"
        ).hexdigest()
        assert receipt["sshKnownHostsBytes"] == len(b"fixture checked host keys")
        assert evidence.stat().st_mode & 0o777 == 0o700
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in evidence.iterdir())
        assert json.loads((evidence / "attempt.json").read_bytes())["status"] == "ATTEMPT_STARTED"
        if scenario == "timeout":
            assert "exceeded its approved window" in capsys.readouterr().err
    elif scenario == "scope-cleanup":
        assert calls == ["verify", "launch"]
        assert (tmp_path / "evidence" / "attempt.json").is_file()
        assert not (tmp_path / "evidence" / "receipt.json").exists()
    else:
        assert "launch" not in calls
        assert "certweaver:" in capsys.readouterr().err
        if scenario == "occupied-evidence":
            assert list(existing.iterdir()) == [existing / "prior"]
            assert (existing / "prior").read_bytes() == b"unchanged"
        else:
            assert not (tmp_path / "evidence").exists()
    assert all(not workspace.exists() for workspace in workspaces)


@pytest.mark.skipif(
    cli.os.name != "posix" or importlib.util.find_spec("ansible") is None,
    reason="The staging launcher requires a POSIX controller with Ansible",
)
def test_staging_deploy_native_ansible_uses_the_private_source(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("certweaver.staging_deployment._controller_home", lambda: tmp_path)

    def local_scope(command, workspace, environment, transcript, remaining, *, unit):
        return subprocess.run(
            command, cwd=workspace, env=environment, timeout=remaining,
            stdin=subprocess.DEVNULL, stdout=transcript, stderr=subprocess.STDOUT,
            check=False,
        ).returncode

    monkeypatch.setattr("certweaver.staging_deployment._run_in_scope", local_scope)
    # The only native task executes a harmless module on the local Ansible controller.
    report = {
        "inputsComplete": True,
        "authorizationVerified": True,
        "deploymentEntrypoint": "playbooks/fixture.yml",
        "stagingDeploySha256": "a" * 64,
        "executionAuthorizationSha256": "b" * 64,
        "localInventorySha256": "c" * 64,
        "playbookTargetingSha256": "d" * 64,
        "ansibleCoreVersion": "2.21.5",
        "run": {
            "runId": "fixture", "subjectBindingSha256": "e" * 64,
            "authorizationSha256": "f" * 64,
            "authorizationVerified": True,
            "windowOpen": True,
            "deploymentPlanVerified": True,
            "windowStart": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
            "windowEnd": (datetime.now(UTC) + timedelta(minutes=2)).isoformat(),
        },
    }

    def verify(*args, deployment_root, **kwargs):
        for relative, contents in {
            "ansible.cfg": "[defaults]\nstdout_callback = default\n",
            "inventory.yml": (
                "all:\n  hosts:\n    reviewed:\n      ansible_connection: local\n"
            ),
            "src/staging_runner_fixture.py": 'print("staged delegated module")\n',
            "playbooks/fixture.yml": """
- name: Verify the exact staging launcher locally
  hosts: reviewed
  gather_facts: false
  tasks:
    - name: Import approved controller source in a delegated process
      ansible.builtin.command:
        argv: ["{{ ansible_playbook_python }}", -m, staging_runner_fixture]
      delegate_to: localhost
      register: approved_module
      changed_when: false
    - name: Check staged controller source
      ansible.builtin.assert:
        that: approved_module.stdout == 'staged delegated module'
""",
        }.items():
            path = deployment_root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents, encoding="utf-8")
        return report

    monkeypatch.setattr(cli, "check_staging", verify)
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda _: object())
    monkeypatch.setenv("ANSIBLE_RUN_TAGS", "would-skip-all-tasks")
    monkeypatch.setenv("ANSIBLE_INVENTORY_ENABLED", "script")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    (tmp_path / "staging_runner_fixture.py").write_text('raise RuntimeError("override")\n')
    assert invoke_cli(monkeypatch, [
        "deploy", "--staging-directory", str(tmp_path), "--source-checkout", str(tmp_path),
        "--provenance-inputs", str(tmp_path / "policy.json"), "--authority-config",
        str(tmp_path / "authority.json"), "--run-plan", str(tmp_path / "run.json"),
        "--staging-evidence-dir", str(tmp_path / "evidence"),
    ]) == 0
    assert "Ansible transcript:" in capsys.readouterr().out
    output = (tmp_path / "evidence" / "ansible.log").read_text()
    assert "Check staged controller source" in output and "failed=0" in output


def test_cli_reports_configuration_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys
) -> None:
    broken = tmp_path / "broken.yml"
    broken.write_text("not: [valid", encoding="utf-8")
    assert invoke_cli(monkeypatch, ["validate", "-c", str(broken)]) == 2
    assert "certweaver: Invalid YAML" in capsys.readouterr().err


def test_cli_deploy_requires_ansible_before_writing_inventory(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli.shutil, "which", lambda _: None)
    inventory = tmp_path / "inventory.yml"
    assert invoke_cli(monkeypatch, ["deploy", "-c", str(CONFIG), "-i", str(inventory)]) == 2
    assert not inventory.exists()
    assert "ansible-playbook is required" in capsys.readouterr().err


def test_cli_deploy_requires_secret_files_before_writing_inventory(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli.shutil, "which", lambda _: "ansible-playbook")
    monkeypatch.setattr(
        cli, "_required_secret_files", lambda _: {"etcd S3 configuration": tmp_path / "absent"}
    )
    inventory = tmp_path / "inventory.yml"
    assert invoke_cli(monkeypatch, ["deploy", "-c", str(CONFIG), "-i", str(inventory)]) == 2
    assert not inventory.exists()
    assert "Required etcd S3 configuration file is missing" in capsys.readouterr().err


def test_required_secret_files_resolve_relative_to_configuration():
    config = cli.load_config(CONFIG)
    files = cli._required_secret_files(config)
    assert files["RKE2/K3s token"] == CONFIG.parent / "secrets" / "rke2-token"
    assert files["etcd S3 configuration"] == CONFIG.parent / "secrets" / "etcd-s3.env"
    config["spec"]["platform"]["loadBalancer"]["enabled"] = False
    assert "Keepalived authentication" not in cli._required_secret_files(config)
    assert cli._required_secret_files({"spec": {"mode": "standalone"}}) == {}


@pytest.mark.parametrize("key", ["etcd-s3-insecure", "etcd-s3-skip-ssl-verify"])
def test_deploy_rejects_unsafe_backup_transport_before_inventory_or_ansible(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], key: str
) -> None:
    data = cli.load_config(CONFIG)
    data.pop("__source_path__")
    secret = tmp_path / "s3.env"
    secret.write_text(f"etcd-s3-secret-key=private-canary\n{key}=true\n", encoding="utf-8")
    data["spec"]["rke2"]["etcdSnapshots"]["s3"]["configSecretFile"] = "s3.env"
    config = tmp_path / "config.yml"
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    inventory = tmp_path / "inventory.yml"
    monkeypatch.setattr(cli.subprocess, "run", lambda *a, **kw: pytest.fail("Ansible invoked"))
    assert invoke_cli(monkeypatch, ["deploy", "-c", str(config), "-i", str(inventory)]) == 2
    assert not inventory.exists()
    output = capsys.readouterr()
    assert f"requires {key}=false" in output.err
    assert "private-canary" not in output.out + output.err


def test_cli_score_rejects_incomplete_evidence(monkeypatch, tmp_path, capsys):
    assert invoke_cli(monkeypatch, ["evidence", "-c", str(CONFIG), "-o", str(tmp_path)]) == 0
    capsys.readouterr()
    assert invoke_cli(monkeypatch, ["score", "-c", str(CONFIG), "--evidence", str(tmp_path)]) == 2
    assert "97/100" in capsys.readouterr().out


def test_cli_score_config_requires_evidence(monkeypatch, capsys):
    assert invoke_cli(monkeypatch, ["score", "-c", str(CONFIG)]) == 2
    assert "requires --evidence" in capsys.readouterr().err


def test_cli_reports_filesystem_errors_without_traceback(monkeypatch, tmp_path, capsys):
    destination = tmp_path / "file"
    destination.write_text("occupied", encoding="utf-8")
    assert (
        invoke_cli(
            monkeypatch,
            ["render-inventory", "-c", str(CONFIG), "-o", str(destination / "inventory.yml")],
        )
        == 2
    )
    error = capsys.readouterr().err
    assert "certweaver:" in error
    assert "Traceback" not in error


def test_doctor_reports_malformed_spec_without_crashing(monkeypatch, tmp_path, capsys):
    config = tmp_path / "invalid.yml"
    config.write_text("spec: null\n", encoding="utf-8")
    assert invoke_cli(monkeypatch, ["doctor", "-c", str(config)]) == 2
    assert "ERROR: Schema:" in capsys.readouterr().out
