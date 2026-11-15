"""Exercise cancellation of real local Ansible-style subprocesses."""

import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest

from certweaver import staging_deployment
from certweaver.enterprise import canonical_digest
from certweaver.errors import ConfigurationError
from certweaver.staging_deployment import record_execution

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX staging controller required")


@pytest.fixture(autouse=True)
def controller_home(tmp_path, monkeypatch):
    home = tmp_path / "controller-home"
    home.mkdir(mode=0o700)
    monkeypatch.setattr(staging_deployment, "_controller_home", lambda: home)
    return home


def _controller_report(seconds):
    now = datetime.now(UTC)
    return {
        **{name: "a" * 64 for name in (
            "stagingDeploySha256", "executionAuthorizationSha256", "localInventorySha256",
            "playbookTargetingSha256",
        )},
        "deploymentEntrypoint": "playbooks/rke2-ha.yml",
        "ansibleCoreVersion": "2.19.14",
        "run": {
            "runId": "fixture", "subjectBindingSha256": "b" * 64, "authorizationSha256": "c" * 64,
            "windowStart": (now - timedelta(seconds=1)).isoformat(),
            "windowEnd": (now + timedelta(seconds=seconds)).isoformat(),
        },
    }


def test_each_subject_run_is_dispatched_once_across_evidence_destinations(
    tmp_path, monkeypatch, controller_home,
):
    barrier = Barrier(2)
    report = _controller_report(60)
    launched = []

    def local_scope(command, workspace, environment, transcript, remaining, *, unit):
        launched.append(unit)
        transcript.write(b"local command\n")
        return 0

    def attempt(destination):
        barrier.wait(timeout=10)
        try:
            return record_execution(destination, ["fixture"], tmp_path, {}, report)
        except staging_deployment._RunAlreadyDispatched:
            return None

    monkeypatch.setattr(staging_deployment, "_run_in_scope", local_scope)
    attempts = [tmp_path / "first", tmp_path / "second"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(attempt, attempts)).count(0) == 1
    receipts = {
        json.loads((destination / "receipt.json").read_bytes())["status"]: destination
        for destination in attempts
    }
    assert receipts.keys() == {"ANSIBLE_EXITED_ZERO", "DISPATCH_REPLAY_DENIED"}
    dispatched = receipts["ANSIBLE_EXITED_ZERO"] / "attempt.json"
    claim_root = controller_home / ".local/state/certweaver/staging-runs"
    claim, = claim_root.iterdir()
    record = json.loads(claim.read_bytes())
    assert claim_root.stat().st_mode & 0o777 == 0o700 and claim.stat().st_mode & 0o777 == 0o600
    assert record["attempt"] == str(dispatched)
    assert launched == [record["controllerScopeUnit"]]
    run = report["run"]
    assert claim.stem == canonical_digest({
        "subjectBindingSha256": run["subjectBindingSha256"], "runId": run["runId"],
    })

    # A new decision for the same logical run cannot hide an earlier dispatch.
    run["authorizationSha256"] = "d" * 64
    with pytest.raises(ConfigurationError, match="already has a dispatch claim"):
        record_execution(tmp_path / "retry", ["fixture"], tmp_path, {}, report)
    assert launched == [record["controllerScopeUnit"]]
    run["runId"] = "separately-authorized-fixture"
    assert record_execution(tmp_path / "new-run", ["fixture"], tmp_path, {}, report) == 0
    assert len(launched) == 2 and len(list(claim_root.iterdir())) == 2


def test_claim_sync_failure_leaves_no_published_run(tmp_path, monkeypatch, controller_home):
    run = _controller_report(60)["run"]
    claim_root = controller_home / ".local/state/certweaver/staging-runs"
    original_sync = os.fsync

    def fail_file_sync(descriptor):
        if stat.S_ISREG(os.fstat(descriptor).st_mode):
            assert not list(claim_root.glob("*.json"))
            raise OSError("injected claim write failure")
        original_sync(descriptor)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_file_sync)
        with pytest.raises(ConfigurationError, match="protected persistent state"):
            staging_deployment._claim_run(run, tmp_path / "first", "first.scope")
    assert not list(claim_root.iterdir())

    staging_deployment._claim_run(run, tmp_path / "second", "second.scope")
    claim, = claim_root.iterdir()
    assert json.loads(claim.read_bytes())["controllerScopeUnit"] == "second.scope"


def test_process_exit_before_claim_publication_allows_first_dispatch(tmp_path, controller_home):
    report = _controller_report(60)
    child = """
import json, os, stat, sys
from pathlib import Path
from certweaver import staging_deployment

staging_deployment._controller_home = lambda: Path(sys.argv[2])
original_sync = os.fsync
def exit_after_file_sync(descriptor):
    original_sync(descriptor)
    if stat.S_ISREG(os.fstat(descriptor).st_mode):
        os._exit(83)
os.fsync = exit_after_file_sync
staging_deployment._claim_run(json.loads(sys.argv[1]), Path(sys.argv[3]), "first.scope")
"""
    result = subprocess.run(
        [sys.executable, "-c", child, json.dumps(report["run"]), str(controller_home),
         str(tmp_path / "first")],
        check=False, timeout=15, capture_output=True,
    )
    assert result.returncode == 83, result.stderr
    claim_root = controller_home / ".local/state/certweaver/staging-runs"
    pending, = claim_root.iterdir()
    assert pending.suffix == ".pending"
    assert json.loads(pending.read_bytes())["controllerScopeUnit"] == "first.scope"

    staging_deployment._claim_run(report["run"], tmp_path / "second", "second.scope")
    claim, = claim_root.glob("*.json")
    assert json.loads(claim.read_bytes())["controllerScopeUnit"] == "second.scope"


def test_symlinked_state_is_rejected_before_dispatch(tmp_path, controller_home, monkeypatch):
    outside = tmp_path / "redirect"
    outside.mkdir(mode=0o700)
    (controller_home / ".local").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(
        staging_deployment, "_run_in_scope", lambda *a, **kw: pytest.fail("unexpected launch"),
    )
    destination = tmp_path / "evidence"
    with pytest.raises(ConfigurationError, match="requires protected persistent state"):
        record_execution(destination, ["fixture"], tmp_path, {}, _controller_report(60))
    assert list(outside.iterdir()) == []
    assert json.loads((destination / "receipt.json").read_bytes())["status"] == "CONTROLLER_ERROR"


@pytest.mark.parametrize(("scenario", "receipt_status"), [
    ("normal", "ANSIBLE_EXITED_ZERO"),
    ("command-interrupt", "INTERRUPTED"),
    ("scope-collected", "ANSIBLE_EXITED_ZERO"),
    ("stop-interrupt", None),
    ("inspect-interrupt", None),
    ("scope-still-loaded", None),
])
def test_attempt_retains_scope_and_waits_for_confirmed_cleanup(
    tmp_path, monkeypatch, scenario, receipt_status,
):
    evidence = tmp_path / "evidence"
    report = _controller_report(60)
    events = []
    synced = []
    sync = staging_deployment._sync_directory

    def note_sync(directory):
        sync(directory)
        synced.append(directory)

    def command(argv, **kwargs):
        attempt = json.loads((evidence / "attempt.json").read_bytes())
        unit = attempt["controllerScopeUnit"]
        assert re.fullmatch(r"certweaver-staging-[0-9a-f]{32}\.scope", unit)
        assert attempt["status"] == "ATTEMPT_STARTED"
        assert not (evidence / "receipt.json").exists()
        if argv[0] == "/usr/bin/systemd-run":
            events.append("run")
            assert synced == [evidence, tmp_path]
            assert f"--unit={unit}" in argv
            kwargs["stdout"].write(b"fixture transcript\n")
            if scenario == "command-interrupt":
                raise KeyboardInterrupt
            return subprocess.CompletedProcess(argv, 0)
        assert argv[:2] == ["/usr/bin/systemctl", "--user"] and argv[-1] == unit
        action = argv[2]
        events.append(action)
        if action == "stop":
            if scenario == "stop-interrupt":
                raise KeyboardInterrupt
            return subprocess.CompletedProcess(argv, int(scenario in {
                "scope-collected", "inspect-interrupt", "scope-still-loaded",
            }))
        assert action == "show" and "--property=LoadState" in argv
        if scenario == "inspect-interrupt":
            raise KeyboardInterrupt
        return subprocess.CompletedProcess(
            argv, 0, b"not-found\n" if scenario == "scope-collected" else b"loaded\n",
        )

    monkeypatch.setattr(staging_deployment, "_sync_directory", note_sync)
    monkeypatch.setattr(staging_deployment.subprocess, "run", command)
    if receipt_status == "ANSIBLE_EXITED_ZERO":
        assert record_execution(evidence, ["fixture"], tmp_path, {}, report) == 0
    else:
        reason = "command interrupted" if receipt_status else "scope.*incomplete attempt"
        with pytest.raises(ConfigurationError, match=reason):
            record_execution(evidence, ["fixture"], tmp_path, {}, report)

    assert events == (
        ["run", "stop", "show"]
        if scenario in {"scope-collected", "inspect-interrupt", "scope-still-loaded"}
        else ["run", "stop"]
    )
    assert (evidence / "ansible.log").read_bytes() == b"fixture transcript\n"
    if receipt_status is None:
        assert not (evidence / "receipt.json").exists()
    else:
        receipt = json.loads((evidence / "receipt.json").read_bytes())
        assert receipt["status"] == receipt_status
        assert "controllerScopeUnit" not in receipt


def _require_user_scopes():
    try:
        live = subprocess.run(
            ["/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--", "/usr/bin/true"],
            check=False, capture_output=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        pytest.skip("systemd user scopes are unavailable")
    if live.returncode:
        pytest.skip("systemd user scopes are unavailable")


@pytest.mark.parametrize("interrupt", [False, True])
def test_cancellation_stops_local_worker_before_finalizing_transcript(tmp_path, interrupt):
    _require_user_scopes()
    report = _controller_report(8 if interrupt else 2)
    worker = (
        "import time; from pathlib import Path; Path('worker-started').touch(); "
        "time.sleep(3); print('worker wrote after cancellation', flush=True); "
        "Path('late').touch()"
    )
    command = [
        sys.executable, "-c",
        "import subprocess,sys,time; "
        "subprocess.Popen([sys.executable,'-c',sys.argv[1]],start_new_session=True); "
        "print('worker launched', flush=True); time.sleep(15)",
        worker,
    ]
    trigger = None
    previous_handler = signal.getsignal(signal.SIGINT)
    if interrupt:
        signal.signal(signal.SIGINT, signal.default_int_handler)
        trigger = subprocess.Popen([sys.executable, "-c",
            "import os,signal,sys,time; from pathlib import Path; timeout=time.monotonic()+4\n"
            "while not Path('worker-started').exists() and time.monotonic() < timeout: "
            "time.sleep(0.02)\n"
            "assert Path('worker-started').exists(); os.kill(int(sys.argv[1]), signal.SIGINT)",
            str(os.getpid()),
        ], cwd=tmp_path)
    evidence = tmp_path / "evidence"
    try:
        with pytest.raises(ConfigurationError, match="interrupted" if interrupt else "exceeded"):
            record_execution(evidence, command, tmp_path, os.environ.copy(), report)
    finally:
        signal.signal(signal.SIGINT, previous_handler)
        if trigger is not None:
            assert trigger.wait(timeout=5) == 0
    assert (tmp_path / "worker-started").exists()
    time.sleep(3.1)
    assert not (tmp_path / "late").exists()
    receipt = json.loads((evidence / "receipt.json").read_bytes())
    transcript = (evidence / "ansible.log").read_bytes()
    assert receipt["status"] == ("INTERRUPTED" if interrupt else "WINDOW_EXCEEDED")
    assert transcript == b"worker launched\n"
    assert receipt["transcriptBytes"] == len(transcript)
    assert receipt["transcriptSha256"] == hashlib.sha256(transcript).hexdigest()


def test_scope_can_be_located_after_abrupt_controller_exit(tmp_path, controller_home):
    _require_user_scopes()
    evidence = tmp_path / "evidence"
    report = _controller_report(30)
    process = subprocess.Popen([
        sys.executable, "-c",
        "import json,os,sys; from pathlib import Path; "
        "from certweaver import staging_deployment; "
        "staging_deployment._controller_home = lambda: Path(sys.argv[3]); "
        "staging_deployment.record_execution("
        "Path('evidence'), [sys.executable, '-c', sys.argv[2]], "
        "Path.cwd(), os.environ.copy(), json.loads(sys.argv[1]))",
        json.dumps(report),
        "import time; from pathlib import Path; Path('scope-running').touch(); time.sleep(60)",
        str(controller_home),
    ], cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while not (tmp_path / "scope-running").exists() and process.poll() is None:
            assert time.monotonic() < deadline, "Test worker did not enter its scope"
            time.sleep(0.02)
        assert (tmp_path / "scope-running").exists()

        attempt = evidence / "attempt.json"
        original = attempt.read_bytes()
        unit = json.loads(original)["controllerScopeUnit"]
        assert re.fullmatch(r"certweaver-staging-[0-9a-f]{32}\.scope", unit)
        process.kill()
        assert process.wait(timeout=5) == -signal.SIGKILL
        assert attempt.read_bytes() == original
        assert not (evidence / "receipt.json").exists()
        running = subprocess.run(
            ["/usr/bin/systemctl", "--user", "show", "--property=ActiveState", "--value", unit],
            check=True, capture_output=True, timeout=5,
        )
        assert running.stdout.strip() == b"active", running.stdout
        with pytest.raises(ConfigurationError, match="already has a dispatch claim"):
            record_execution(tmp_path / "replay", ["/usr/bin/false"], tmp_path, {}, report)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        attempt = evidence / "attempt.json"
        if attempt.is_file():
            unit = json.loads(attempt.read_bytes())["controllerScopeUnit"]
            assert re.fullmatch(r"certweaver-staging-[0-9a-f]{32}\.scope", unit)
            subprocess.run(
                ["/usr/bin/systemctl", "--user", "stop", unit],
                check=True, capture_output=True, timeout=10,
            )


@pytest.mark.skipif(os.name != "posix", reason="POSIX SSH controller required")
@pytest.mark.parametrize("case", [
    "valid", "wrong-port", "wildcard", "marker", "malformed-key", "duplicate",
    "writable", "symlink",
])
def test_snapshot_ssh_host_keys_is_scoped_to_reviewed_endpoints(tmp_path, case):
    from base64 import b64encode

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from certweaver.ssh_host_keys import snapshot_ssh_host_keys

    key = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH,
    ).decode("ascii")
    original = tmp_path / "trusted"
    path = original
    entries = ["192.0.2.10", "[192.0.2.11]:2222"]
    if case == "wrong-port":
        entries[1] = "192.0.2.11"
    elif case == "wildcard":
        entries[1] = "*"
    elif case == "marker":
        entries[1] = "@cert-authority [192.0.2.11]:2222"
    elif case == "malformed-key":
        key = f"ssh-ed25519 {b64encode(b'truncated').decode('ascii')}"
    elif case == "duplicate":
        entries.append(entries[0])
    raw = ("# Review fixture\n" + "".join(f"{host} {key}\n" for host in entries)).encode()
    original.write_bytes(raw)
    if case == "writable":
        original.chmod(0o666)
    elif case == "symlink":
        path = tmp_path / "symlink"
        path.symlink_to(original)
    hosts = {
        "first": {"ansible_host": "192.0.2.10", "ansible_port": 22},
        "second": {"ansible_host": "192.0.2.11", "ansible_port": 2222},
    }
    snapshot = tmp_path / "known_hosts"
    if case == "valid":
        assert snapshot_ssh_host_keys(path, hosts, snapshot) == hashlib.sha256(raw).hexdigest()
        assert snapshot.read_bytes() == raw and snapshot.stat().st_mode & 0o777 == 0o600
        original.write_bytes(b"changed source")
        assert snapshot.read_bytes() == raw
    else:
        with pytest.raises(ConfigurationError, match="protected literal SSH known_hosts"):
            snapshot_ssh_host_keys(path, hosts, snapshot)
        assert not snapshot.exists()
