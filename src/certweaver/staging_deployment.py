"""Capture and verify controller evidence for a full reviewed staging deployment."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from contextlib import ExitStack, suppress
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .enterprise import (
    MAX_DOCUMENT_BYTES,
    MAX_EVIDENCE_BYTES,
    _reject_constant,
    _time,
    _unique_object,
    canonical_digest,
    run_authorization_digest,
    staging_execution_digest,
)
from .errors import ConfigurationError
from .render import playbook_for_mode
from .ssh_host_keys import MAX_KNOWN_HOSTS_BYTES
from .staging_inventory import RKE2_READINESS_ENTRYPOINT

SCHEMA = "certweaver.staging-deployment-receipt.v1"
TARGET_RECEIPT_SCHEMA = "certweaver.staging-deployment-receipt.v2"
_HASH = re.compile(r"[a-f0-9]{64}\Z")
_ENTRYPOINTS = {
    f"playbooks/{playbook_for_mode(mode)}"
    for mode in ("rke2-ha", "k3s-ha", "existing-kubernetes", "standalone", "docker", "windows")
} | {RKE2_READINESS_ENTRYPOINT}


def ssh_host_key_pins(run: dict) -> list[str]:
    prefix = "stagingSshKnownHostsSha256="
    return [
        line.strip().removeprefix(prefix)
        for line in run["expectedOutcome"].splitlines()
        if line.strip().startswith(prefix)
    ]


def deployment_digest(package_digest: str, entrypoint: str, *, retain_targets=False) -> str:
    return canonical_digest({
        "schema": f"certweaver.full-staging-deploy.v{2 if retain_targets else 1}",
        "executionAuthorizationSha256": package_digest,
        "entrypoint": entrypoint,
    })


def deployment_pins(run: dict) -> list[str]:
    prefix = "stagingDeploySha256="
    return [
        line.strip().removeprefix(prefix)
        for line in run["expectedOutcome"].splitlines()
        if line.strip().startswith(prefix)
    ]


def _private_file(path: Path, mode: str):
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(descriptor, mode)


def _write_snapshot(path: Path, raw: bytes) -> None:
    with _private_file(path, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _sync_directory(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_receipt(path: Path, value: dict) -> None:
    raw = json.dumps(value, indent=2, allow_nan=False).encode("utf-8") + b"\n"
    with TemporaryDirectory(prefix=".staging-receipt-", dir=path.parent) as temporary:
        pending = Path(temporary) / path.name
        _write_snapshot(pending, raw)
        os.link(pending, path)
        _sync_directory(path.parent)


class _ScopeCleanupError(ConfigurationError):
    """Local process scope cleanup could not be verified."""


class _RunAlreadyDispatched(ConfigurationError):
    """The local controller has already claimed this logical staging run."""


def _controller_home() -> Path:
    from pwd import getpwuid

    return Path(getpwuid(os.geteuid()).pw_dir)


def _require_protected_parent(parent: Path, message: str) -> None:
    if parent.resolve(strict=True) != parent:
        raise ConfigurationError(message)
    for directory in (parent, *parent.parents):
        details = directory.stat()
        sticky_ancestor = directory != parent and details.st_uid == 0 and (
            details.st_mode & stat.S_ISVTX
        )
        if (
            not stat.S_ISDIR(details.st_mode) or details.st_uid not in (0, os.geteuid())
            or (details.st_mode & 0o022 and not sticky_ancestor)
        ):
            raise ConfigurationError(message)


def _publish_claim(directory: int, name: str, raw: bytes) -> None:
    pending = f".{uuid4().hex}.pending"
    descriptor = os.open(
        pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
        dir_fd=directory,
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(pending, name, src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
        except FileExistsError:
            raise _RunAlreadyDispatched(
                "This staging run already has a dispatch claim on this controller account. "
                "Inspect the prior attempt before taking further action."
            ) from None
        os.fsync(directory)
    finally:
        os.unlink(pending, dir_fd=directory)


def _claim_run(run: dict, attempt: Path, unit: str) -> None:
    """Reserve one dispatch for the run ID and subject on this controller account."""
    key = canonical_digest({
        "subjectBindingSha256": run["subjectBindingSha256"], "runId": run["runId"],
    })
    raw = json.dumps({
        "runId": run["runId"], "subjectBindingSha256": run["subjectBindingSha256"],
        "authorizationSha256": run["authorizationSha256"],
        "attempt": str(attempt.absolute()), "controllerScopeUnit": unit,
    }, indent=2, allow_nan=False).encode("utf-8") + b"\n"
    message = "Staging run dispatch requires protected persistent state for the controller account"
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        home = _controller_home()
        _require_protected_parent(home, message)
        with ExitStack() as stack:
            fd = os.open(home, flags)
            stack.callback(os.close, fd)
            for name in (".local", "state", "certweaver", "staging-runs"):
                with suppress(FileExistsError):
                    os.mkdir(name, mode=0o700, dir_fd=fd)
                os.fsync(fd)
                fd = os.open(name, flags, dir_fd=fd)
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                if info.st_uid != os.geteuid() or info.st_mode & 0o022 or (
                    name == "staging-runs" and stat.S_IMODE(info.st_mode) != 0o700
                ):
                    raise ConfigurationError(message)
            _publish_claim(fd, f"{key}.json", raw)
    except (OSError, KeyError, RuntimeError) as exc:
        raise ConfigurationError(message) from exc


def _run_in_scope(command, workspace, environment, transcript, remaining, *, unit):
    systemctl = ["/usr/bin/systemctl", "--user"]
    try:
        completed = subprocess.run(
            [
                "/usr/bin/systemd-run", "--user", "--scope", "--quiet", f"--unit={unit}",
                "--property=KillMode=control-group", "--property=KillSignal=SIGKILL",
                f"--property=RuntimeMaxSec={max(1, int(remaining * 1_000_000))}us",
                "--", *command,
            ],
            check=False, cwd=workspace, env=environment, timeout=remaining,
            stdin=subprocess.DEVNULL, stdout=transcript, stderr=subprocess.STDOUT,
        )
    finally:
        try:
            stopped = subprocess.run(
                [*systemctl, "stop", unit], check=False, env=environment,
                timeout=10, stdin=subprocess.DEVNULL, capture_output=True,
            )
            if stopped.returncode:
                state = subprocess.run(
                    [*systemctl, "show", "--property=LoadState", "--value", unit],
                    check=True, env=environment, timeout=5, stdin=subprocess.DEVNULL,
                    capture_output=True,
                )
                if state.stdout.strip() != b"not-found":
                    raise _ScopeCleanupError(
                        "Staging process scope did not stop. Inspect the incomplete attempt."
                    )
        except (OSError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
            raise _ScopeCleanupError(
                "Could not confirm staging process scope cleanup. Inspect the incomplete attempt."
            ) from exc
    return completed.returncode


def _deployment_targets(workspace: Path, report: dict) -> dict[str, bytes]:
    """Load the actual inventory and serialize the independently approved target plan."""
    try:
        with (workspace / "inventory.yml").open("rb") as source:
            inventory = source.read(MAX_DOCUMENT_BYTES + 1)
        plan = report["playbookTargeting"]
        targeting = json.dumps(
            plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
        if (
            not 0 < len(inventory) <= MAX_DOCUMENT_BYTES
            or not 0 < len(targeting) <= MAX_DOCUMENT_BYTES
            or hashlib.sha256(inventory).hexdigest() != report["localInventorySha256"]
            or hashlib.sha256(targeting).hexdigest() != report["playbookTargetingSha256"]
            or plan["entrypoint"] != report["deploymentEntrypoint"]
        ):
            raise ValueError("target bytes differ from the approved plan")
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise ConfigurationError("Cannot retain the approved deployment target evidence") from exc
    return {"inventory.yml": inventory, "playbook-targeting.json": targeting}


def record_execution(destination, command, workspace, environment, report) -> int:
    """Write controller output and record the outcome, including incomplete attempts."""
    run = report["run"]
    start, deadline = (_time(run[key]) for key in ("windowStart", "windowEnd"))
    if not start <= datetime.now(UTC) < deadline:
        raise ConfigurationError("The approved staging run window is not open")
    parent = destination.absolute().parent
    _require_protected_parent(
        parent, "Staging evidence requires a protected local parent directory",
    )
    retain_targets = report["stagingDeploySha256"] == deployment_digest(
        report["executionAuthorizationSha256"], report["deploymentEntrypoint"], retain_targets=True,
    )
    target_files = _deployment_targets(workspace, report) if retain_targets else {}
    ssh_evidence = {}
    if "sshKnownHostsSha256" in report:
        try:
            with (workspace / "known_hosts").open("rb") as source:
                keys = source.read(MAX_KNOWN_HOSTS_BYTES + 1)
            digest = hashlib.sha256(keys).hexdigest()
            if (
                not 0 < len(keys) <= MAX_KNOWN_HOSTS_BYTES
                or digest != report["sshKnownHostsSha256"]
            ):
                raise ValueError("SSH snapshot differs from preflight")
        except (OSError, ValueError) as exc:
            raise ConfigurationError("Cannot retain the approved SSH known_hosts snapshot") from exc
        ssh_evidence = {"sshKnownHostsSha256": digest, "sshKnownHostsBytes": len(keys)}
    destination.mkdir(mode=0o700)
    if ssh_evidence:
        _write_snapshot(destination / "known_hosts", keys)
    for name, raw in target_files.items():
        _write_snapshot(destination / name, raw)
    with _private_file(destination / "ansible.log", "w+b") as transcript:
        started = datetime.now(UTC)
        receipt = {
            "schema": TARGET_RECEIPT_SCHEMA if retain_targets else SCHEMA,
            "run": {key: run[key] for key in (
                "runId", "subjectBindingSha256", "authorizationSha256", "windowStart", "windowEnd",
            )},
            "entrypoint": report["deploymentEntrypoint"],
            "stagingDeploymentSha256": report["stagingDeploySha256"],
            "stagingExecutionSha256": report["executionAuthorizationSha256"],
            "inventoryFileSha256": report["localInventorySha256"],
            "playbookTargetingSha256": report["playbookTargetingSha256"],
            "ansibleCoreVersion": report["ansibleCoreVersion"],
            "startedAt": started.isoformat(),
            **ssh_evidence,
        }
        if target_files:
            receipt.update(
                inventoryFileBytes=len(target_files["inventory.yml"]),
                playbookTargetingBytes=len(target_files["playbook-targeting.json"]),
            )
        unit = f"certweaver-staging-{uuid4().hex}.scope"
        attempt = destination / "attempt.json"
        _write_receipt(attempt, {
            **receipt, "status": "ATTEMPT_STARTED", "controllerScopeUnit": unit,
        })
        _sync_directory(parent)
        print(f"Ansible transcript: {destination / 'ansible.log'}", flush=True)
        status, return_code, finished = "CONTROLLER_ERROR", None, None
        scope_stopped = True
        try:
            current = datetime.now(UTC)
            remaining = (deadline - current).total_seconds()
            if current < start:
                raise ConfigurationError("The approved staging run window is not open")
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, 0)
            _claim_run(run, attempt, unit)
            current = datetime.now(UTC)
            if current < start:
                raise ConfigurationError("The approved staging run window is not open")
            remaining = (deadline - current).total_seconds()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, 0)
            return_code = _run_in_scope(
                command, workspace, environment, transcript, remaining, unit=unit,
            )
            finished = datetime.now(UTC)
            if not started <= finished <= deadline:
                raise subprocess.TimeoutExpired(command, remaining)
            status = "ANSIBLE_FAILED" if return_code else "ANSIBLE_EXITED_ZERO"
            return return_code
        except _RunAlreadyDispatched:
            status = "DISPATCH_REPLAY_DENIED"
            raise
        except _ScopeCleanupError:
            scope_stopped = False
            raise
        except subprocess.TimeoutExpired:
            status = "WINDOW_EXCEEDED"
            raise ConfigurationError(
                "Staging command exceeded its approved window. Inspect remote state and cleanup."
            ) from None
        except KeyboardInterrupt:
            status = "INTERRUPTED"
            raise ConfigurationError("Staging command interrupted. Inspect remote state.") from None
        finally:
            if finished is None:
                finished = datetime.now(UTC)
            if scope_stopped:
                transcript.flush()
                os.fsync(transcript.fileno())
                transcript.seek(0)
                digest = hashlib.file_digest(transcript, "sha256").hexdigest()
                _write_receipt(destination / "receipt.json", {
                    **receipt, "status": status, "returnCode": return_code,
                    "finishedAt": finished.isoformat(),
                    "transcriptSha256": digest, "transcriptBytes": transcript.tell(),
                })


def deployment_evidence_run(raw: bytes, runs: dict) -> dict | None:
    """Replay controller receipt bindings. Independent review authenticates the observation."""
    if not raw.lstrip().startswith((b"{", b"\xef\xbb\xbf")):
        return None
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        if SCHEMA.encode() in raw or TARGET_RECEIPT_SCHEMA.encode() in raw:
            raise ValueError("malformed staging controller receipt") from None
        return None
    if not isinstance(value, dict) or value.get("schema") not in (SCHEMA, TARGET_RECEIPT_SCHEMA):
        return None
    try:
        run = value["run"]
        run_id = run["runId"]
        planned = runs[run_id]
        package = planned["stagingExecution"]
        entrypoint = value["entrypoint"]
        execution = value["stagingExecutionSha256"]
        retain_targets = value["schema"] == TARGET_RECEIPT_SCHEMA
        pin = deployment_digest(execution, entrypoint, retain_targets=retain_targets)
        target_fields = set()
        if retain_targets:
            target_fields = {"inventoryFileBytes", "playbookTargetingBytes"}
        if any(
            type(value[key]) is not int or not 0 < value[key] <= MAX_DOCUMENT_BYTES
            for key in target_fields
        ):
            raise ValueError("invalid deployment target evidence byte count")
        started, finished = (_time(value[key]) for key in ("startedAt", "finishedAt"))
        ssh_pins = ssh_host_key_pins(planned)
        ssh_fields = {"sshKnownHostsSha256", "sshKnownHostsBytes"} if ssh_pins else set()
        if ssh_pins and (
            entrypoint == "playbooks/windows.yml"
            or not _HASH.fullmatch(value["sshKnownHostsSha256"])
            or ssh_pins != [value["sshKnownHostsSha256"]]
            or type(value["sshKnownHostsBytes"]) is not int
            or not 0 < value["sshKnownHostsBytes"] <= MAX_KNOWN_HOSTS_BYTES
        ):
            raise ValueError("SSH evidence differs from the approved staging run")
        if (
            set(value) != {
                "schema", "run", "entrypoint", "stagingDeploymentSha256", "stagingExecutionSha256",
                "inventoryFileSha256", "playbookTargetingSha256", "ansibleCoreVersion",
                "startedAt", "finishedAt", "status", "returnCode",
                "transcriptSha256", "transcriptBytes",
            } | ssh_fields | target_fields
            or set(run) != {
                "runId", "subjectBindingSha256", "authorizationSha256", "windowStart", "windowEnd",
            }
            or not _time(run["windowStart"]) <= started <= finished <= _time(run["windowEnd"])
            or run["subjectBindingSha256"] != planned["subjectBindingSha256"]
            or not all(run[key] == planned[key] for key in ("windowStart", "windowEnd"))
            or entrypoint not in _ENTRYPOINTS
            or (entrypoint == RKE2_READINESS_ENTRYPOINT and not (retain_targets and ssh_pins))
            or not isinstance(value["ansibleCoreVersion"], str)
            or not re.fullmatch(
                r"[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*", value["ansibleCoreVersion"],
            )
            or any(not _HASH.fullmatch(value[key]) for key in (
                "transcriptSha256", "stagingExecutionSha256", "inventoryFileSha256",
                "playbookTargetingSha256",
            ))
            or type(value["transcriptBytes"]) is not int
            or not 0 < value["transcriptBytes"] <= MAX_EVIDENCE_BYTES
            or value["status"] != "ANSIBLE_EXITED_ZERO"
            or type(value["returnCode"]) is not int or value["returnCode"] != 0
            or execution != staging_execution_digest(planned["subjectBindingSha256"], package)
            or deployment_pins(planned) != [pin] or value["stagingDeploymentSha256"] != pin
            or value["inventoryFileSha256"] != package["inventoryFileSha256"]
            or value["playbookTargetingSha256"] != package["playbookTargetingSha256"]
            or run["authorizationSha256"] != run_authorization_digest(
                run["subjectBindingSha256"], run_id, planned,
            )
        ):
            raise ValueError("controller receipt differs from the approved staging run")
    except (KeyError, TypeError):
        raise ValueError("invalid staging controller receipt") from None
    return {**value, "passed": True}
