"""Review an RKE2 recovery rehearsal without opening its datastore or running a restore."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .enterprise import _reject_constant, _time, _unique_object, canonical_digest
from .errors import ConfigurationError

_SHA256 = re.compile(r"[a-f0-9]{64}")
_IDENTITY = re.compile(r"[a-z0-9][a-z0-9_.-]{0,127}")
_RKE2_VERSION = re.compile(r"v1\.[0-9]+\.[0-9]+\+rke2r[0-9]+")
RUN_MANIFEST_PIN = "rke2RecoveryManifestSha256="
_EVIDENCE_SCHEMA = "certweaver.rke2-recovery-evidence.v1"
_BOUND_EVIDENCE_SCHEMA = "certweaver.rke2-recovery-evidence.v2"
_INTEGRITY_SCHEMA = "certweaver.rke2-backup-integrity.v1"
_BOUND_INTEGRITY_SCHEMA = "certweaver.rke2-backup-integrity.v2"
_INPUTS = ("manifest", "timeline", "integrity", "canary")
_INPUT_LIMIT = 65536
_EVIDENCE_LIMIT = len(_INPUTS) * (4 * ((_INPUT_LIMIT + 2) // 3)) + 16384
_EVENTS = (
    "recoveryStartedAt", "independentAccessAt", "replacementReadyAt", "backupRetrievedAt",
    "restoreCompletedAt", "quorumHealthyAt", "consumerAcceptedAt",
)


def _require(condition, message):
    if not condition:
        raise ConfigurationError(f"RKE2 recovery: {message}")


def _sha(value):
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _identity(value):
    return isinstance(value, str) and _IDENTITY.fullmatch(value) is not None


def _fields(data, fields):
    return isinstance(data, dict) and data.keys() == set(fields)


def _open_regular(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
    stream = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise OSError("regular file required")
    return stream


def _read_input(path, label):
    try:
        with _open_regular(path) as source:
            return source.read(_INPUT_LIMIT + 1)
    except OSError:
        raise ConfigurationError(f"RKE2 recovery: cannot read {label}") from None


def _document(raw, label, *, sha256=None):
    try:
        _require(0 < len(raw) <= _INPUT_LIMIT, f"{label} exceeds the size limit or is empty")
        if sha256 is not None:
            _require(hashlib.sha256(raw).hexdigest() == sha256, f"{label} digest mismatch")
        return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ConfigurationError(f"RKE2 recovery: invalid {label}") from None


def _timestamp(value, label):
    try:
        return _time(value)
    except (ValueError, TypeError, AttributeError, OverflowError):
        raise ConfigurationError(f"RKE2 recovery: invalid {label} timestamp") from None


def _manifest(raw, approved_sha256):
    _require(_sha(approved_sha256), "supply the approved recovery manifest SHA-256")
    plan = _document(raw, "recovery manifest", sha256=approved_sha256)
    _require(_fields(plan, {
        "schema", "subjectBindingSha256", "sourceIdentity", "replacementIdentity",
        "snapshot", "recoveryStartDefinition", "rtoSeconds", "rpoSeconds", "canary",
    }) and plan["schema"] == "certweaver.rke2-recovery-manifest.v1",
        "invalid recovery manifest fields")
    _require(
        _sha(plan["subjectBindingSha256"])
        and all(_identity(plan[key]) for key in ("sourceIdentity", "replacementIdentity"))
        and plan["sourceIdentity"] != plan["replacementIdentity"]
        and isinstance(plan["recoveryStartDefinition"], str)
        and 1 <= len(plan["recoveryStartDefinition"].strip()) <= 1024
        and all(type(plan[key]) is int and 1 <= plan[key] <= 31 * 86400
                for key in ("rtoSeconds", "rpoSeconds")),
        "invalid scope, distinct deployment identities, or approved objectives",
    )
    snapshot, canary = plan["snapshot"], plan["canary"]
    _require(
        _fields(snapshot, {"sha256", "bytes", "version", "objectIdentity", "createdAt"})
        and _sha(snapshot["sha256"]) and type(snapshot["bytes"]) is int
        and 0 < snapshot["bytes"] <= 1024 ** 4
        and isinstance(snapshot["version"], str) and _RKE2_VERSION.fullmatch(snapshot["version"])
        and isinstance(snapshot["objectIdentity"], str)
        and 1 <= len(snapshot["objectIdentity"].strip()) <= 1024
        and _fields(canary, {"id", "sha256"})
        and _identity(canary["id"]) and _sha(canary["sha256"]),
        "invalid snapshot or canary identity",
    )
    _timestamp(snapshot["createdAt"], "snapshot creation")
    return plan


def _integrity_run(plan, manifest_sha256, scope):
    from .staging import run_plan_binding

    run = run_plan_binding(plan)
    _require(
        recovery_manifest_pins(plan) == [manifest_sha256]
        and run["subjectBindingSha256"] == scope,
        "recovery manifest pin or scope does not match the run plan",
    )
    return run


def _require_run_window(run, moment):
    _require(
        _timestamp(run["windowStart"], "window start") <= moment
        < _timestamp(run["windowEnd"], "window end"),
        "snapshot verification falls outside the recovery run window",
    )


def check_rke2_backup(
    manifest: Path, approved_sha256: str, snapshot: Path, *, run_plan=None,
) -> dict:
    """Compare a retrieved local snapshot with the approved exact bytes."""
    plan = _manifest(_read_input(manifest, "recovery manifest"), approved_sha256)
    run = None
    if run_plan is not None:
        run = _integrity_run(run_plan, approved_sha256, plan["subjectBindingSha256"])
        _require_run_window(run, datetime.now(UTC))
    expected = plan["snapshot"]
    digest = hashlib.sha256()
    try:
        with _open_regular(snapshot) as source:
            info = os.fstat(source.fileno())
            _require(info.st_size == expected["bytes"], "retrieved snapshot size does not match")
            remaining = expected["bytes"]
            while remaining:
                block = source.read(min(1024 * 1024, remaining))
                _require(block, "retrieved snapshot is truncated")
                digest.update(block)
                remaining -= len(block)
            after = os.fstat(source.fileno())
            _require(
                not source.read(1) and (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                == (info.st_size, info.st_mtime_ns, info.st_ctime_ns),
                "retrieved snapshot changed during verification",
            )
    except OSError:
        raise ConfigurationError("RKE2 recovery: cannot read the retrieved snapshot") from None
    _require(digest.hexdigest() == expected["sha256"], "retrieved snapshot SHA-256 does not match")
    checked = datetime.now(UTC)
    if run is not None:
        _require_run_window(run, checked)
    return {
        "schema": _BOUND_INTEGRITY_SCHEMA if run is not None else _INTEGRITY_SCHEMA,
        **({"run": run} if run is not None else {}),
        "manifestSha256": approved_sha256,
        "subjectBindingSha256": plan["subjectBindingSha256"],
        "snapshotSha256": expected["sha256"],
        "snapshotBytes": expected["bytes"],
        "rke2Version": expected["version"],
        "status": "SNAPSHOT_BYTES_MATCH",
        "checkedAt": checked.isoformat(),
    }


def recovery_manifest_pins(run):
    """Extract manifest pins from the exact outcome covered by run authorization."""
    return [
        line.removeprefix(RUN_MANIFEST_PIN)
        for line in run.get("expectedOutcome", "").splitlines()
        if line.startswith(RUN_MANIFEST_PIN)
    ]


def verify_recovery_objectives(targets, objectives, procedure_ref):
    for name, field in (
        ("recoveryTimeObjective", "rtoSeconds"), ("recoveryPointObjective", "rpoSeconds")
    ):
        objective = objectives[name]
        _require(
            objective["target"] == str(targets[field])
            and (objective["unitAndWindow"] or "").split(";", 1)[0].strip() == "seconds"
            and objective["measurementRef"] == procedure_ref,
            "recovery targets, units or measurement procedure differ from the approved objectives",
        )


def _canary_written_at(raw, expected, label):
    record = _document(raw, label)
    _require(
        _fields(record, {"id", "writtenAt", "value"}) and record["id"] == expected["id"]
        and isinstance(record["value"], str) and 1 <= len(record["value"]) <= 4096
        and canonical_digest(record) == expected["sha256"],
        f"{label} does not match the approved record",
    )
    return _timestamp(record["writtenAt"], "canary write")


def check_recovery_preflight(path, canary_path, run, subject, objectives, rke2_version, now):
    """Verify the approved recovery manifest and original canary before authorization."""
    pins = recovery_manifest_pins(run)
    _require(len(pins) == 1, "the recovery run requires exactly one manifest SHA-256 pin")
    digest = pins[0]
    manifest = _manifest(_read_input(path, "recovery manifest"), digest)
    _require(
        manifest["subjectBindingSha256"] == run["subjectBindingSha256"]
        and manifest["sourceIdentity"] == subject["deploymentProfileId"]
        and manifest["snapshot"]["version"] == rke2_version,
        "recovery manifest scope, source deployment or RKE2 version does not match",
    )
    verify_recovery_objectives(manifest, objectives, run["procedureRef"])
    created = _timestamp(manifest["snapshot"]["createdAt"], "snapshot creation")
    earliest_start = max(now, _timestamp(run["windowStart"], "window start"))
    _require(
        created <= now and (earliest_start - created).total_seconds() <= manifest["rpoSeconds"],
        "snapshot time is in the future or its age already exceeds the approved RPO",
    )
    written = _canary_written_at(
        _read_input(canary_path, "original canary"), manifest["canary"], "original canary",
    )
    _require(written <= created, "original canary was written after snapshot creation")
    _require(
        (earliest_start - written).total_seconds() <= manifest["rpoSeconds"],
        "original canary age already exceeds the approved RPO",
    )
    try:
        rpo = timedelta(seconds=manifest["rpoSeconds"])
        snapshot_deadline = created + rpo
        canary_deadline = written + rpo
    except OverflowError:
        raise ConfigurationError("RKE2 recovery: invalid snapshot RPO deadline") from None
    return {
        "manifestSha256": digest,
        "snapshotRpoDeadline": snapshot_deadline.isoformat(),
        "canaryRpoDeadline": canary_deadline.isoformat(),
    }


def review_rke2_recovery(
    manifest: Path, approved_sha256: str, timeline: Path, receipt: Path, restored_canary: Path,
    *, receipt_sha256: str, now: datetime | None = None, run_plan=None, evidence_output=None,
) -> dict:
    """Measure objectives from the recorded rehearsal chronology and recovered canary."""
    _require((run_plan is None) == (evidence_output is None),
             "supply both a run plan and an evidence output, or neither")
    inputs = {
        name: _read_input(path, name) for name, path in
        zip(_INPUTS, (manifest, timeline, receipt, restored_canary), strict=True)
    }
    moment = now or datetime.now(UTC)
    manifest_record = _manifest(inputs["manifest"], approved_sha256)
    run = None
    if run_plan is not None:
        run = _integrity_run(run_plan, approved_sha256, manifest_record["subjectBindingSha256"])
    report = _review(inputs, manifest_record, approved_sha256, receipt_sha256, moment, run=run)
    if run is not None:
        _check_binding(report, run, run_plan)
        artifact = {
            "schema": _BOUND_EVIDENCE_SCHEMA,
            "run": run,
            "report": report,
            "inputsBase64": {name: base64.b64encode(value).decode("ascii")
                             for name, value in inputs.items()},
        }
        encoded = (json.dumps(artifact, sort_keys=True, separators=(",", ":")) + "\n").encode()
        _require(len(encoded) <= _EVIDENCE_LIMIT, "recovery evidence exceeds the size limit")
        try:
            with os.fdopen(os.open(evidence_output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                           "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError:
            raise ConfigurationError("RKE2 recovery: cannot write new evidence file") from None
        return {**report, "evidenceSha256": hashlib.sha256(encoded).hexdigest()}
    return report


def _review(inputs, plan, approved_sha256, receipt_sha256, moment, *, run):
    snapshot = plan["snapshot"]
    data = _document(inputs["timeline"], "recovery timeline")
    _require(
        _fields(data, {"schema", "manifestSha256", "replacementIdentity", "rke2Version", *_EVENTS})
        and data["schema"] == "certweaver.rke2-recovery-timeline.v1"
        and data["manifestSha256"] == approved_sha256
        and data["replacementIdentity"] == plan["replacementIdentity"]
        and data["rke2Version"] == snapshot["version"],
        "timeline does not match the approved recovery manifest",
    )
    _require(_sha(receipt_sha256), "supply the retained snapshot integrity receipt SHA-256")
    integrity = _document(inputs["integrity"], "snapshot integrity receipt", sha256=receipt_sha256)
    _require(isinstance(integrity, dict), "invalid snapshot integrity receipt")
    fields = {"schema", "manifestSha256", "subjectBindingSha256", "snapshotSha256",
              "snapshotBytes", "rke2Version", "status", "checkedAt"}
    schema = _INTEGRITY_SCHEMA
    if run is not None:
        fields.add("run")
        schema = _BOUND_INTEGRITY_SCHEMA
        _require(integrity.get("run") == run, "snapshot integrity receipt is from a different run")
    _require(
        _fields(integrity, fields) and integrity["schema"] == schema
        and integrity["manifestSha256"] == approved_sha256
        and integrity["subjectBindingSha256"] == plan["subjectBindingSha256"]
        and integrity["snapshotSha256"] == snapshot["sha256"]
        and type(integrity["snapshotBytes"]) is int
        and integrity["snapshotBytes"] == snapshot["bytes"]
        and integrity["rke2Version"] == snapshot["version"]
        and integrity["status"] == "SNAPSHOT_BYTES_MATCH",
        "snapshot integrity receipt does not match the approved recovery manifest",
    )
    written = _canary_written_at(inputs["canary"], plan["canary"], "restored canary")
    started, access, ready, retrieved, restored, quorum, accepted = [
        _timestamp(data[key], key) for key in _EVENTS
    ]
    checked = _timestamp(integrity["checkedAt"], "snapshot verification")
    if run is not None:
        _require_run_window(run, checked)
    created = _timestamp(snapshot["createdAt"], "snapshot creation")
    _require(
        written <= created <= started <= access <= retrieved <= checked <= restored
        and started <= ready <= restored <= quorum <= accepted <= moment,
        "recovery chronology is inconsistent or contains future observations",
    )
    rto = (accepted - started).total_seconds()
    rpo = (started - written).total_seconds()
    rto_met = rto <= plan["rtoSeconds"]
    rpo_met = rpo <= plan["rpoSeconds"]
    return {
        "schema": "certweaver.rke2-recovery-review.v1",
        "manifestSha256": approved_sha256,
        "integrityReceiptSha256": receipt_sha256,
        "subjectBindingSha256": plan["subjectBindingSha256"],
        "snapshotSha256": snapshot["sha256"],
        "restoredCanarySha256": plan["canary"]["sha256"],
        "recoveryStartDefinition": plan["recoveryStartDefinition"],
        "recoveryStartedAt": started.isoformat(),
        "snapshotCheckedAt": checked.isoformat(),
        "consumerAcceptedAt": accepted.isoformat(),
        "recoveredStateWrittenAt": written.isoformat(),
        "rtoObservedSeconds": rto, "rtoTargetSeconds": plan["rtoSeconds"],
        "rpoObservedSeconds": rpo, "rpoTargetSeconds": plan["rpoSeconds"],
        "rtoMet": rto_met, "rpoMet": rpo_met,
        "status": "RECORDED_OBJECTIVES_MET" if rto_met and rpo_met else "OBJECTIVES_MISSED",
    }


def _check_binding(report, run, planned):
    _require(
        recovery_manifest_pins(planned) == [report["manifestSha256"]]
        and run["subjectBindingSha256"] == report["subjectBindingSha256"]
        and _timestamp(run["windowStart"], "window start")
        <= _timestamp(report["recoveryStartedAt"], "recovery start")
        <= _timestamp(report["consumerAcceptedAt"], "consumer acceptance")
        <= _timestamp(run["windowEnd"], "window end"),
        "recovery manifest, scope or chronology does not match the planned run",
    )


def recovery_evidence_run(raw, runs, *, now):
    """Recompute a recognized recovery artifact against its exact run plan."""
    schemas = (_EVIDENCE_SCHEMA, _BOUND_EVIDENCE_SCHEMA)
    marker_present = any(schema.encode("ascii") in raw for schema in schemas)
    if not marker_present and not raw.lstrip().startswith(b"{"):
        return None
    try:
        artifact = json.loads(
            raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        _require(not marker_present, "malformed recovery evidence")
        return None
    if not isinstance(artifact, dict) or artifact.get("schema") not in schemas:
        return None
    _require(
        len(raw) <= _EVIDENCE_LIMIT
        and _fields(artifact, {"schema", "run", "report", "inputsBase64"})
        and _fields(artifact["inputsBase64"], _INPUTS)
        and _fields(artifact["run"], {"runId", "subjectBindingSha256", "authorizationSha256",
                                     "windowStart", "windowEnd"})
        and isinstance(artifact["run"]["runId"], str)
        and artifact["run"]["runId"] in runs
        and isinstance(artifact["report"], dict),
        "invalid recovery evidence fields",
    )
    run = artifact["run"]
    recorded = artifact["report"]
    try:
        inputs = {name: base64.b64decode(value, validate=True)
                  for name, value in artifact["inputsBase64"].items()}
    except (ValueError, TypeError):
        raise ConfigurationError("RKE2 recovery: invalid recovery evidence encoding") from None
    manifest_sha256 = recorded.get("manifestSha256")
    manifest = _manifest(inputs["manifest"], manifest_sha256)
    bound = artifact["schema"] == _BOUND_EVIDENCE_SCHEMA
    report = _review(
        inputs, manifest, manifest_sha256, recorded.get("integrityReceiptSha256"), now,
        run=run if bound else None,
    )
    _require(canonical_digest(recorded) == canonical_digest(report),
             "recovery evidence report differs from replay")
    _check_binding(report, run, runs[run["runId"]])
    return {
        "run": run, "startedAt": report["recoveryStartedAt"],
        "finishedAt": report["consumerAcceptedAt"],
        "passed": report["rtoMet"] and report["rpoMet"],
        "integrityRunBound": bound,
        "sourceIdentity": manifest["sourceIdentity"],
        "rtoSeconds": report["rtoTargetSeconds"], "rpoSeconds": report["rpoTargetSeconds"],
    }
