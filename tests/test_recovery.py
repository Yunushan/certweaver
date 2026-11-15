"""Exercise RKE2 recovery qualification with private, disposable local files."""

import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest

from certweaver.cli import build_parser
from certweaver.enterprise import canonical_digest
from certweaver.errors import ConfigurationError
from certweaver.recovery import check_rke2_backup, review_rke2_recovery
from certweaver.staging import run_plan_binding


@pytest.fixture
def rehearsal(tmp_path):
    now = datetime.now(UTC)
    started = now - timedelta(seconds=30)

    def stamp(seconds):
        return (started + timedelta(seconds=seconds)).isoformat()

    snapshot = tmp_path / "snapshot"
    snapshot.write_bytes(b"synthetic etcd snapshot data" * 50000)
    canary = {"id": "canary-17", "writtenAt": stamp(-25), "value": "fixture-only"}
    plan = {
        "schema": "certweaver.rke2-recovery-manifest.v1",
        "subjectBindingSha256": "a" * 64,
        "sourceIdentity": "source-01", "replacementIdentity": "isolated-01",
        "snapshot": {
            "sha256": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
            "bytes": snapshot.stat().st_size, "version": "v1.36.5+rke2r1",
            "objectIdentity": "backup:protected-generation-1", "createdAt": stamp(-22),
        },
        "recoveryStartDefinition": "Approved isolation event",
        "rtoSeconds": 20, "rpoSeconds": 25,
        "canary": {"id": canary["id"], "sha256": canonical_digest(canary)},
    }
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(plan), encoding="utf-8")
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    integrity = check_rke2_backup(manifest, digest, snapshot)
    integrity["checkedAt"] = stamp(7)
    assert integrity["status"] == "SNAPSHOT_BYTES_MATCH"
    assert set(integrity) == {
        "schema", "manifestSha256", "subjectBindingSha256", "snapshotSha256", "snapshotBytes",
        "rke2Version", "status", "checkedAt",
    }
    timeline = {
        "schema": "certweaver.rke2-recovery-timeline.v1", "manifestSha256": digest,
        "replacementIdentity": "isolated-01", "rke2Version": plan["snapshot"]["version"],
        "recoveryStartedAt": stamp(0), "independentAccessAt": stamp(2),
        "replacementReadyAt": stamp(8), "backupRetrievedAt": stamp(5),
        "restoreCompletedAt": stamp(12), "quorumHealthyAt": stamp(16),
        "consumerAcceptedAt": stamp(20),
    }
    return manifest, digest, snapshot, timeline, integrity, canary, stamp


@pytest.mark.parametrize(
    ("scenario", "error"),
    [("truncated", "size does not match"), ("corrupt", "SHA-256 does not match"),
     ("manifest-replaced", "manifest digest mismatch")],
)
def test_backup_integrity_rejects_wrong_bytes(rehearsal, scenario, error):
    manifest, digest, snapshot, *_ = rehearsal
    if scenario == "truncated":
        snapshot.write_bytes(snapshot.read_bytes()[:-1])
    elif scenario == "corrupt":
        snapshot.write_bytes(b"x" + snapshot.read_bytes()[1:])
    else:
        manifest.write_bytes(manifest.read_bytes() + b" ")
    with pytest.raises(ConfigurationError, match=error):
        check_rke2_backup(manifest, digest, snapshot)


@pytest.mark.parametrize("case", ["exact", "wrong-scope", "closed-window", "wrong-pin"])
def test_backup_check_can_bind_receipt_to_reviewed_window(rehearsal, tmp_path, capsys, case):
    manifest, digest, snapshot, _, _, _, stamp = rehearsal
    plan = {
        "runId": "staging-recovery",
        "procedureRef": "procedure:recovery",
        "operatorRef": "actor:operator",
        "expectedOutcome": f"Confirm byte integrity\nrke2RecoveryManifestSha256={digest}",
        "subjectBindingSha256": "a" * 64,
        "windowStart": stamp(0),
        "windowEnd": stamp(90),
    }
    if case == "wrong-scope":
        plan["subjectBindingSha256"] = "c" * 64
    elif case == "wrong-pin":
        plan["expectedOutcome"] = "Confirm byte integrity"
    elif case == "closed-window":
        plan["windowEnd"] = stamp(10)
    path = tmp_path / "run-plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    args = build_parser().parse_args([
        "rke2-backup-check", "--manifest", str(manifest), "--manifest-sha256", digest,
        "--snapshot", str(snapshot), "--run-plan", str(path),
    ])
    if case != "exact":
        with pytest.raises(ConfigurationError, match="the run plan|recovery run window"):
            args.func(args)
        assert not capsys.readouterr().out
        return
    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "certweaver.rke2-backup-integrity.v2"
    assert result["run"] == run_plan_binding(plan)
    assert result["checkedAt"] >= plan["windowStart"]


@pytest.mark.parametrize(
    ("scenario", "result"),
    [
        ("exact", "RECORDED_OBJECTIVES_MET"), ("slow", "OBJECTIVES_MISSED"),
        ("stale", "OBJECTIVES_MISSED"), ("wrong-target", "timeline does not match"),
        ("wrong-receipt", "receipt does not match"), ("wrong-canary", "canary does not match"),
        ("future", "chronology"), ("unchecked", "chronology"),
        ("altered-receipt", "receipt digest mismatch"),
    ],
)
def test_recovery_review_measures_recovered_state_age(
    rehearsal, tmp_path, capsys, scenario, result,
):
    manifest, digest, snapshot, timeline, receipt, canary, stamp = rehearsal
    if scenario == "slow":
        timeline["consumerAcceptedAt"] = stamp(21)
    elif scenario == "stale":
        content = json.loads(manifest.read_bytes())
        canary["writtenAt"] = stamp(-26)
        content["canary"]["sha256"] = canonical_digest(canary)
        manifest.write_text(json.dumps(content), encoding="utf-8")
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
        timeline["manifestSha256"] = receipt["manifestSha256"] = digest
    elif scenario == "wrong-target":
        timeline["replacementIdentity"] = "source-01"
    elif scenario == "wrong-receipt":
        receipt["snapshotSha256"] = "f" * 64
    elif scenario == "wrong-canary":
        canary["value"] = "unreviewed recovered data"
    elif scenario == "future":
        timeline["consumerAcceptedAt"] = stamp(60)
    elif scenario == "unchecked":
        receipt["checkedAt"] = stamp(15)
    files = []
    for name, payload in [("timeline", timeline), ("receipt", receipt), ("canary", canary)]:
        path = tmp_path / (name + ".json")
        path.write_text(json.dumps(payload), encoding="utf-8")
        files.append(path)
    receipt_digest = hashlib.sha256(files[1].read_bytes()).hexdigest()
    if scenario == "altered-receipt":
        files[1].write_bytes(files[1].read_bytes() + b" ")
    if scenario not in {"exact", "slow", "stale"}:
        with pytest.raises(ConfigurationError, match=result):
            review_rke2_recovery(manifest, digest, *files, receipt_sha256=receipt_digest)
        return
    parser = build_parser()
    args = parser.parse_args([
        "rke2-recovery-review", "--manifest", str(manifest), "--manifest-sha256", digest,
        "--timeline", str(files[0]), "--integrity-receipt", str(files[1]),
        "--integrity-receipt-sha256", receipt_digest,
        "--restored-canary", str(files[2]),
    ])
    assert args.func(args) == (0 if scenario == "exact" else 2)
    reviewed = json.loads(capsys.readouterr().out)
    assert reviewed["status"] == result
    assert reviewed["integrityReceiptSha256"] == receipt_digest
    assert reviewed["rpoObservedSeconds"] == (26 if scenario == "stale" else 25)
    assert reviewed["rtoObservedSeconds"] == (21 if scenario == "slow" else 20)
    assert "fixture-only" not in json.dumps(reviewed)
    assert snapshot.is_file()
