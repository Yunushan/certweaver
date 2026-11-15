"""Replay GitHub staging custody and reject substituted run records and archives."""

import hashlib
import json
import runpy
import zipfile

import pytest
import yaml

from certweaver.enterprise import canonical_digest
from certweaver.github_staging_run import RELEASE_GATE_JOBS, STAGING_JOBS
from certweaver.registry import project_root
from certweaver.release_originals import release_scan_artifacts


def prerequisite_job_rows(build):
    jobs_url = build["url"].rsplit("/", 1)[0]
    rows = [{
        **build, "id": 21, "url": f"{jobs_url}/21", "name": "admit",
        "started_at": "2026-11-14T09:01:00Z", "completed_at": "2026-11-14T09:01:00Z",
    }]
    for index, name in enumerate(sorted(RELEASE_GATE_JOBS), 22):
        summary = name == "quality / CI / test"
        rows.append({
            **build, "id": index, "url": f"{jobs_url}/{index}", "name": name,
            "started_at": "2026-11-14T09:03:00Z" if summary else "2026-11-14T09:01:00Z",
            "completed_at": "2026-11-14T09:04:00Z" if summary else "2026-11-14T09:03:00Z",
        })
    return rows


def test_staging_job_replay_matches_the_reviewed_release_workflows():
    root = project_root()

    def jobs(path):
        return yaml.load((root / path).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)["jobs"]

    release = jobs(".github/workflows/release.yml")
    expected = set()
    for gate in ("quality", "security", "codeql"):
        caller = release[gate]
        for fallback, job in jobs(caller["uses"]).items():
            base = f"{caller.get('name', gate)} / {job.get('name', fallback)}"
            matrix = job.get("strategy", {}).get("matrix", {})
            if matrix:
                assert matrix.keys() == {"python"}
                expected.update(f"{base} ({version})" for version in matrix["python"])
            else:
                expected.add(base)
    assert expected == RELEASE_GATE_JOBS
    assert (release.keys() - {"quality", "security", "codeql"}) | expected == STAGING_JOBS


@pytest.mark.parametrize("fault", [
    None, "wrong-attempt", "failed-run", "bad-attestation-job", "publication", "artifact-digest",
    "artifact-member", "mixed-bundles", "wrong-run-artifact", "incomplete-list",
    "other-ciphertext", "wrong-decrypted-archive",
    "old-attempt-artifact", "wrong-report-digest", "job-url", "missing-job-time",
    "signer-before-build", "build-outside-attempt", "candidate-after-build",
    "attestation-during-build", "ciphertext-after-build",
    "attestation-before-signer", "receipt-after-upload", "checksum-missing-time",
    "witness-in-upload-second",
    "missing-matrix-job", "missing-scan", "skipped-admission", "failed-codeql", "unknown-job",
    "duplicate-job-name", "prior-attempt-job", "missing-job-attempt", "pre-admission-gate",
    "gate-finishes-after-build", "summary-before-matrix",
    "no-approval", "rejected-approval", "ambiguous-approval", "wrong-reviewer",
    "self-review-dispatch", "self-review-rerun", "wrong-environment", "wrong-environment-url",
])
def test_replay_staging_run(tmp_path, fault):
    tools = runpy.run_path(str(project_root() / "scripts/check-github-staging-run.py"))
    commit = "a" * 40
    repository = "example/certweaver"
    api = f"https://api.github.com/repos/{repository}/actions"
    head = {"head_sha": commit, "head_branch": "main"}
    run = {
        **head, "id": 43, "run_attempt": 2, "repository": {"id": 77},
        "head_repository": {"id": 77}, "event": "workflow_dispatch",
        "path": ".github/workflows/release.yml", "status": "completed", "conclusion": "success",
        "url": f"{api}/runs/43", "run_started_at": "2026-11-14T09:00:00Z",
        "updated_at": "2026-11-14T09:40:00Z",
        "actor": {"id": 200}, "triggering_actor": {"id": 201},
    }
    environment = {
        "id": 101, "name": "staging-provenance",
        "url": f"https://api.github.com/repos/{repository}/environments/staging-provenance",
    }
    approval = {"user": {"id": 202}, "environments": [environment], "state": "approved"}
    history = [approval]
    approval_policy = {
        "schema": "certweaver.github-staging-review-policy.v1",
        "repository": repository, "environmentId": 101, "reviewerUserIds": [200, 201, 202],
    }
    if fault == "no-approval":
        history.clear()
    elif fault == "rejected-approval":
        approval["state"] = "rejected"
    elif fault == "ambiguous-approval":
        history.append({**approval, "user": {"id": 204}})
    elif fault == "wrong-reviewer":
        approval["user"]["id"] = 204
    elif fault == "self-review-dispatch":
        approval["user"]["id"] = 200
    elif fault == "self-review-rerun":
        approval["user"]["id"] = 201
    elif fault == "wrong-environment":
        environment["id"] = 102
    elif fault == "wrong-environment-url":
        environment["url"] = environment["url"].replace(repository, "other/repo")
    jobs = [
        {"id": index, "run_id": 43, "run_attempt": 2, "run_url": run["url"], "head_sha": commit,
         "url": f"{api}/jobs/{index}", "name": name, "status": "completed",
         "conclusion": conclusion, "started_at": start, "completed_at": end}
        for index, (name, conclusion, start, end) in enumerate(
            (("build", "success", "2026-11-14T09:05:00Z", "2026-11-14T09:24:00Z"),
             ("attest-staging", "success", "2026-11-14T09:30:00Z", "2026-11-14T09:38:00Z"),
             ("publish", "skipped", None, None)), 1,
        )
    ]
    jobs.extend(prerequisite_job_rows(jobs[0]))
    by_name = {job["name"]: job for job in jobs}
    scan = by_name["security / Security / scan"]
    codeql = by_name["codeql / CodeQL / Analyze Python"]
    if fault == "missing-matrix-job":
        jobs.remove(by_name["quality / installed-package (3.12)"])
    elif fault == "missing-scan":
        jobs.remove(scan)
    elif fault == "skipped-admission":
        by_name["admit"]["conclusion"] = "skipped"
    elif fault == "failed-codeql":
        codeql["conclusion"] = "failure"
    elif fault == "unknown-job":
        scan["name"] = "security-elsewhere"
    elif fault == "duplicate-job-name":
        jobs.append({**scan, "id": 99, "url": f"{api}/jobs/99"})
    elif fault == "prior-attempt-job":
        scan["run_attempt"] = 1
    elif fault == "missing-job-attempt":
        del scan["run_attempt"]
    elif fault == "pre-admission-gate":
        scan["started_at"] = "2026-11-14T09:00:59Z"
    elif fault == "gate-finishes-after-build":
        scan["completed_at"] = "2026-11-14T09:05:01Z"
    elif fault == "summary-before-matrix":
        by_name["quality / CI / test"]["started_at"] = "2026-11-14T09:02:59Z"
    bundle = b"verified bundle fixture"
    bundle_sha = hashlib.sha256(bundle).hexdigest()
    candidate = {f"dist/{name}": name.encode() for name in release_scan_artifacts("v0.1.0")}
    packet = {
        "status": "ARTIFACT_PROVENANCE_VERIFIED",
        "schema": "certweaver.github-provenance-report.v1", "repository": repository,
        "signerWorkflow": f"{repository}/.github/workflows/release.yml", "signerDigest": commit,
        "sourceCommit": commit, "sourceRef": "refs/heads/main",
        "verifiedHostedRun": {"repositoryId": "77", "runId": "43", "runAttempt": "2",
                              "event": "workflow_dispatch", "invocationURI":
                              f"https://github.com/{repository}/actions/runs/43/attempts/2"},
        "artifacts": [
            {"artifactId": path.removeprefix("dist/"), "attestationBundleSha256": bundle_sha,
             "artifactSha256": hashlib.sha256(contents).hexdigest(),
             "verifiedAttestationTimes": ["2026-11-14T09:33:00+00:00"]}
            for path, contents in candidate.items()
        ],
        "qualification": {
            "version": "v0.1.0", "checksumManifestSha256": hashlib.sha256(b"sums").hexdigest(),
            "receiptSha256": hashlib.sha256(b"receipt").hexdigest(),
            "attestationBundleSha256": bundle_sha, "checksumBundleSha256": bundle_sha,
            "verifiedReceiptAttestationTimes": ["2026-11-14T09:33:00+00:00"],
            "verifiedChecksumAttestationTimes": ["2026-11-14T09:33:00+00:00"],
            "originalsArchiveSha256": "a" * 64,
            "originalArchiveCustody": {
                "archiveSha256": "a" * 64,
                "ciphertextSha256": hashlib.sha256(b"ciphertext").hexdigest(),
            },
        },
    }
    candidate["dist/SHA256SUMS"] = b"sums"
    candidate["release-evidence/qualification.json"] = b"receipt"
    if fault == "artifact-member":
        candidate["release-evidence/qualification.json"] = b"different receipt"
    if fault == "mixed-bundles":
        packet["artifacts"][0]["attestationBundleSha256"] = "f" * 64
    if fault == "wrong-decrypted-archive":
        packet["qualification"]["originalsArchiveSha256"] = "b" * 64
    if fault == "attestation-before-signer":
        packet["artifacts"][0]["verifiedAttestationTimes"].append("2026-11-14T09:29:59Z")
    elif fault == "receipt-after-upload":
        packet["qualification"]["verifiedReceiptAttestationTimes"] = ["2026-11-14T09:35:01Z"]
    elif fault == "checksum-missing-time":
        del packet["qualification"]["verifiedChecksumAttestationTimes"]
    elif fault == "witness-in-upload-second":
        packet["artifacts"][0]["verifiedAttestationTimes"] = ["2026-11-14T09:35:00.980Z"]
    ciphertext = b"other ciphertext" if fault == "other-ciphertext" else b"ciphertext"
    artifacts = []
    for index, (name, members) in enumerate({
        "release-candidate": candidate,
        "staging-attestation": {"staging-provenance.jsonl": bundle},
        "qualification-originals-encrypted": {"qualification-originals.tar.age": ciphertext},
    }.items(), 10):
        path = tmp_path / f"{name}.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for member, contents in members.items():
                archive.writestr(member, contents)
        artifacts.append({
            "id": index, "name": name, "size_in_bytes": path.stat().st_size,
            "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
            "created_at": ("2026-11-14T09:35:00Z" if name == "staging-attestation"
                           else "2026-11-14T09:20:00Z"),
            "archive_download_url": f"{api}/artifacts/{index}/zip",
            "workflow_run": {**head, "id": 43, "repository_id": 77, "head_repository_id": 77},
        })
    if fault == "wrong-attempt":
        run["run_attempt"] = 1
    elif fault == "failed-run":
        run["conclusion"] = "failure"
    elif fault == "bad-attestation-job":
        jobs[1]["conclusion"] = "skipped"
    elif fault == "publication":
        jobs[2]["conclusion"] = "success"
    elif fault == "artifact-digest":
        artifacts[0]["digest"] = "sha256:" + "0" * 64
    elif fault == "wrong-run-artifact":
        artifacts[0]["workflow_run"]["id"] = 42
    elif fault == "old-attempt-artifact":
        artifacts[0]["created_at"] = "2026-11-14T08:59:59Z"
    elif fault == "job-url":
        jobs[1]["url"] = f"{api}/jobs/8"
    elif fault == "missing-job-time":
        jobs[1]["started_at"] = None
    elif fault == "signer-before-build":
        jobs[1]["started_at"] = "2026-11-14T09:23:59Z"
    elif fault == "build-outside-attempt":
        jobs[0]["started_at"] = "2026-11-14T08:59:59Z"
    elif fault == "candidate-after-build":
        artifacts[0]["created_at"] = "2026-11-14T09:35:00Z"
    elif fault == "attestation-during-build":
        artifacts[1]["created_at"] = "2026-11-14T09:20:00Z"
    elif fault == "ciphertext-after-build":
        artifacts[2]["created_at"] = "2026-11-14T09:35:00Z"
    files = {
        "run-attempt.json": run,
        "approvals.json": history,
        "policy.json": approval_policy,
        "jobs.json": {"total_count": len(jobs), "jobs": jobs},
        "artifacts.json": {"total_count": len(artifacts) + (fault == "incomplete-list"),
                           "artifacts": artifacts},
        "preflight.json": {
            "artifactProvenanceReport": packet,
            "artifactProvenanceSha256": (
                "f" * 64 if fault == "wrong-report-digest" else canonical_digest(packet)
            ),
        },
    }
    for name, data in files.items():
        (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
    if fault and fault != "witness-in-upload-second":
        with pytest.raises(tools["InvalidEvidence"]):
            tools["replay"](tmp_path, tmp_path / "preflight.json", tmp_path / "policy.json")
    else:
        report = tools["replay"](tmp_path, tmp_path / "preflight.json", tmp_path / "policy.json")
        assert report["status"] == "MATCHES_RETAINED_STAGING_RUN_RECORDS"
        assert report["runAttempt"] == 2 and report["requiresAuthenticatedCustodyReview"]
        assert report["jobIds"] == {name: by_name[name]["id"] for name in STAGING_JOBS}
        assert report["jobWindows"].keys() == STAGING_JOBS - {"publish"}
        assert report["jobWindows"]["attest-staging"] == {
            "startedAt": "2026-11-14T09:30:00+00:00",
            "completedAt": "2026-11-14T09:38:00+00:00",
        }
        assert report["downloads"]["release-candidate"]["artifactId"] == 10
        assert report["downloads"]["release-candidate"]["producerJobId"] == 1
        assert report["downloads"]["qualification-originals-encrypted"]["producerJobId"] == 1
        assert report["downloads"]["staging-attestation"]["producerJobId"] == 2
        assert report["environmentReview"]["reviewerUserId"] == 202
        assert report["environmentReview"]["requiresAttemptAndTimingReview"]
        assert report["originalSha256"]["approvals.json"] == hashlib.sha256(
            (tmp_path / "approvals.json").read_bytes()
        ).hexdigest()
