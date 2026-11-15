"""Replay retained GitHub staging approval, job and artifact records."""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from datetime import datetime

from .enterprise import _reject_constant, _time, _unique_object, canonical_digest
from .release_originals import original_archive_custody, release_scan_artifacts

RELEASE_WORKFLOW = ".github/workflows/release.yml"
QUALITY_MATRIX_JOBS = {
    *(f"quality / test ({version})" for version in ("3.11", "3.14")),
    *(f"quality / installed-package ({version})" for version in ("3.11", "3.12", "3.13", "3.14")),
}
QUALITY_SUMMARY_JOB = "quality / CI / test"
RELEASE_GATE_JOBS = QUALITY_MATRIX_JOBS | {
    QUALITY_SUMMARY_JOB, "security / Security / scan", "codeql / CodeQL / Analyze Python",
}
STAGING_JOBS = RELEASE_GATE_JOBS | {"admit", "build", "attest-staging", "publish"}
ARTIFACT_JOBS = {
    "release-candidate": "build",
    "qualification-originals-encrypted": "build",
    "staging-attestation": "attest-staging",
}
ZIP_LIMIT = 1024 * 1024 * 1024
DOCUMENT_LIMIT = 8 * 1024 * 1024


class InvalidEvidence(ValueError):
    """The retained provider records do not establish a matching staging run."""


def _require(condition, message):
    if not condition:
        raise InvalidEvidence(message)


def _provider_json(raw, expected_type=dict):
    _require(0 < len(raw) <= DOCUMENT_LIMIT, "missing or oversized provider evidence")
    value = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    _require(isinstance(value, expected_type), "unexpected provider evidence JSON type")
    return value


def _read(path, *, expected_type=dict):
    with path.open("rb") as stream:
        raw = stream.read(DOCUMENT_LIMIT + 1)
    value = _provider_json(raw, expected_type)
    return value, hashlib.sha256(raw).hexdigest()


def _id(value):
    return type(value) is int and value > 0


def _github_time(value):
    _require(isinstance(value, str) and value.endswith("Z"), "expected a GitHub UTC timestamp")
    return datetime.fromisoformat(value)


def _listed(document, key):
    rows = document[key]
    count = document["total_count"]
    _require(isinstance(rows, list) and _id(count) and count <= 100 and count == len(rows),
             f"{key} must be one complete GitHub API page")
    ids = [row["id"] for row in rows]
    _require(all(_id(identity) for identity in ids) and len(set(ids)) == len(rows),
             f"{key} require unique provider IDs")
    return rows


def _archive_digest(path, size, members):
    _require(_id(size) and size <= ZIP_LIMIT, "artifact ZIP size is invalid or too large")
    with path.open("rb") as stream:
        digest, count = hashlib.sha256(), 0
        while chunk := stream.read(1024 * 1024):
            count += len(chunk)
            _require(count <= size, "downloaded artifact ZIP exceeds the observed size")
            digest.update(chunk)
        _require(count == size, "downloaded artifact ZIP size differs from GitHub")
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            files = [item for item in archive.infolist() if not item.is_dir()]
            _require(
                len(files) == len(members) and {item.filename for item in files} == members.keys()
                and sum(item.file_size for item in files) <= ZIP_LIMIT,
                f"unexpected or oversized files in {path.name}",
            )
            for item in files:
                expected = members[item.filename]
                _require(item.file_size > 0, f"empty file in {path.name}")
                with archive.open(item) as content:
                    actual = hashlib.file_digest(content, "sha256").hexdigest()
                _require(actual == expected, f"file differs from provenance in {path.name}")
    return digest.hexdigest()


def _verified_members(provenance):
    qualification = provenance["qualification"]
    custody = original_archive_custody(qualification["originalArchiveCustody"])
    _require(qualification["originalsArchiveSha256"] == custody["archiveSha256"],
             "decrypted original archive differs from signed custody")
    candidate = {
        f"dist/{row['artifactId']}": row["artifactSha256"] for row in provenance["artifacts"]
    }
    required = {f"dist/{name}" for name in release_scan_artifacts(qualification["version"])}
    _require(required <= candidate.keys() <= required | {"dist/SHA256SUMS"}
             and len(candidate) == len(provenance["artifacts"]),
             "expected the full verified artifact inventory")
    checksums = qualification["checksumManifestSha256"]
    _require(candidate.setdefault("dist/SHA256SUMS", checksums) == checksums,
             "checksum manifest differs from the verified inventory")
    candidate["release-evidence/qualification.json"] = qualification["receiptSha256"]
    bundle = qualification["attestationBundleSha256"]
    _require(
        all(re.fullmatch(r"[a-f0-9]{64}", value) for value in (*candidate.values(), bundle))
        and qualification["checksumBundleSha256"] == bundle
        and all(row["attestationBundleSha256"] == bundle for row in provenance["artifacts"]),
        "expected one verified attestation bundle for the complete candidate",
    )
    return {
        "release-candidate": candidate,
        "staging-attestation": {"staging-provenance.jsonl": bundle},
        "qualification-originals-encrypted": {
            "qualification-originals.tar.age": custody["ciphertextSha256"],
        },
    }


def _approval_history(directory, policy_path, run, repository):
    policy, policy_digest = _read(policy_path)
    _require(
        set(policy) == {"schema", "repository", "environmentId", "reviewerUserIds"}
        and policy["schema"] == "certweaver.github-staging-review-policy.v1"
        and policy["repository"].lower() == repository.lower()
        and _id(policy["environmentId"]),
        "invalid reviewed staging-provenance approval policy",
    )
    reviewers = policy["reviewerUserIds"]
    _require(
        isinstance(reviewers, list) and 0 < len(reviewers) <= 100
        and all(_id(value) for value in reviewers) and len(set(reviewers)) == len(reviewers),
        "approval policy must name distinct GitHub user IDs",
    )
    actors = (run["actor"]["id"], run["triggering_actor"]["id"])
    _require(all(_id(value) for value in actors), "invalid GitHub dispatch or rerun actor")
    history, history_digest = _read(directory / "approvals.json", expected_type=list)
    _require(len(history) < 100, "approval history is too large to replay")
    decisions = []
    expected_name = "staging-provenance"
    environment_url = f"https://api.github.com/repos/{repository}/environments/{expected_name}"
    for row in history:
        environments = row["environments"]
        _require(isinstance(environments, list) and environments, "invalid approval environments")
        matched = [
            item for item in environments
            if item["id"] == policy["environmentId"] or item["name"] == expected_name
        ]
        if matched:
            _require(
                len(matched) == 1 and _id(matched[0]["id"])
                and matched[0]["id"] == policy["environmentId"]
                and matched[0]["name"] == expected_name
                and matched[0]["url"].lower() == environment_url.lower(),
                "approval environment differs from the reviewed GitHub environment",
            )
            decisions.append(row)
    _require(len(decisions) == 1 and decisions[0]["state"] == "approved",
             "missing, rejected or ambiguous staging-provenance review history")
    reviewer = decisions[0]["user"]["id"]
    _require(_id(reviewer) and reviewer in reviewers and reviewer not in actors,
             "staging-provenance approval lacks an approved independent reviewer")
    return {
        "environmentId": policy["environmentId"], "reviewerUserId": reviewer,
        "policySha256": policy_digest, "historySha256": history_digest,
        "requiresAttemptAndTimingReview": True,
    }


def _require_signing_times(provenance, signer_start, attestation_upload):
    qualification = provenance["qualification"]
    subjects = {
        f"artifact {row['artifactId']}": row.get("verifiedAttestationTimes")
        for row in provenance["artifacts"]
    }
    subjects.update({
        "qualification receipt": qualification.get("verifiedReceiptAttestationTimes"),
        "checksum manifest": qualification.get("verifiedChecksumAttestationTimes"),
    })
    for label, timestamps in subjects.items():
        _require(isinstance(timestamps, list) and timestamps, f"{label} lacks verified timestamps")
        for value in timestamps:
            _require(isinstance(value, str), f"{label} has an invalid verified timestamp")
            # GitHub's artifact creation time is recorded at whole-second precision.
            witnessed = _time(value).replace(microsecond=0)
            _require(signer_start <= witnessed <= attestation_upload,
                     f"{label} was witnessed outside the signer-to-upload window")


def _replay_jobs(document, run_url, repository, run_id, attempt, commit, started, finished):
    job_ids = {}
    job_windows = {}
    for job in _listed(document, "jobs"):
        _require(
            _id(job["run_id"]) and job["run_id"] == run_id and job["head_sha"] == commit
            and _id(job.get("run_attempt")) and job["run_attempt"] == attempt
            and job["run_url"].lower() in {run_url, f"{run_url}/attempts/{attempt}"},
            "job differs from the verified run attempt or commit",
        )
        name = job["name"]
        _require(name in STAGING_JOBS and name not in job_ids,
                 "unexpected or duplicate staging release job")
        job_url = f"https://api.github.com/repos/{repository.lower()}/actions/jobs/{job['id']}"
        _require(job["url"].lower() == job_url, f"{name} job URL differs from its provider ID")
        expected = "skipped" if name == "publish" else "success"
        _require(job["status"] == "completed" and job["conclusion"] == expected,
                 f"{name} job did not complete with the required outcome")
        job_ids[name] = job["id"]
        if expected == "success":
            start, end = _github_time(job["started_at"]), _github_time(job["completed_at"])
            _require(
                started <= start <= end <= finished
                and (name not in {"build", "attest-staging"} or start < end),
                f"{name} timestamps are outside the reviewed workflow attempt",
            )
            job_windows[name] = (start, end)
    _require(job_ids.keys() == STAGING_JOBS, "missing required staging release jobs")
    admit_end = job_windows["admit"][1]
    build_start, build_end = job_windows["build"]
    _require(
        all(admit_end <= job_windows[name][0] and job_windows[name][1] <= build_start
            for name in RELEASE_GATE_JOBS),
        "release gates must complete between admission and the build",
    )
    _require(
        max(job_windows[name][1] for name in QUALITY_MATRIX_JOBS)
        <= job_windows[QUALITY_SUMMARY_JOB][0],
        "required CI summary started before the quality matrix completed",
    )
    _require(build_end <= job_windows["attest-staging"][0],
             "staging signer started before the build completed")
    return job_ids, job_windows


def _replay_attempt(run, run_url, commit, repo_id, run_id, attempt):
    _require(
        _id(run["id"]) and run["id"] == run_id and _id(run["run_attempt"])
        and run["run_attempt"] == attempt and _id(run["repository"]["id"])
        and run["repository"]["id"] == repo_id and _id(run["head_repository"]["id"])
        and run["head_repository"]["id"] == repo_id and run["head_sha"] == commit
        and run["head_branch"] == "main" and run["event"] == "workflow_dispatch"
        and run["path"] in {
            RELEASE_WORKFLOW, f"{RELEASE_WORKFLOW}@main", f"{RELEASE_WORKFLOW}@refs/heads/main",
        }
        and run["status"] == "completed" and run["conclusion"] == "success"
        and run["url"].lower() in {run_url, f"{run_url}/attempts/{attempt}"},
        "GitHub run attempt differs or has not completed successfully",
    )
    started, finished = _github_time(run["run_started_at"]), _github_time(run["updated_at"])
    _require(started < finished, "GitHub run timestamps are out of order")
    return started, finished


def _matching_artifacts(artifacts, repository, commit, repo_id, run_id, job_windows):
    selected = {}
    for item in _listed(artifacts, "artifacts"):
        name = item["name"]
        if name not in ARTIFACT_JOBS:
            continue
        linked = item["workflow_run"]
        created = _github_time(item["created_at"])
        artifact_url = f"https://api.github.com/repos/{repository.lower()}/actions/artifacts/{item['id']}"
        producer_start, producer_end = job_windows[ARTIFACT_JOBS[name]]
        _require(
            name not in selected and _id(linked["id"]) and linked["id"] == run_id
            and _id(linked["repository_id"]) and linked["repository_id"] == repo_id
            and _id(linked["head_repository_id"]) and linked["head_repository_id"] == repo_id
            and linked["head_sha"] == commit and linked["head_branch"] == "main"
            and item["archive_download_url"].lower() == f"{artifact_url}/zip"
            and producer_start <= created <= producer_end,
            "artifact is duplicated or differs from the reviewed run and producer job window",
        )
        _require(
            _id(item["size_in_bytes"]) and item["size_in_bytes"] <= ZIP_LIMIT
            and isinstance(item["digest"], str)
            and re.fullmatch(r"sha256:[a-f0-9]{64}", item["digest"]),
            f"{name} lacks a bounded size or SHA-256 digest",
        )
        selected[name] = item
    _require(selected.keys() == ARTIFACT_JOBS.keys(), "missing required staging downloads")
    return selected


def replay_staging_run(directory, provenance, approval_policy):
    repository = provenance["repository"]
    commit = provenance["sourceCommit"]
    identity = provenance["verifiedHostedRun"]
    ids = (identity["repositoryId"], identity["runId"], identity["runAttempt"])
    _require(
        provenance["schema"] == "certweaver.github-provenance-report.v1"
        and provenance["status"] == "ARTIFACT_PROVENANCE_VERIFIED"
        and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
        and not {".", ".."} & set(repository.split("/"))
        and re.fullmatch(r"[a-f0-9]{40}", commit)
        and provenance["signerWorkflow"].lower() == f"{repository}/{RELEASE_WORKFLOW}".lower()
        and provenance["signerDigest"] == commit
        and provenance["sourceRef"] == "refs/heads/main"
        and identity["event"] == "workflow_dispatch"
        and all(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value)
                for value in ids),
        "expected verified staging provenance for the exact protected-main release workflow",
    )
    repo_id, run_id, attempt = map(int, ids)
    members = _verified_members(provenance)
    run_url = f"https://api.github.com/repos/{repository.lower()}/actions/runs/{run_id}"
    _require(identity["invocationURI"].lower() == (
        f"https://github.com/{repository.lower()}/actions/runs/{run_id}/attempts/{attempt}"
    ), "verified invocation URL differs from the run coordinates")
    run, run_sha = _read(directory / "run-attempt.json")
    jobs, jobs_sha = _read(directory / "jobs.json")
    artifacts, artifacts_sha = _read(directory / "artifacts.json")
    started, finished = _replay_attempt(run, run_url, commit, repo_id, run_id, attempt)
    review = _approval_history(directory, approval_policy, run, repository)
    job_ids, job_windows = _replay_jobs(
        jobs, run_url, repository, run_id, attempt, commit, started, finished,
    )
    selected = _matching_artifacts(artifacts, repository, commit, repo_id, run_id, job_windows)
    downloads = {}
    for name, item in selected.items():
        if name == "staging-attestation":
            _require_signing_times(
                provenance, job_windows[ARTIFACT_JOBS[name]][0], _github_time(item["created_at"]),
            )
        digest = _archive_digest(directory / f"{name}.zip", item["size_in_bytes"], members[name])
        _require(item["digest"] == f"sha256:{digest}", f"{name} ZIP SHA-256 differs from GitHub")
        downloads[name] = {"artifactId": item["id"], "zipSha256": digest,
                           "producerJobId": job_ids[ARTIFACT_JOBS[name]]}
    return {
        "status": "MATCHES_RETAINED_STAGING_RUN_RECORDS",
        "repository": repository, "commit": commit, "runId": run_id, "runAttempt": attempt,
        "jobIds": job_ids, "downloads": downloads,
        "jobWindows": {
            name: {"startedAt": start.isoformat(), "completedAt": end.isoformat()}
            for name, (start, end) in job_windows.items()
        },
        "originalSha256": {
            "run-attempt.json": run_sha, "jobs.json": jobs_sha,
            "artifacts.json": artifacts_sha, "approvals.json": review["historySha256"],
        },
        "environmentReview": review,
        "requiresAuthenticatedCustodyReview": True,
    }


def replay(directory, provenance_path, approval_policy):
    document, provenance_sha = _read(provenance_path)
    provenance = document.get("artifactProvenanceReport", document)
    if "artifactProvenanceReport" in document:
        _require(document["artifactProvenanceSha256"] == canonical_digest(provenance),
                 "staging report provenance digest differs")
    observed = replay_staging_run(directory, provenance, approval_policy)
    if "hostedStagingRecords" in provenance:
        _require(provenance["hostedStagingRecords"] == observed,
                 "staging report hosted-record replay differs from retained originals")
    return {**observed, "provenanceReportSha256": provenance_sha}
