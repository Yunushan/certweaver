"""Independently verify GitHub build attestations for the assessed artifacts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .enterprise import _framework, _reject_constant, _time, _unique_object, read_document
from .errors import ConfigurationError
from .github_staging_run import RELEASE_WORKFLOW, replay_staging_run
from .release_originals import (
    ARCHIVE_LIMIT,
    RUNTIME_LOCK_PATH,
    SCAN_EXPANDED_LIMIT,
    original_archive_custody,
    release_scan_artifacts,
    verify_archive_expansion,
    verify_dependency_wheels,
    verify_originals,
    verify_package_reports,
    verify_runtime_reports,
    verify_scanner_reports,
)
from .staging import _artifact_digest

_SHA = re.compile(r"[a-f0-9]{64}")
_COMMIT = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+")
_WORKFLOW = re.compile(r"[A-Za-z0-9_.-]+\.ya?ml")
_REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9_./-]+")
_PROVENANCE = "https://slsa.dev/provenance/v1"
_RECEIPT_LIMIT = 1024 * 1024
_CHECKSUM_LIMIT = 64 * 1024
_CHECKSUM_LINE = re.compile(r"([a-f0-9]{64})  ([A-Za-z0-9.+_-]+)")
_BUNDLE_LIMIT = 8 * 1024 * 1024
_VERIFICATION_LIMIT = 8 * 1024 * 1024
_GITHUB_ID = re.compile(r"[1-9][0-9]{0,19}")


def verify_github_provenance(
    assessment_path: Path, artifacts, *, verifier: Path, verifier_sha256, trusted_root: Path,
    trusted_root_sha256, repository, signer_workflow, signer_digest, source_commit, source_ref,
) -> dict:
    """Verify exact artifact bytes using reviewed GitHub/Sigstore trust inputs."""
    _, validator = _framework()
    assessment = read_document(assessment_path)
    if not validator.is_valid(assessment):
        raise ConfigurationError("Invalid staging assessment structure")
    return _verify_subject(
        assessment["subject"], artifacts, verifier=verifier, verifier_sha256=verifier_sha256,
        trusted_root=trusted_root, trusted_root_sha256=trusted_root_sha256, repository=repository,
        signer_workflow=signer_workflow, signer_digest=signer_digest, source_commit=source_commit,
        source_ref=source_ref,
    )


def verify_staging_provenance(
    subject, path: Path, *, now: datetime | None = None, runtime_lock: bytes | None = None,
) -> dict:
    """Load consumer-selected verification inputs for an already parsed assessment subject."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("Oversized")
        inputs = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (OSError, ValueError, RecursionError):
        raise ConfigurationError("Cannot read the local provenance inputs") from None
    fields = {
        "schema", "repository", "signerWorkflow", "signerDigest", "sourceCommit", "sourceRef",
        "verifier", "verifierSha256", "trustedRoot", "trustedRootSha256", "artifacts",
    }
    if (
        not isinstance(inputs, dict)
        or not fields <= inputs.keys() <= fields | {"qualification", "hostedRun", "stagingRecords"}
        or inputs["schema"] != "certweaver.github-provenance-input.v1"
        or any(not isinstance(inputs[key], str) or not inputs[key]
               for key in fields - {"artifacts"})
        or not isinstance(inputs["artifacts"], dict)
    ):
        raise ConfigurationError("Invalid GitHub provenance verification input")

    hosted_run = None
    if "hostedRun" in inputs:
        hosted_run = _hosted_run(inputs["hostedRun"], inputs["repository"], inputs["sourceRef"])

    def local(value):
        if (
            not isinstance(value, str) or not value or "\x00" in value
            or not Path(value).is_absolute()
        ):
            raise ConfigurationError("Provenance inputs require explicit absolute local files")
        return Path(value)

    artifacts = {}
    for artifact_id, pair in inputs["artifacts"].items():
        if not isinstance(pair, dict) or pair.keys() != {"file", "bundle"}:
            raise ConfigurationError("Supply a local file and bundle for every artifact")
        artifacts[artifact_id] = (local(pair["file"]), local(pair["bundle"]))
    qualification = None
    staging_records = None
    if "qualification" in inputs:
        record = inputs["qualification"]
        required = {"file", "bundle", "version"}
        if (
            not isinstance(record, dict)
            or not required <= record.keys() <= required | {"checksums", "originals"}
        ):
            raise ConfigurationError("Qualification requires a local receipt, bundle and version")
        version = record["version"]
        subject_version = subject.get("productVersion")
        if (
            not isinstance(version, str) or not re.fullmatch(r"v[0-9][A-Za-z0-9.+]*", version)
            or not isinstance(subject_version, str)
            or version != "v" + subject_version.removeprefix("v")
        ):
            raise ConfigurationError("Qualification version must match the assessed productVersion")
        source_ref = inputs["sourceRef"]
        if source_ref.startswith("refs/tags/") and source_ref != f"refs/tags/{version}":
            raise ConfigurationError("Qualification version must match the approved release tag")
        launch = subject.get("assuranceClaim") == "PRODUCTION_LAUNCH"
        if launch and (
            inputs["signerWorkflow"].lower() != f"{inputs['repository']}/{RELEASE_WORKFLOW}".lower()
            or inputs["signerDigest"] != inputs["sourceCommit"]
            or source_ref not in {"refs/heads/main", f"refs/tags/{version}"}
        ):
            raise ConfigurationError(
                "Launch qualification requires the committed release workflow from main "
                "or the exact version tag in the source repository"
            )
        checksums = record.get("checksums")
        if "SHA256SUMS" in artifacts:
            if "checksums" in record:
                raise ConfigurationError("Supply the checksum manifest only once")
            manifest = artifacts["SHA256SUMS"]
        else:
            if not isinstance(checksums, dict) or checksums.keys() != {"file", "bundle"}:
                raise ConfigurationError("Supply the local checksum manifest and bundle")
            manifest = (local(checksums["file"]), local(checksums["bundle"]))
        originals = local(record["originals"]) if "originals" in record else None
        if launch and originals is None:
            raise ConfigurationError("Launch qualification requires the retained original reports")
        if launch and not runtime_lock:
            raise ConfigurationError(
                "Launch qualification requires a verified committed runtime lock"
            )
        if launch and hosted_run is None:
            raise ConfigurationError(
                "Launch qualification requires the approved GitHub run attempt"
            )
        if launch and source_ref == "refs/heads/main":
            records = inputs.get("stagingRecords")
            if not isinstance(records, dict) or records.keys() != {"directory", "approvalPolicy"}:
                raise ConfigurationError(
                    "Launch qualification requires retained GitHub staging records"
                )
            staging_records = (local(records["directory"]), local(records["approvalPolicy"]))
        qualification = (
            local(record["file"]), local(record["bundle"]), version, manifest, originals,
        )
    report = _verify_subject(
        subject, artifacts, verifier=local(inputs["verifier"]),
        verifier_sha256=inputs["verifierSha256"], trusted_root=local(inputs["trustedRoot"]),
        trusted_root_sha256=inputs["trustedRootSha256"], repository=inputs["repository"],
        signer_workflow=inputs["signerWorkflow"], signer_digest=inputs["signerDigest"],
        source_commit=inputs["sourceCommit"], source_ref=inputs["sourceRef"],
        qualification=qualification, now=now, runtime_lock=runtime_lock, hosted_run=hosted_run,
    )
    if staging_records is not None:
        directory, policy_path = staging_records
        try:
            report["hostedStagingRecords"] = replay_staging_run(directory, report, policy_path)
        except (OSError, ValueError, TypeError, KeyError, AttributeError,
                zipfile.BadZipFile, RuntimeError) as exc:
            raise ConfigurationError(
                "Retained GitHub staging run evidence did not verify"
            ) from exc
    return report


def _verify_subject(
    subject, artifacts, *, verifier, verifier_sha256, trusted_root, trusted_root_sha256,
    repository, signer_workflow, signer_digest, source_commit, source_ref, qualification=None,
    now=None, runtime_lock=None, hosted_run=None,
):
    commit = subject["gitCommit"]
    rows = subject["releaseArtifacts"]
    ids = [row["artifactId"] for row in rows]
    if not ids or len(ids) != len(set(ids)) or set(ids) != artifacts.keys():
        raise ConfigurationError("Supply an artifact and a bundle for each unique assessment ID")
    signer_repo, separator, workflow = signer_workflow.partition("/.github/workflows/")
    if not (
        isinstance(commit, str) and _COMMIT.fullmatch(commit)
        and source_commit == commit
        and subject["workingTreePatchSha256"] is None
        and _COMMIT.fullmatch(signer_digest)
        and _SHA.fullmatch(verifier_sha256) and _SHA.fullmatch(trusted_root_sha256)
        and verifier.is_absolute() and _REPO.fullmatch(repository)
        and separator and _REPO.fullmatch(signer_repo) and _WORKFLOW.fullmatch(workflow)
        and _REF.fullmatch(source_ref)
        and not any(part in {"", ".", ".."} for part in source_ref.split("/"))
    ):
        raise ConfigurationError("Invalid pinned commit, verifier, trust root or GitHub identity")

    verified = []
    verified_qualification = assessed_manifest = None
    scan_names = (
        release_scan_artifacts(qualification[2])
        if qualification is not None and qualification[4] is not None else set()
    )
    if scan_names and set(ids) - {"SHA256SUMS"} != scan_names:
        raise ConfigurationError("Launch archive replay requires all five release artifacts")
    with tempfile.TemporaryDirectory(prefix="certweaver-provenance-") as directory:
        work = Path(directory)
        distribution = work / "distribution"
        if scan_names:
            distribution.mkdir(mode=0o700)
        scan_remaining = SCAN_EXPANDED_LIMIT
        executable = work / ("gh.exe" if os.name == "nt" else "gh")
        root = work / "trusted-root.jsonl"
        if _copy_verified(verifier, executable) != verifier_sha256:
            raise ConfigurationError("GitHub CLI executable digest mismatch")
        executable.chmod(0o700)
        if _copy_verified(trusted_root, root) != trusted_root_sha256:
            raise ConfigurationError("GitHub attestation trust-root digest mismatch")
        for index, row in enumerate(rows):
            artifact_path, bundle_path = artifacts[row["artifactId"]]
            artifact = work / f"artifact-{index}"
            bundle = work / f"bundle-{index}.jsonl"
            retain_manifest = qualification is not None and row["artifactId"] == "SHA256SUMS"
            retain_scan_input = row["artifactId"] in scan_names
            maximum_bytes = scan_remaining if retain_scan_input else None
            if retain_manifest:
                maximum_bytes = _CHECKSUM_LIMIT
            if _copy_verified(
                artifact_path, artifact, maximum_bytes=maximum_bytes,
            ) != row["sha256"]:
                raise ConfigurationError(f"Assessment artifact {index} digest mismatch")
            bundle_sha256 = _copy_verified(bundle_path, bundle, maximum_bytes=_BUNDLE_LIMIT)
            timestamps = _verify(executable, artifact, bundle, root, repository, signer_workflow,
                                 signer_digest, commit, source_ref, index, hosted_run)
            verified.append({
                "artifactId": row["artifactId"], "artifactSha256": row["sha256"],
                "attestationBundleSha256": bundle_sha256,
                **({"verifiedAttestationTimes": timestamps} if timestamps else {}),
            })
            if retain_manifest:
                assessed_manifest = (artifact, row["sha256"], bundle_sha256, timestamps)
            elif retain_scan_input:
                scan_remaining -= artifact.stat().st_size
                artifact.rename(distribution / row["artifactId"])
            else:
                artifact.unlink()
            bundle.unlink()
        if qualification is not None:
            receipt_file, bundle_file, version, manifest_files, originals_file = qualification
            receipt = work / "qualification.json"
            bundle = work / "qualification-bundle.jsonl"
            receipt_digest = _copy_verified(receipt_file, receipt, maximum_bytes=_RECEIPT_LIMIT)
            bundle_digest = _copy_verified(bundle_file, bundle, maximum_bytes=_BUNDLE_LIMIT)
            claims, checksum_sha = _qualification_claims(
                receipt, rows, commit, version, now or datetime.now(UTC)
            )
            receipt_times = _verify(
                executable, receipt, bundle, root, repository, signer_workflow, signer_digest,
                commit, source_ref, "qualification receipt", hosted_run,
            )
            if assessed_manifest is None:
                manifest_file, manifest_bundle_file = manifest_files
                manifest = work / "SHA256SUMS"
                manifest_bundle = work / "checksums-bundle.jsonl"
                digest = _copy_verified(manifest_file, manifest, maximum_bytes=_CHECKSUM_LIMIT)
                if digest != checksum_sha:
                    raise ConfigurationError("Checksum manifest differs from the signed receipt")
                checksum_bundle_sha = _copy_verified(
                    manifest_bundle_file, manifest_bundle, maximum_bytes=_BUNDLE_LIMIT,
                )
                checksum_times = _verify(
                    executable, manifest, manifest_bundle, root, repository, signer_workflow,
                    signer_digest, commit, source_ref, "checksum manifest", hosted_run,
                )
            else:
                manifest, digest, checksum_bundle_sha, checksum_times = assessed_manifest
            _verify_manifest_entries(manifest, rows)
            verified_qualification = {
                **claims, "receiptSha256": receipt_digest, "attestationBundleSha256": bundle_digest,
                "checksumManifestSha256": digest, "checksumBundleSha256": checksum_bundle_sha,
                **({"verifiedReceiptAttestationTimes": receipt_times,
                    "verifiedChecksumAttestationTimes": checksum_times} if receipt_times else {}),
            }
            if originals_file is not None:
                archive = work / "qualification-originals.tar"
                originals_sha = _copy_verified(originals_file, archive, maximum_bytes=ARCHIVE_LIMIT)
                runtime_lock_sha = (
                    hashlib.sha256(runtime_lock).hexdigest() if runtime_lock is not None else None
                )
                try:
                    record = json.loads(
                        receipt.read_bytes(), object_pairs_hook=_unique_object,
                        parse_constant=_reject_constant,
                    )
                    custody = claims.get("originalArchiveCustody")
                    if (
                        (custody is None and subject.get("assuranceClaim") == "PRODUCTION_LAUNCH")
                        or (custody is not None and custody["archiveSha256"] != originals_sha)
                    ):
                        raise ValueError("The signed receipt does not bind the original archive")
                    originals = verify_originals(archive, record, parse_report=_report_document)
                    verify_scanner_reports(record, originals)
                    verify_package_reports(record, originals)
                    wheels = verify_runtime_reports(record, originals)
                    if runtime_lock_sha is not None:
                        if record["policySourceSha256"].get(RUNTIME_LOCK_PATH) != runtime_lock_sha:
                            raise ValueError("Qualification did not use the committed runtime lock")
                        verify_dependency_wheels(wheels, runtime_lock, originals)
                    verify_archive_expansion(record, originals["archive-inspection.json"],
                                             distribution)
                except (
                    OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
                    RuntimeError, EOFError, tarfile.TarError, zipfile.BadZipFile,
                ):
                    raise ConfigurationError(
                        "Original reports do not support the signed qualification receipt"
                    ) from None
                verified_qualification.update(
                    originalsArchiveSha256=originals_sha, originalReportCount=len(originals),
                    originalScannerReportsVerified=True,
                    originalPackageReportsVerified=True,
                    originalRuntimeReportsVerified=True,
                    originalArchiveInspectionVerified=True,
                )
                if runtime_lock_sha is not None:
                    verified_qualification["runtimeLockSha256"] = runtime_lock_sha
    return {
        "schema": "certweaver.github-provenance-report.v1",
        "status": "ARTIFACT_PROVENANCE_VERIFIED",
        "repository": repository, "signerWorkflow": signer_workflow, "signerDigest": signer_digest,
        "sourceCommit": commit, "sourceRef": source_ref, "predicateType": _PROVENANCE,
        "verifierSha256": verifier_sha256, "trustedRootSha256": trusted_root_sha256,
        "artifacts": verified, "executionAuthorized": False, "enterprisePointsAwarded": 0,
        **({"verifiedHostedRun": hosted_run} if hosted_run is not None else {}),
        **({"qualification": verified_qualification} if verified_qualification is not None else {}),
    }


def _report_document(raw: bytes) -> dict:
    report = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    if not isinstance(report, dict):
        raise ValueError("Original evidence report must be a JSON object")
    return report


def _qualification_claims(path, artifacts, commit, version, now):
    """Check signed receipt claims needed for staging without trusting candidate code."""
    try:
        record = json.loads(
            path.read_bytes(), object_pairs_hook=_unique_object, parse_constant=_reject_constant,
        )
        claimed = record["artifacts"].copy()
        sums = claimed.get("SHA256SUMS")
        assessed = {row["artifactId"]: row["sha256"] for row in artifacts}
        if "SHA256SUMS" not in assessed:
            claimed.pop("SHA256SUMS", None)
        if (
            type(record["schemaVersion"]) is not int or record["schemaVersion"] != 1
            or record["status"] != "DERIVED_QUALIFICATION_EVIDENCE_NOT_PRODUCTION_APPROVAL"
            or record["sourceCommit"] != commit or record["tag"] != version
            or not isinstance(sums, str) or not _SHA.fullmatch(sums) or claimed != assessed
        ):
            raise ValueError("Receipt identity")
        custody = (
            original_archive_custody(record["originalArchiveCustody"])
            if "originalArchiveCustody" in record else None
        )
        vulnerability, secret = record["vulnerabilityScan"], record["secretScan"]
        if (
            set(vulnerability["severities"]) != {"HIGH", "CRITICAL"}
            or vulnerability["target"] != "installed Python runtime"
            or type(vulnerability["blockingFindings"]) is not int
            or vulnerability["blockingFindings"] != 0
            or vulnerability["inventoryReconciled"] is not True
            or secret["target"] != "expanded candidate archives"
            or secret["allSeverities"] is not True or type(secret["findings"]) is not int
            or secret["findings"] != 0
        ):
            raise ValueError("Receipt scan outcomes")
        started, finished = (_time(record[key]) for key in ("startedAt", "finishedAt"))
        database = record["database"]["metadata"]
        updated, downloaded, next_update = (
            _time(database[key]) for key in ("UpdatedAt", "DownloadedAt", "NextUpdate")
        )
        skew, age = timedelta(minutes=5), timedelta(hours=24)
        if (
            type(database["Version"]) is not int or database["Version"] != 2
            or not started <= finished <= now + skew or now - finished > age
            or not started - skew <= downloaded <= finished
            or not updated <= min(downloaded, finished, now) + skew
            or now - updated > age or finished - updated > age
            or not updated < next_update or max(now, finished) >= next_update
        ):
            raise ValueError("Receipt freshness")
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, RecursionError):
        raise ConfigurationError(
            "Qualification receipt does not match the candidate or current scan policy"
        ) from None
    return {
        "version": version, "finishedAt": finished.isoformat(),
        "databaseNextUpdateAt": next_update.isoformat(),
        "freshnessExpiresAt": min(next_update, finished + age, updated + age).isoformat(),
        **({"originalArchiveCustody": custody} if custody is not None else {}),
    }, sums


def _verify_manifest_entries(path, artifacts):
    expected = {row["artifactId"]: row["sha256"] for row in artifacts
                if row["artifactId"] != "SHA256SUMS"}
    entries = {}
    try:
        for line in path.read_bytes().decode("ascii").splitlines():
            match = _CHECKSUM_LINE.fullmatch(line)
            if match is None or match[2] not in expected or match[2] in entries:
                raise ValueError("Invalid checksum entry")
            entries[match[2]] = match[1]
        if entries != expected:
            raise ValueError("Checksum entries differ from assessment")
    except (OSError, ValueError):
        raise ConfigurationError("Checksum manifest differs from the assessed artifacts") from None


def _copy_verified(path, destination, *, maximum_bytes=None):
    try:
        with destination.open("xb") as copy:
            return _artifact_digest(Path(path), copy, maximum_bytes=maximum_bytes)
    except (OSError, ValueError, TypeError):
        raise ConfigurationError("Cannot safely stage a provenance verification input") from None


def _hosted_run(record, repository, source_ref):
    fields = {"repositoryId", "runId", "runAttempt"}
    if (
        not isinstance(record, dict) or record.keys() != fields
        or not _REPO.fullmatch(repository) or not _REF.fullmatch(source_ref)
        or any(not isinstance(record[key], str) or not _GITHUB_ID.fullmatch(record[key])
               for key in fields)
    ):
        raise ConfigurationError("The hosted run requires GitHub repository, run and attempt IDs")
    return {
        **record,
        "invocationURI": f"https://github.com/{repository}/actions/runs/"
                         f"{record['runId']}/attempts/{record['runAttempt']}",
        "event": "push" if source_ref.startswith("refs/tags/") else "workflow_dispatch",
    }


def _require_hosted_invocation(raw, hosted_run, label):
    try:
        reports = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        if not isinstance(reports, list) or not reports:
            raise ValueError("Expected at least one verified attestation")
        matched = False
        timestamps = set()
        for report in reports:
            result = report["verificationResult"]
            certificate = result["signature"]["certificate"]
            uri = certificate.get("runInvocationURI")
            if (
                isinstance(uri, str) and uri.lower() == hosted_run["invocationURI"].lower()
                and certificate.get("sourceRepositoryIdentifier") == hosted_run["repositoryId"]
                and certificate.get("buildTrigger") == hosted_run["event"]
            ):
                matched = True
                if hosted_run["event"] != "workflow_dispatch":
                    return None
                witnessed = result.get("verifiedTimestamps")
                if not isinstance(witnessed, list) or not witnessed:
                    raise ValueError("Missing verified attestation timestamps")
                for entry in witnessed:
                    timestamp = entry["timestamp"]
                    if entry["type"] not in {"Tlog", "TimestampAuthority"} or not isinstance(
                        timestamp, str,
                    ):
                        raise ValueError("Expected a signed observer timestamp")
                    timestamps.add(_time(timestamp))
        if matched:
            return [stamp.isoformat() for stamp in sorted(timestamps)]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ConfigurationError(
            "Cannot read the pinned GitHub CLI verified identity or timestamps",
        ) from None
    raise ConfigurationError(f"Attestation run or repository ID differs for {label}")


def _verify(executable, artifact, bundle, root, repository, signer_workflow,
            signer_digest, commit, source_ref, index, hosted_run):
    cwd = executable.parent
    env = {
        key: value for key, value in os.environ.items() if key.upper() in {"SYSTEMROOT", "WINDIR"}
    }
    env.update(
        HOME=str(cwd), USERPROFILE=str(cwd), GH_CONFIG_DIR=str(cwd),
        GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1", GH_NO_EXTENSION_UPDATE_NOTIFIER="1",
    )
    command = [
        str(executable), "attestation", "verify", str(artifact), "--bundle", str(bundle),
        "--custom-trusted-root", str(root), "--hostname", "github.com", "--repo", repository,
        "--signer-workflow", signer_workflow, "--signer-digest", signer_digest,
        "--source-digest", commit, "--source-ref", source_ref, "--digest-alg", "sha256",
        "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
        "--predicate-type", _PROVENANCE, "--deny-self-hosted-runners",
    ]
    label = f"assessment artifact {index}" if isinstance(index, int) else index
    if hosted_run is not None:
        command.extend(("--format", "json"))
    try:
        with tempfile.TemporaryFile(dir=cwd) as output:
            result = subprocess.run(
                command, check=False, cwd=cwd, env=env, timeout=90, stdin=subprocess.DEVNULL,
                stdout=output if hosted_run is not None else subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if result.returncode:
                raise ConfigurationError(f"Attestation verification failed for {label}")
            if hosted_run is not None:
                if output.tell() > _VERIFICATION_LIMIT:
                    raise ConfigurationError("GitHub CLI identity output exceeds its size limit")
                output.seek(0)
                return _require_hosted_invocation(
                    output.read(_VERIFICATION_LIMIT + 1), hosted_run, label,
                )
    except (OSError, subprocess.TimeoutExpired):
        raise ConfigurationError("Pinned GitHub CLI could not complete verification") from None
    return None
