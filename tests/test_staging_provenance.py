"""Exercise the pinned consumer verifier contract without credentials or deployment."""

import hashlib
import io
import json
import os
import subprocess
import tarfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from certweaver.cli import build_parser
from certweaver.enterprise import initialize_enterprise
from certweaver.errors import ConfigurationError
from certweaver.release_originals import (
    ORIGINAL_NAMES,
    ORIGINAL_REPORTS,
    expand_release,
    runtime_sbom_bytes,
)
from certweaver.staging import _artifact_digest
from certweaver.staging_provenance import verify_staging_provenance


@pytest.mark.parametrize(("platform", "change", "valid"), [
    ("nt", None, True), ("posix", None, False),
    ("nt", "path", False), ("nt", "handle", False),
])
def test_artifact_digest_compares_consistent_ctime_sources(tmp_path, monkeypatch, platform,
                                                          change, valid):
    artifact = tmp_path / "artifact"
    data = b"frozen candidate"
    artifact.write_bytes(data)
    observed = artifact.stat()
    details = dict(st_mode=observed.st_mode, st_dev=observed.st_dev, st_ino=observed.st_ino,
                   st_size=len(data), st_mtime_ns=123)
    path_observations = iter([
        SimpleNamespace(**details, st_ctime_ns=10),
        SimpleNamespace(**details, st_ctime_ns=11 if change == "path" else 10),
    ])
    handle_observations = iter([
        SimpleNamespace(**details, st_ctime_ns=20),
        SimpleNamespace(**details, st_ctime_ns=21 if change == "handle" else 20),
    ])
    flags = ("O_RDONLY", "O_BINARY", "O_NOFOLLOW", "O_NONBLOCK")
    file_os = SimpleNamespace(
        **{name: getattr(os, name, 0) for name in flags},
        name=platform, open=os.open, fdopen=os.fdopen, path=os.path,
        fstat=lambda _: next(handle_observations),
    )
    monkeypatch.setattr("certweaver.staging.os", file_os)
    monkeypatch.setattr(type(artifact), "lstat", lambda _: next(path_observations))
    if valid:
        assert _artifact_digest(artifact) == hashlib.sha256(data).hexdigest()
    else:
        with pytest.raises(ValueError, match="changed during verification"):
            _artifact_digest(artifact)


@pytest.mark.parametrize("scenario", [
    "valid", "bad-artifact", "bad-signature", "wrong-executable", "wrong-root",
    "wrong-commit", "omitted-id", "duplicate-id", "oversized-bundle",
])
def test_pinned_provenance_cli(tmp_path, monkeypatch, capsys, scenario):
    assessment = initialize_enterprise(tmp_path / "assessment.json")
    doc = json.loads(assessment.read_bytes())
    commit, signer = "a" * 40, "b" * 40
    doc["subject"]["gitCommit"] = commit
    executable = tmp_path / "local-gh"
    root = tmp_path / "trusted-root.jsonl"
    artifact = tmp_path / "fixture wheel.whl"
    bundle = tmp_path / "attestation.jsonl"
    executable.write_bytes(b"synthetic pinned CLI")
    root.write_bytes(b"synthetic root")
    artifact.write_bytes(b"synthetic wheel")
    bundle.write_bytes(b"synthetic signed bundle")

    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    doc["subject"]["releaseArtifacts"] = [
        {"artifactId": "wheel", "kind": "wheel", "location": "controlled:wheel",
         "sha256": sha(artifact), "provenanceRef": None}
    ]
    assessment.write_text(json.dumps(doc), encoding="utf-8")
    repo, workflow, ref = "example/certweaver", "example/ci/.github/workflows/build.yml", (
        "refs/tags/v0.1.0"
    )
    args = [
        "staging-provenance", str(assessment), "--repo", repo, "--signer-workflow", workflow,
        "--signer-digest", signer, "--source-ref", ref, "--source-commit", commit,
        "--artifact", "extra" if scenario == "omitted-id" else "wheel", str(artifact), str(bundle),
        "--gh", str(executable), "--gh-sha256", sha(executable),
        "--trusted-root", str(root), "--trusted-root-sha256", sha(root),
    ]
    if scenario == "bad-artifact":
        artifact.write_bytes(b"substituted wheel")
    elif scenario == "wrong-executable":
        executable.write_bytes(b"substituted executable")
    elif scenario == "wrong-root":
        root.write_bytes(b"substituted trust root")
    elif scenario == "wrong-commit":
        args[args.index("--source-commit") + 1] = "e" * 40
    elif scenario == "oversized-bundle":
        monkeypatch.setattr("certweaver.staging_provenance._BUNDLE_LIMIT", 1)
    elif scenario == "duplicate-id":
        args.extend(("--artifact", "wheel", str(artifact), str(bundle)))
    monkeypatch.setenv("GH_TOKEN", "fixture-never-pass-token")
    calls = []

    def verify(argv, *, cwd, env, **kwargs):
        calls.append(argv)
        assert Path(argv[0]).parent == cwd and Path(argv[0]).read_bytes() == executable.read_bytes()
        assert Path(argv[3]).parent == cwd and Path(argv[3]).read_bytes() == artifact.read_bytes()
        assert "GH_TOKEN" not in env and env["GH_CONFIG_DIR"] == str(cwd)
        assert argv[1:3] == ["attestation", "verify"]
        assert kwargs["stdin"] == subprocess.DEVNULL and kwargs["timeout"] == 90
        expected = {
            "--repo": repo, "--signer-workflow": workflow, "--signer-digest": signer,
            "--source-digest": commit, "--source-ref": ref, "--hostname": "github.com",
            "--predicate-type": "https://slsa.dev/provenance/v1", "--digest-alg": "sha256",
            "--cert-oidc-issuer": "https://token.actions.githubusercontent.com",
        }
        assert all(argv[argv.index(flag) + 1] == value for flag, value in expected.items())
        for flag, source in (("--bundle", bundle), ("--custom-trusted-root", root)):
            staged = Path(argv[argv.index(flag) + 1])
            assert staged.parent == cwd and staged.read_bytes() == source.read_bytes()
        assert "--deny-self-hosted-runners" in argv
        return subprocess.CompletedProcess(argv, int(scenario == "bad-signature"))

    monkeypatch.setattr("certweaver.staging_provenance.subprocess.run", verify)
    parsed = build_parser().parse_args(args)
    if scenario != "valid":
        with pytest.raises(ConfigurationError):
            parsed.func(parsed)
        assert len(calls) == int(scenario == "bad-signature")
        assert capsys.readouterr().out == ""
        return
    assert parsed.func(parsed) == 0
    raw = capsys.readouterr().out
    result = json.loads(raw)
    assert result["status"] == "ARTIFACT_PROVENANCE_VERIFIED"
    assert result["artifacts"] == [{
        "artifactId": "wheel", "artifactSha256": sha(artifact),
        "attestationBundleSha256": sha(bundle),
    }]
    assert not result["executionAuthorized"] and not result["enterprisePointsAwarded"]
    assert len(calls) == 1 and str(artifact) not in raw
    assert not Path(calls[0][0]).exists()


@pytest.mark.parametrize("scenario", [
    "valid", "version-prefixed", "matching-tag-ref", "wrong-commit", "wrong-version",
    "unassessed-artifact", "failed-scan", "expired", "unsigned-receipt", "oversize",
    "subject-version-mismatch", "missing-subject-version", "tag-ref-mismatch",
    "missing-manifest", "unsigned-manifest", "wrong-manifest-digest", "wrong-manifest-entry",
    "duplicate-manifest-entry", "unassessed-manifest-entry", "assessed-manifest",
    "redundant-manifest",
    "launch-originals", "launch-originals-omitted", "launch-originals-changed",
    "launch-originals-partial-receipt",
    "launch-originals-blocking-finding", "launch-originals-secret-finding",
    "launch-originals-scanner-database",
    "launch-originals-build-output", "launch-originals-rebuild-claim",
    "launch-originals-rebuild-build-link", "launch-originals-rebuild-wrong-artifact",
    "launch-originals-sbom-graph", "launch-originals-pip-inventory",
    "launch-originals-pip-wheel",
    "launch-originals-archive-hash", "launch-originals-malformed-archive",
    "launch-originals-missing-scan-artifact",
    "launch-originals-unpinned-dependency", "launch-originals-missing-runtime-lock",
    "launch-originals-wrong-receipt-lock",
    "launch-originals-missing-locked-wheel", "launch-originals-wrong-runtime-environment",
    "launch-originals-inactive-lock-pin",
    "launch-originals-missing-run", "launch-originals-malformed-run",
    "launch-originals-wrong-repo-id", "launch-originals-wrong-attempt",
    "launch-originals-wrong-trigger", "launch-originals-wrong-receipt-run",
    "launch-originals-wrong-checksums-run", "launch-originals-tag-run",
    "launch-originals-foreign-workflow", "launch-originals-other-signer-commit",
    "launch-originals-branch-run", "launch-originals-other-workflow",
    "launch-originals-missing-staging-records", "launch-originals-bad-staging-records",
    "launch-originals-invalid-cli-json", "launch-originals-missing-witnessed-time",
    "launch-originals-invalid-witnessed-time", "launch-originals-untrusted-time-type",
    "launch-originals-custody-missing", "launch-originals-custody-mismatch",
])
def test_signed_qualification_receipt_is_checked_with_assessed_artifacts(
    tmp_path, monkeypatch, scenario,
):
    names = ("gh", "root", "wheel", "sdist", "sbom", "source-tar", "source-zip",
             "bundle", "receipt", "manifest", "originals")
    paths = {name: tmp_path / name for name in names}
    for name, path in paths.items():
        path.write_bytes(name.encode())

    def digest(name):
        return hashlib.sha256(paths[name].read_bytes()).hexdigest()

    commit = "a" * 40
    subject = {
        "gitCommit": commit, "workingTreePatchSha256": None,
        "productVersion": {
            "version-prefixed": "v0.1.0", "subject-version-mismatch": "0.1.1",
            "missing-subject-version": None,
        }.get(scenario, "0.1.0"),
        "releaseArtifacts": [{"artifactId": "wheel", "sha256": digest("wheel")}],
    }
    moment = datetime.now(UTC)
    label = "v0.1.0"
    manifest_line = f"{digest('wheel')}  wheel\n"
    manifest_text = {
        "wrong-manifest-entry": "c" * 64 + "  wheel\n",
        "duplicate-manifest-entry": manifest_line * 2,
        "unassessed-manifest-entry": manifest_line + "c" * 64 + "  extra\n",
    }.get(scenario, manifest_line)
    paths["manifest"].write_bytes(manifest_text.encode("ascii"))
    assesses_manifest = scenario in {"assessed-manifest", "redundant-manifest"}
    if assesses_manifest:
        subject["releaseArtifacts"].append({
            "artifactId": "SHA256SUMS", "sha256": digest("manifest"),
        })
    record = {
        "schemaVersion": 1, "status": "DERIVED_QUALIFICATION_EVIDENCE_NOT_PRODUCTION_APPROVAL",
        "sourceCommit": commit, "tag": label,
        "artifacts": {"wheel": digest("wheel"), "SHA256SUMS": digest("manifest")},
        "vulnerabilityScan": {
            "target": "installed Python runtime", "severities": ["HIGH", "CRITICAL"],
            "blockingFindings": 0, "inventoryReconciled": True,
        },
        "secretScan": {
            "target": "expanded candidate archives", "allSeverities": True, "findings": 0,
        },
        "startedAt": (moment - timedelta(minutes=3)).isoformat(),
        "finishedAt": (moment - timedelta(minutes=1)).isoformat(),
        "database": {"metadata": {
            "Version": 2, "UpdatedAt": (moment - timedelta(hours=2)).isoformat(),
            "DownloadedAt": (moment - timedelta(minutes=2)).isoformat(),
            "NextUpdate": (moment + timedelta(hours=8)).isoformat(),
        }},
    }
    if scenario == "wrong-commit":
        record["sourceCommit"] = "3" * 40
    elif scenario == "wrong-version":
        record["tag"] = "v0.2.0"
    elif scenario == "unassessed-artifact":
        record["artifacts"]["other"] = "c" * 64
    elif scenario == "failed-scan":
        record["vulnerabilityScan"]["blockingFindings"] = 1
    elif scenario == "expired":
        record["database"]["metadata"]["NextUpdate"] = (
            moment - timedelta(seconds=1)
        ).isoformat()
    elif scenario == "wrong-manifest-digest":
        record["artifacts"]["SHA256SUMS"] = "b" * 64
    launch = scenario.startswith("launch-originals")
    dep_digest = "d" * 64
    lock = f"example-dep==1.2.3 --hash=sha256:{dep_digest}\n".encode()
    if scenario == "launch-originals-missing-locked-wheel":
        lock += f"missing-dep==2.0 --hash=sha256:{'a' * 64}\n".encode()
    elif scenario == "launch-originals-inactive-lock-pin":
        lock = lock.replace(b" --hash", b" ; python_full_version < '3.11' --hash")

    def verify_provenance(configuration):
        return verify_staging_provenance(
            subject, configuration, runtime_lock=(
                lock if launch and scenario != "launch-originals-missing-runtime-lock" else None
            ),
        )

    if launch:
        subject["assuranceClaim"] = "PRODUCTION_LAUNCH"
        package_ids = ("certweaver-0.1.0-py3-none-any.whl", "certweaver-0.1.0.tar.gz")
        artifact_ids = (*package_ids, "certweaver-v0.1.0.sbom.cdx.json",
                        "certweaver-v0.1.0.tar.gz", "certweaver-v0.1.0.zip")
        artifact_keys = ("wheel", "sdist", "sbom", "source-tar", "source-zip")
        for key in ("wheel", "source-zip"):
            with zipfile.ZipFile(paths[key], "w") as archive:
                archive.writestr("fixture.txt", b"reviewed fixture")
        for key in ("sdist", "source-tar"):
            with tarfile.open(paths[key], "w:gz") as archive:
                member = tarfile.TarInfo("fixture.txt")
                member.size = 4
                archive.addfile(member, io.BytesIO(b"demo"))
        packages = dict(zip(package_ids, (digest("wheel"), digest("sdist")), strict=True))
        bill = {
            "bomFormat": "CycloneDX", "serialNumber": "run-id",
            "metadata": {"component": {
                "type": "file", "name": "certweaver-runtime", "version": "0.1.0",
                "bom-ref": "runtime-dir",
            }},
            "components": [{
                "type": "library", "name": "certweaver", "version": "0.1.0",
                "purl": "pkg:pypi/certweaver", "bom-ref": "package",
            }, {
                "type": "library", "name": "example-dep", "version": "1.2.3",
                "purl": "pkg:pypi/example-dep", "bom-ref": "dependency",
            }],
            "dependencies": [{"ref": "runtime-dir", "dependsOn": ["package"]}],
        }
        paths["sbom"].write_bytes(runtime_sbom_bytes(json.loads(json.dumps(bill)), "0.1.0"))
        distribution = tmp_path / "distribution"
        distribution.mkdir()
        for name, key in zip(artifact_ids, artifact_keys, strict=True):
            (distribution / name).write_bytes(paths[key].read_bytes())
        inspection = expand_release(distribution, tmp_path / "inspection")
        if scenario == "launch-originals-malformed-archive":
            paths["source-zip"].write_bytes(b"malformed ZIP bytes")
        if scenario == "launch-originals-missing-scan-artifact":
            artifact_ids, artifact_keys = artifact_ids[:-1], artifact_keys[:-1]
        payload = {name: digest(key) for name, key in zip(artifact_ids, artifact_keys, strict=True)}
        subject["releaseArtifacts"] = [
            {"artifactId": name, "sha256": sha} for name, sha in payload.items()
        ]
        paths["manifest"].write_text(
            "".join(f"{sha}  {name}\n" for name, sha in payload.items()), encoding="ascii",
        )
        record["artifacts"] = {**payload, "SHA256SUMS": digest("manifest")}
        record["policySourceSha256"] = {"ci/python-runtime.lock": (
            "a" * 64 if scenario == "launch-originals-wrong-receipt-lock"
            else hashlib.sha256(lock).hexdigest()
        )}
        reports = {name: {"result": "original"} for name in ORIGINAL_REPORTS}
        record["runtimeInventory"] = {"certweaver": "0.1.0", "example-dep": "1.2.3"}
        if scenario == "launch-originals-sbom-graph":
            bill["dependencies"][0]["dependsOn"] = []
        reports["syft-runtime.sbom.cdx.json"] = bill
        reports["runtime-install.json"] = {"version": "1", "environment": {
            "implementation_name": "cpython", "platform_python_implementation": "CPython",
            "platform_machine": "x86_64", "platform_system": "Linux",
            "python_version": "3.11",
            "python_full_version": "3.11.19" if scenario == (
                "launch-originals-wrong-runtime-environment"
            ) else "3.11.18",
        }, "install": [{
            "metadata": {
                "name": "certweaver",
                "version": "0.2.0" if scenario == "launch-originals-pip-inventory" else "0.1.0",
            },
            "download_info": {
                "url": f"file:///wheelhouse/{package_ids[0]}",
                "archive_info": {"hashes": {
                    "sha256": "0" * 64 if scenario == "launch-originals-pip-wheel"
                    else packages[package_ids[0]],
                }},
            },
            "is_direct": False, "is_yanked": False,
        }, {
            "metadata": {"name": "example-dep", "version": "1.2.3"},
            "download_info": {
                "url": "file:///wheelhouse/example_dep-1.2.3-py3-none-any.whl",
                "archive_info": {"hashes": {
                    "sha256": "e" * 64 if scenario == "launch-originals-unpinned-dependency"
                    else dep_digest,
                }},
            },
            "is_direct": False, "is_yanked": False,
        }]}
        record["archiveInspection"] = {
            key: inspection[key] for key in ("filesAndDirectories", "expandedBytes")
        }
        scanner = {
            "SchemaVersion": 2, "ArtifactType": "filesystem",
            "Trivy": {"Version": "0.1.0"}, "CreatedAt": record["finishedAt"],
        }
        runtime = {
            "Type": "python-pkg", "Packages": [
                {"Name": name, "Version": version}
                for name, version in record["runtimeInventory"].items()
            ],
        }
        if scenario == "launch-originals-blocking-finding":
            runtime["Vulnerabilities"] = [{"Severity": "CRITICAL"}]
        reports["runtime-vulnerabilities.json"] = {
            **scanner, "ArtifactName": "/fixture/runtime", "Results": [runtime],
        }
        secrets = []
        if scenario == "launch-originals-secret-finding":
            secrets.append({"Secrets": [{"Match": "fixture-secret"}]})
        reports["artifact-secrets.json"] = {
            **scanner, "ArtifactName": "/fixture/inspection", "Results": secrets,
        }
        if scenario == "launch-originals-archive-hash":
            inspection["files"][f"{package_ids[0]}.contents/fixture.txt"]["sha256"] = "0" * 64
        reports["archive-inspection.json"] = {**inspection, "destination": "/fixture/inspection"}
        reports["scanner-qualification.json"] = {
            "status": "SCANNER_QUALIFIED_WITH_SYNTHETIC_FIXTURES",
            "observations": [
                {"case": "clean", "exitCode": 0, "secretFindings": 0},
                {"case": "expanded-archives", "exitCode": 1, "secretFindings": 6},
            ],
        }
        reports["database-metadata.json"] = record["database"]["metadata"].copy()
        if scenario == "launch-originals-scanner-database":
            reports["database-metadata.json"]["Version"] = 42
        record["tools"] = {}
        for tool in ("trivy", "syft"):
            record["tools"][tool] = {"version": "v0.1.0"}
            reports[f"{tool}-receipt.json"] = {
                **record["tools"][tool], "name": tool, "status": "LOCKED_CI_TOOL_VERIFIED",
            }
        claim = {
            "status": "BYTE_IDENTICAL_PACKAGE_REBUILD_NOT_PRODUCTION_APPROVAL",
            "sourceCommit": commit, "sourceDateEpoch": int(moment.timestamp()),
            "artifacts": packages, "freshSourceClone": True, "freshLockedEnvironment": True,
            "independentReviewerApproval": False,
        }
        if scenario == "launch-originals-rebuild-wrong-artifact":
            claim["artifacts"] = {**packages, package_ids[1]: "0" * 64}
        record["packageReproducibility"] = claim
        build = {
            "status": "EXACT_SOURCE_PACKAGE_BUILD_NOT_PRODUCTION_APPROVAL",
            "packageVersion": "0.1.0", "normalization": {"payloadPreserved": True},
            "wheelNormalization": {"payloadPreserved": True}, "sourceCommit": commit,
            "sourceDateEpoch": claim["sourceDateEpoch"], "artifacts": claim["artifacts"],
            "buildTools": {}, "policySha256": {},
            "interpreter": {
                "implementation": "CPython", "version": "3.11.18",
                "machine": "x86_64", "system": "Linux",
            },
        }
        if scenario == "launch-originals-build-output":
            build["artifacts"] = {**packages, package_ids[0]: "0" * 64}
        reports["package-build.json"] = build
        reproduction = {
            **build, **claim,
            "buildReceiptSha256": hashlib.sha256(json.dumps(build).encode()).hexdigest(),
        }
        if scenario == "launch-originals-rebuild-claim":
            reproduction["freshLockedEnvironment"] = False
        if scenario == "launch-originals-rebuild-build-link":
            reproduction["buildReceiptSha256"] = "0" * 64
        reports["package-reproduction.json"] = reproduction
        payloads = {name: json.dumps(report).encode() for name, report in reports.items()}
        digests = {name: hashlib.sha256(raw).hexdigest() for name, raw in payloads.items()}
        record["originalReportSha256"] = {name: digests[name] for name in ORIGINAL_REPORTS}
        record["database"]["metadataSha256"] = digests["database-metadata.json"]
        for tool in record["tools"]:
            record["tools"][tool]["receiptSha256"] = digests[f"{tool}-receipt.json"]
        with tarfile.open(paths["originals"], "w", format=tarfile.USTAR_FORMAT) as archive:
            for name in sorted(ORIGINAL_NAMES):
                entry = tarfile.TarInfo(name)
                contents = (
                    b"substituted" if scenario == "launch-originals-changed"
                    and name == "runtime-install.json" else payloads[name]
                )
                entry.size = len(contents)
                archive.addfile(entry, io.BytesIO(contents))
        if scenario == "launch-originals-partial-receipt":
            record["originalReportSha256"].pop("runtime-install.json")
        if scenario != "launch-originals-custody-missing":
            record["originalArchiveCustody"] = {
                "archiveSha256": (
                    "f" * 64 if scenario == "launch-originals-custody-mismatch"
                    else digest("originals")
                ),
                "ciphertextSha256": hashlib.sha256(b"encrypted fixture").hexdigest(),
            }
    paths["receipt"].write_text(json.dumps(record), encoding="utf-8")
    if scenario == "oversize":
        paths["receipt"].write_bytes(b"x" * (1024 * 1024 + 1))
    configuration = tmp_path / "input.json"
    source_ref = {
        "launch-originals-tag-run": "refs/tags/v0.1.0",
        "matching-tag-ref": "refs/tags/v0.1.0", "tag-ref-mismatch": "refs/tags/v0.1.1",
    }.get(scenario, "refs/heads/main")
    manifest = {"file": str(paths["manifest"]), "bundle": str(paths["bundle"])}
    config = {
        "schema": "certweaver.github-provenance-input.v1", "repository": "example/certweaver",
        "signerWorkflow": "example/certweaver/.github/workflows/release.yml",
        "signerDigest": commit, "sourceCommit": commit, "sourceRef": source_ref,
        "verifier": str(paths["gh"]), "verifierSha256": digest("gh"),
        "trustedRoot": str(paths["root"]), "trustedRootSha256": digest("root"),
        "artifacts": {"wheel": {"file": str(paths["wheel"]), "bundle": str(paths["bundle"])}},
        "qualification": {"file": str(paths["receipt"]), "bundle": str(paths["bundle"]),
                          "version": label},
    }
    if assesses_manifest:
        config["artifacts"]["SHA256SUMS"] = manifest
    if scenario not in {"missing-manifest", "assessed-manifest"}:
        config["qualification"]["checksums"] = manifest
    if launch and scenario != "launch-originals-omitted":
        config["qualification"]["originals"] = str(paths["originals"])
    if launch:
        if scenario != "launch-originals-missing-run":
            config["hostedRun"] = {
                "repositoryId": "412", "runId": "23456",
                "runAttempt": 1 if scenario == "launch-originals-malformed-run" else "1",
            }
        config["artifacts"] = {
            name: {"file": str(paths[key]), "bundle": str(paths["bundle"])}
            for name, key in zip(artifact_ids, artifact_keys, strict=True)
        }
        if scenario not in {"launch-originals-tag-run", "launch-originals-missing-staging-records"}:
            config["stagingRecords"] = {
                "directory": str(tmp_path),
                "approvalPolicy": str(tmp_path / "approval-policy.json"),
            }
    if scenario == "launch-originals-foreign-workflow":
        config["signerWorkflow"] = "example/other/.github/workflows/release.yml"
    elif scenario == "launch-originals-other-workflow":
        config["signerWorkflow"] = "example/certweaver/.github/workflows/example.yml"
    elif scenario == "launch-originals-other-signer-commit":
        config["signerDigest"] = "e" * 40
    elif scenario == "launch-originals-branch-run":
        config["sourceRef"] = "refs/heads/unprotected"
    configuration.write_text(json.dumps(config), encoding="utf-8")
    calls = []
    replays = []

    if scenario == "launch-originals":
        from test_github_staging_run import prerequisite_job_rows

        api = "https://api.github.com/repos/example/certweaver"
        run_url = f"{api}/actions/runs/23456"
        head = {"head_sha": commit, "head_branch": "main"}
        started = "2026-11-14T09:00:00Z"
        finished = "2026-11-14T09:40:00Z"
        job_rows = [
            {"id": index, "run_id": 23456, "run_attempt": 1, "run_url": run_url, "head_sha": commit,
             "url": f"{api}/actions/jobs/{index}", "name": name, "status": "completed",
             "conclusion": conclusion, "started_at": start, "completed_at": end}
            for index, (name, conclusion, start, end) in enumerate(
                (("build", "success", "2026-11-14T09:05:00Z", "2026-11-14T09:24:00Z"),
                 ("attest-staging", "success", "2026-11-14T09:30:00Z", finished),
                 ("publish", "skipped", None, None)), 1,
            )
        ]
        job_rows.extend(prerequisite_job_rows(job_rows[0]))
        release_files = {
            f"dist/{name}": paths[key].read_bytes()
            for name, key in zip(artifact_ids, artifact_keys, strict=True)
        }
        release_files["dist/SHA256SUMS"] = paths["manifest"].read_bytes()
        release_files["release-evidence/qualification.json"] = paths["receipt"].read_bytes()
        artifact_rows = []
        for index, (name, contents) in enumerate({
            "release-candidate": release_files,
            "staging-attestation": {"staging-provenance.jsonl": paths["bundle"].read_bytes()},
            "qualification-originals-encrypted": {
                "qualification-originals.tar.age": b"encrypted fixture",
            },
        }.items(), 10):
            archive_path = tmp_path / f"{name}.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                for member, content in contents.items():
                    archive.writestr(member, content)
            artifact_rows.append({
                "id": index, "name": name, "size_in_bytes": archive_path.stat().st_size,
                "digest": "sha256:" + hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                "created_at": ("2026-11-14T09:35:00Z" if name == "staging-attestation"
                               else "2026-11-14T09:20:00Z"),
                "archive_download_url": f"{api}/actions/artifacts/{index}/zip",
                "workflow_run": {**head, "id": 23456, "repository_id": 412,
                                 "head_repository_id": 412},
            })
        for name, data in {
            "run-attempt": {
                **head, "id": 23456, "run_attempt": 1, "repository": {"id": 412},
                "head_repository": {"id": 412}, "event": "workflow_dispatch",
                "path": ".github/workflows/release.yml", "status": "completed",
                "conclusion": "success", "url": run_url, "run_started_at": started,
                "updated_at": finished, "actor": {"id": 1}, "triggering_actor": {"id": 1},
            },
            "jobs": {"total_count": len(job_rows), "jobs": job_rows},
            "artifacts": {"total_count": len(artifact_rows), "artifacts": artifact_rows},
            "approval-policy": {
                "schema": "certweaver.github-staging-review-policy.v1",
                "repository": "example/certweaver", "environmentId": 10, "reviewerUserIds": [2],
            },
            "approvals": [{
                "state": "approved", "user": {"id": 2}, "environments": [{
                    "id": 10, "name": "staging-provenance",
                    "url": f"{api}/environments/staging-provenance",
                }],
            }],
        }.items():
            (tmp_path / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")

    def replay(directory, provenance, policy_path):
        assert directory == tmp_path and policy_path == tmp_path / "approval-policy.json"
        assert provenance["verifiedHostedRun"]["runAttempt"] == "1"
        replays.append(provenance["qualification"]["receiptSha256"])
        if scenario == "launch-originals-bad-staging-records":
            raise ValueError("untrusted record")
        return {"status": "MATCHES_RETAINED_STAGING_RUN_RECORDS", "runAttempt": 1}

    if scenario != "launch-originals":
        monkeypatch.setattr("certweaver.staging_provenance.replay_staging_run", replay)

    def gh(argv, **kwargs):
        calls.append(Path(argv[3]).name)
        if launch:
            assert argv[argv.index("--format") + 1] == "json"
            if scenario == "launch-originals-invalid-cli-json":
                kwargs["stdout"].write(b"invalid JSON")
                return subprocess.CompletedProcess(argv, 0)
            certificate = {
                "runInvocationURI": "https://github.com/example/certweaver/actions/runs/23456/attempts/1",
                "sourceRepositoryIdentifier": "412",
                "buildTrigger": "push" if scenario == "launch-originals-tag-run"
                else "workflow_dispatch",
            }
            if scenario == "launch-originals-wrong-repo-id":
                certificate["sourceRepositoryIdentifier"] = "413"
            if (
                scenario == "launch-originals-wrong-attempt"
                or (scenario == "launch-originals-wrong-receipt-run"
                    and calls[-1] == "qualification.json")
                or (scenario == "launch-originals-wrong-checksums-run"
                    and calls[-1] == "SHA256SUMS")
            ):
                certificate["runInvocationURI"] += "2"
            if scenario == "launch-originals-wrong-trigger":
                certificate["buildTrigger"] = "pull_request"
            attestation = {"signature": {"certificate": certificate}}
            if scenario != "launch-originals-missing-witnessed-time":
                attestation["verifiedTimestamps"] = [{
                    "type": ("CurrentTime" if scenario == "launch-originals-untrusted-time-type"
                             else "TimestampAuthority"),
                    "uri": "fixture",
                    "timestamp": ("2026-11-14T09:32:30" if
                                  scenario == "launch-originals-invalid-witnessed-time"
                                  else "2026-11-14T10:32:30+01:00"),
                }]
            kwargs["stdout"].write(json.dumps([{"verificationResult": attestation}]).encode())
        return subprocess.CompletedProcess(
            argv, int(
                (scenario == "unsigned-receipt" and calls[-1] == "qualification.json")
                or (scenario == "unsigned-manifest" and calls[-1] == "SHA256SUMS")
            ),
        )

    monkeypatch.setattr("certweaver.staging_provenance.subprocess.run", gh)
    if scenario in {"subject-version-mismatch", "missing-subject-version", "tag-ref-mismatch"}:
        with pytest.raises(ConfigurationError, match="Qualification version must match"):
            verify_provenance(configuration)
        assert not calls
    elif scenario in {
        "launch-originals-foreign-workflow", "launch-originals-other-signer-commit",
        "launch-originals-branch-run", "launch-originals-other-workflow",
    }:
        with pytest.raises(ConfigurationError, match="requires the committed release workflow"):
            verify_provenance(configuration)
        assert not calls
    elif scenario in {"missing-manifest", "redundant-manifest"}:
        with pytest.raises(ConfigurationError, match="checksum manifest"):
            verify_provenance(configuration)
        assert not calls
    elif scenario == "launch-originals-omitted":
        with pytest.raises(ConfigurationError, match="requires the retained original reports"):
            verify_provenance(configuration)
        assert not calls
    elif scenario == "launch-originals-missing-runtime-lock":
        with pytest.raises(ConfigurationError, match="requires a verified committed runtime lock"):
            verify_provenance(configuration)
        assert not calls
    elif scenario == "launch-originals-missing-scan-artifact":
        with pytest.raises(ConfigurationError, match="requires all five release artifacts"):
            verify_provenance(configuration)
        assert not calls
    elif scenario in {"launch-originals-missing-run", "launch-originals-malformed-run"}:
        with pytest.raises(ConfigurationError, match="GitHub run attempt|hosted run requires"):
            verify_provenance(configuration)
        assert not calls
    elif scenario == "launch-originals-missing-staging-records":
        with pytest.raises(ConfigurationError, match="requires retained GitHub staging records"):
            verify_provenance(configuration)
        assert not calls and not replays
    elif scenario == "launch-originals-bad-staging-records":
        with pytest.raises(ConfigurationError, match="Retained GitHub staging run evidence"):
            verify_provenance(configuration)
        assert replays == [digest("receipt")]
    elif scenario in {
        "launch-originals-invalid-cli-json", "launch-originals-missing-witnessed-time",
        "launch-originals-invalid-witnessed-time", "launch-originals-untrusted-time-type",
    }:
        with pytest.raises(ConfigurationError, match="pinned GitHub CLI verified identity"):
            verify_provenance(configuration)
        assert len(calls) == 1
    elif scenario in {
        "launch-originals-wrong-repo-id", "launch-originals-wrong-attempt",
        "launch-originals-wrong-trigger", "launch-originals-wrong-receipt-run",
        "launch-originals-wrong-checksums-run",
    }:
        with pytest.raises(ConfigurationError, match="Attestation run or repository ID differs"):
            verify_provenance(configuration)
        assert len(calls) == {
            "launch-originals-wrong-receipt-run": 6,
            "launch-originals-wrong-checksums-run": 7,
        }.get(scenario, 1)
    elif scenario not in {
        "valid", "version-prefixed", "matching-tag-ref", "assessed-manifest", "launch-originals",
        "launch-originals-tag-run",
    }:
        with pytest.raises(ConfigurationError):
            verify_provenance(configuration)
        expected_calls = {
            "unsigned-receipt": 2, "wrong-manifest-digest": 2, "unsigned-manifest": 3,
            "wrong-manifest-entry": 3, "duplicate-manifest-entry": 3,
            "unassessed-manifest-entry": 3,
        }
        assert len(calls) == (7 if launch else expected_calls.get(scenario, 1))
    else:
        result = verify_provenance(configuration)
        assert result["qualification"]["receiptSha256"] == digest("receipt")
        assert result["qualification"]["attestationBundleSha256"] == digest("bundle")
        assert result["qualification"]["version"] == label
        assert result["qualification"]["checksumManifestSha256"] == digest("manifest")
        assert result["qualification"]["checksumBundleSha256"] == digest("bundle")
        if launch:
            assert result["verifiedHostedRun"]["repositoryId"] == "412"
            assert result["verifiedHostedRun"]["runId"] == "23456"
            assert result["verifiedHostedRun"]["runAttempt"] == "1"
            assert result["qualification"]["originalsArchiveSha256"] == digest("originals")
            assert result["qualification"]["originalArchiveCustody"] == record[
                "originalArchiveCustody"
            ]
            assert result["qualification"]["originalReportCount"] == 11
            assert result["qualification"]["originalScannerReportsVerified"] is True
            assert result["qualification"]["originalPackageReportsVerified"] is True
            assert result["qualification"]["originalRuntimeReportsVerified"] is True
            assert result["qualification"]["originalArchiveInspectionVerified"] is True
            assert result["qualification"]["runtimeLockSha256"] == hashlib.sha256(lock).hexdigest()
            if scenario == "launch-originals-tag-run":
                assert "hostedStagingRecords" not in result and not replays
            else:
                assert result["hostedStagingRecords"]["runAttempt"] == 1
                assert result["hostedStagingRecords"]["environmentReview"]["reviewerUserId"] == 2
                expected_times = ["2026-11-14T09:32:30+00:00"]
                assert all(row["verifiedAttestationTimes"] == expected_times
                           for row in result["artifacts"])
                assert result["qualification"]["verifiedReceiptAttestationTimes"] == expected_times
                assert result["qualification"]["verifiedChecksumAttestationTimes"] == expected_times
        artifact_calls = [f"artifact-{index}" for index in range(len(subject["releaseArtifacts"]))]
        assert calls == (
            artifact_calls + ["qualification.json"] + ([] if assesses_manifest else ["SHA256SUMS"])
        )
