from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import runpy
import shutil
import subprocess
import tarfile
import zipfile
from datetime import UTC, datetime, timedelta

import pytest

from certweaver.registry import project_root

evidence = runpy.run_path(str(project_root() / "scripts/release-evidence.py"))
originals = runpy.run_path(str(project_root() / "scripts/retain-release-originals.py"))
NOW = datetime(2026, 11, 3, 7, 0, tzinfo=UTC)
START = NOW - timedelta(minutes=2)
COMMIT = "a" * 40


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def export_fixture(tmp_path):
    source = project_root()
    for name in ("ci", "scripts"):
        shutil.copytree(source / name, tmp_path / name)
    shutil.copyfile(source / "pyproject.toml", tmp_path / "pyproject.toml")
    verifier = tmp_path / "src/certweaver/release_originals.py"
    verifier.parent.mkdir(parents=True)
    shutil.copyfile(source / "src/certweaver/release_originals.py", verifier)
    work = tmp_path / ".certweaver/release-qualification"
    work.mkdir(parents=True)
    directory = tmp_path / "dist"
    directory.mkdir()
    (directory / "certweaver-0.1.0-py3-none-any.whl").write_text(
        "synthetic artifact bytes", encoding="utf-8"
    )
    (directory / "certweaver-0.1.0.tar.gz").write_text("synthetic sdist bytes", encoding="utf-8")
    dump(
        directory / "certweaver-v0.1.0.sbom.cdx.json",
        {
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "name": name,
                    "version": version,
                    "type": "library",
                    "purl": f"pkg:pypi/{name}@{version}",
                }
                for name, version in [("certweaver", "0.1.0"), ("fixture-dependency", "1.2.3")]
            ],
        },
    )
    scanner = {
        "status": "SCANNER_QUALIFIED_WITH_SYNTHETIC_FIXTURES",
        "observations": [
            {"case": "clean", "exitCode": 0, "secretFindings": 0},
            {"case": "expanded-archives", "exitCode": 1, "secretFindings": 6},
        ],
    }
    # Deliberately include sensitive-looking data in original reports and logs.
    # The exporter must never serialize these values into its derived record.
    dump(work / "runtime-install.json", {"url": "https://user:DO_NOT_EXPORT@invalid/?token=CANARY"})
    dump(work / "runtime-vulnerabilities.json", {"Target": "/private/RUNNER_PATH/runtime"})
    dump(work / "artifact-secrets.json", {"Results": [], "unrelated": "DO_NOT_EXPORT"})
    dump(work / "scanner-qualification.json", scanner)
    dump(work / "syft-runtime.sbom.cdx.json", {"fixture": "DO_NOT_EXPORT"})
    for name in ("package-build.json", "package-reproduction.json"):
        dump(work / name, {"fixture": "derived hashes only"})
    dump(
        work / "archive-inspection.json",
        {
            "filesAndDirectories": 25,
            "expandedBytes": 400,
            "destination": "/private/RUNNER_PATH/inspection",
        },
    )
    (work / "runtime-install.log").write_text("DO_NOT_EXPORT CANARY", encoding="utf-8")
    dump(
        work / "trivy-cache/db/metadata.json",
        {
            "Version": 2,
            "UpdatedAt": (NOW - timedelta(hours=1)).isoformat(),
            "DownloadedAt": START.isoformat(),
            "NextUpdate": (NOW + timedelta(hours=5)).isoformat(),
            "unknown": "DO_NOT_EXPORT",
        },
    )
    (work / "trivy-cache/db/trivy.db").write_bytes(b"synthetic database identity, not CVE data")
    lock_path = tmp_path / "ci/tools.lock.json"
    lock = json.loads(lock_path.read_text())
    scanner_tools = {name: lock["tools"][name] for name in ("trivy", "syft")}
    for name, record in scanner_tools.items():
        binary = tmp_path / f".certweaver/tools/{name}"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"synthetic tool; never executed")
        record["executableSha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
        dump(
            binary.with_name(name + ".receipt.json"),
            {
                **record,
                "name": name,
                "status": "LOCKED_CI_TOOL_VERIFIED",
                "verificationMode": "CACHED_EXECUTABLE",
                "archiveVerifiedThisRun": False,
                "unrelated": "DO_NOT_EXPORT",
            },
        )
    dump(lock_path, lock)
    summary = {
        "status": "ARTIFACT_CHECKS_PASSED_NOT_PRODUCTION_APPROVAL",
        "tag": "v0.1.0",
        "sourceCommit": COMMIT,
        "packageReproducibility": {
            "status": "BYTE_IDENTICAL_PACKAGE_REBUILD_NOT_PRODUCTION_APPROVAL",
            "sourceCommit": COMMIT,
            "sourceDateEpoch": 1767225600,
            "freshSourceClone": True,
            "freshLockedEnvironment": True,
            "independentReviewerApproval": False,
            "artifacts": {
                p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in directory.iterdir()
                if p.name.endswith((".whl", ".tar.gz"))
            },
        },
        "scannerQualification": scanner,
        "verifiedRuntimeInventory": {"certweaver": "0.1.0", "fixture-dependency": "1.2.3"},
        "tools": scanner_tools,
    }
    return work, directory, summary


def export(tmp_path, work, directory, summary):
    return evidence["export_evidence"](
        tmp_path, work, directory, summary, started=START, finished=NOW
    )


def verify(record, tmp_path, directory, *, now=NOW):
    evidence["verify_record"](
        record, root=tmp_path, directory=directory, tag="v0.1.0", commit=COMMIT, now=now
    )


def test_export_binds_identity_and_omits_logs_urls_paths_and_unselected_fields(tmp_path):
    work, directory, summary = export_fixture(tmp_path)
    output = export(tmp_path, work, directory, summary)
    text = output.read_text()
    assert all(canary not in text for canary in ("DO_NOT_EXPORT", "CANARY", "RUNNER_PATH"))
    record = json.loads(text)
    verify(record, tmp_path, directory)
    assert record["tools"]["trivy"]["archiveVerifiedThisRun"] is False
    assert (
        record["database"]["databaseSha256"]
        == hashlib.sha256((work / "trivy-cache/db/trivy.db").read_bytes()).hexdigest()
    )
    assert set(output.parent.iterdir()) == {output}


@pytest.mark.parametrize(
    "fault", [None, "missing", "digest", "extra", "duplicate", "link", "trailing"],
)
def test_original_archive_requires_exact_receipt_bound_files(tmp_path, fault):
    work, directory, summary = export_fixture(tmp_path)
    record = evidence["document"](export(tmp_path, work, directory, summary))
    inputs = {name: work / name for name in evidence["REPORTS"]}
    inputs["database-metadata.json"] = work / "trivy-cache/db/metadata.json"
    for name in ("trivy", "syft"):
        inputs[f"{name}-receipt.json"] = tmp_path / f".certweaver/tools/{name}.receipt.json"
    entries = list(inputs)
    target = "runtime-install.json"
    if fault == "missing":
        entries.remove(target)
    elif fault == "duplicate":
        entries.append(target)
    elif fault == "extra":
        entries.append("runtime-install.log")
        inputs["runtime-install.log"] = work / "runtime-install.log"
    archive = tmp_path / "originals.tar"
    with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as tar:
        for name in entries:
            member = tarfile.TarInfo(name)
            if name == target and fault == "link":
                member.type = tarfile.SYMTYPE
                member.linkname = "../outside"
                tar.addfile(member)
                continue
            raw = inputs[name].read_bytes()
            if name == target and fault == "digest":
                raw += b"mutation"
            member.size = len(raw)
            tar.addfile(member, io.BytesIO(raw))
    if fault == "trailing":
        with archive.open("ab") as output:
            output.write(b"unexpected trailing content")
    if fault:
        with pytest.raises(ValueError, match="Original evidence"):
            originals["verify_originals"](archive, record)
    else:
        originals["verify_originals"](archive, record)


@pytest.mark.skipif(not os.environ.get("CERTWEAVER_TEST_AGE_ARCHIVE"), reason="Pinned age archive")
def test_original_reports_are_encrypted_for_the_approved_recipient(tmp_path):
    from pathlib import Path

    work, directory, summary = export_fixture(tmp_path)
    record = evidence["document"](export(tmp_path, work, directory, summary))
    installer = runpy.run_path(str(tmp_path / "scripts/install-ci-tool.py"))
    installer["install_tool"](
        "age", tmp_path, archive=Path(os.environ["CERTWEAVER_TEST_AGE_ARCHIVE"])
    )
    age = tmp_path / ".certweaver/tools/age"
    age_keygen = os.environ["CERTWEAVER_TEST_AGE_KEYGEN"]
    identities = [tmp_path / name for name in ("intended-identity", "other-identity")]
    for identity in identities:
        subprocess.run([age_keygen, "-o", str(identity)], capture_output=True, check=True)
    recipient = subprocess.check_output([age_keygen, "-y", str(identities[0])], text=True).strip()
    output = tmp_path / "originals.tar.age"
    custody = originals["pack_originals"](tmp_path, record, recipient, output)
    assert b"DO_NOT_EXPORT" not in output.read_bytes()
    assert custody["ciphertextSha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    result = subprocess.run(
        [str(age), "-d", "-i", str(identities[1]), str(output)], capture_output=True,
    )
    assert result.returncode != 0 and not result.stdout
    archive = tmp_path / "decrypted.tar"
    subprocess.run(
        [str(age), "-d", "-i", str(identities[0]), "-o", str(archive), str(output)], check=True,
    )
    originals["verify_originals"](archive, record)
    assert custody["archiveSha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    (work / "runtime-install.json").write_bytes(b"substituted content")
    rejected = tmp_path / "rejected.tar.age"
    with pytest.raises(ValueError, match="qualification receipt"):
        originals["pack_originals"](tmp_path, record, recipient, rejected)
    assert not rejected.exists()


def test_original_archive_custody_is_written_into_reviewed_receipt(tmp_path, monkeypatch):
    work, directory, summary = export_fixture(tmp_path)
    receipt = export(tmp_path, work, directory, summary)
    record = evidence["document"](receipt)
    plaintext = io.BytesIO()
    ciphertext = b"age-encryption.org/v1\nsynthetic ciphertext"

    class Writer(io.BytesIO):
        def close(self):
            if not self.closed:
                plaintext.write(self.getvalue())
            super().close()

    class Encryptor:
        def __init__(self, _, *, stdin, stdout, stderr, env):
            self.stdin = Writer()
            stdout.write(ciphertext)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stdin.close()

        def wait(self, timeout):
            return 0

        def poll(self):
            return 0

    monkeypatch.setattr(subprocess, "Popen", Encryptor)
    monkeypatch.setattr(runpy, "run_path", lambda *args: {"install_tool": lambda *args: "age"})
    archive = tmp_path / "originals.tar.age"
    custody = originals["pack_originals"](tmp_path, record, "age1" + "a" * 58, archive)
    assert custody == {
        "archiveSha256": hashlib.sha256(plaintext.getvalue()).hexdigest(),
        "ciphertextSha256": hashlib.sha256(ciphertext).hexdigest(),
    }
    originals["bind_custody"](receipt, record, custody)
    updated = evidence["document"](receipt)
    verify(updated, tmp_path, directory)
    assert updated == {**record, "originalArchiveCustody": custody}
    with pytest.raises(ValueError, match="changed during packing"):
        originals["bind_custody"](receipt, record, custody)


@pytest.mark.parametrize("fault", [None, "sbom", "vulnerability", "secret", "wheel", "database"])
def test_replay_rejects_reports_inconsistent_with_claims(tmp_path, monkeypatch, fault):
    monkeypatch.setitem(
        originals["ORIGINALS"], "verify_archive_expansion", lambda *_: None
    )
    root = project_root()
    lock = (root / "ci/python-runtime.lock").read_text(encoding="utf-8")
    name_version, attr_pin = lock.split(" --hash=sha256:", 1)
    attrs_version = name_version.split("==", 1)[1].split()[0]
    attr_pin = attr_pin[:64]
    monkeypatch.setattr(runpy, "run_path", lambda _: {"lock_file": lambda *_: tmp_path / "lock"})
    (tmp_path / "lock").write_text(f"attrs=={attrs_version} --hash=sha256:{attr_pin}\n")
    wheel = "certweaver-0.1.0-py3-none-any.whl"
    runtime = {"attrs": attrs_version, "certweaver": "0.1.0"}
    raw_sbom = {
        "bomFormat": "CycloneDX", "serialNumber": "original-generation",
        "metadata": {"component": {"bom-ref": "raw-runtime", "type": "file",
                                   "name": "certweaver-runtime", "version": "0.1.0"}},
        "components": [
            {"type": "library", "name": name, "version": version, "purl": f"pkg:pypi/{name}"}
            for name, version in runtime.items()
        ],
        "dependencies": [{"ref": "raw-runtime", "dependsOn": ["attrs"]}],
    }
    released = copy.deepcopy(raw_sbom)
    del released["serialNumber"]
    released["metadata"]["component"]["bom-ref"] = "certweaver-runtime"
    released["dependencies"][0]["ref"] = "certweaver-runtime"
    bill = tmp_path / "certweaver-v0.1.0.sbom.cdx.json"
    bill.write_text(
        json.dumps(released, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n",
    )
    vulnerability = {
        "SchemaVersion": 2, "ArtifactType": "filesystem", "CreatedAt": NOW.isoformat(),
        "Trivy": {"Version": "1.2.3"}, "ArtifactName": "/fixture/runtime",
        "Results": [{"Type": "python-pkg", "Packages": [
            {"Name": name, "Version": version} for name, version in runtime.items()
        ]}],
    }
    secret = {**vulnerability, "ArtifactName": "/fixture/inspection", "Results": []}
    tool = {"version": "v1.2.3", "receiptSha256": "c" * 64}
    database = {
        "Version": 2, "UpdatedAt": START.isoformat(), "DownloadedAt": START.isoformat(),
        "NextUpdate": (NOW + timedelta(hours=2)).isoformat(),
    }
    packages = {wheel: "a" * 64, "certweaver-0.1.0.tar.gz": "d" * 64}
    build = {
        "status": "EXACT_SOURCE_PACKAGE_BUILD_NOT_PRODUCTION_APPROVAL",
        "packageVersion": "0.1.0", "normalization": {"payloadPreserved": True},
        "wheelNormalization": {"payloadPreserved": True}, "sourceCommit": COMMIT,
        "sourceDateEpoch": 1767225600, "artifacts": packages, "buildTools": {},
        "interpreter": {
            "implementation": "CPython", "version": "3.11.18",
            "machine": "x86_64", "system": "Linux",
        }, "policySha256": {},
    }
    claim = {
        "status": "BYTE_IDENTICAL_PACKAGE_REBUILD_NOT_PRODUCTION_APPROVAL",
        "sourceCommit": COMMIT, "sourceDateEpoch": build["sourceDateEpoch"],
        "artifacts": packages, "freshSourceClone": True, "freshLockedEnvironment": True,
        "independentReviewerApproval": False,
    }
    reproduction = {**build, **claim, "buildReceiptSha256": "b" * 64}
    record = {
        "tag": "v0.1.0", "sourceCommit": COMMIT,
        "runtimeInventory": runtime, "startedAt": START.isoformat(),
        "finishedAt": NOW.isoformat(), "database": {"metadata": database.copy()},
        "tools": {"trivy": tool},
        "archiveInspection": {"expandedBytes": 42, "filesAndDirectories": 5},
        "packageReproducibility": claim,
        "originalReportSha256": {"package-build.json": "b" * 64},
        "artifacts": {**packages, bill.name: hashlib.sha256(bill.read_bytes()).hexdigest()},
    }
    pip_report = {"version": "1", "environment": {
        "implementation_name": "cpython", "platform_python_implementation": "CPython",
        "platform_machine": "x86_64", "platform_system": "Linux",
        "python_version": "3.11", "python_full_version": "3.11.18",
    }, "install": [
        {"metadata": {"name": name, "version": version}, "is_direct": False, "is_yanked": False,
         "download_info": {"url": f"file:///fixture/{filename}",
                           "archive_info": {"hashes": {"sha256": digest}}}}
        for name, version, filename, digest in (
            ("attrs", attrs_version, f"attrs-{attrs_version}-py3-none-any.whl", attr_pin),
            ("certweaver", "0.1.0", wheel, "a" * 64),
        )
    ]}
    reports = {
        "syft-runtime.sbom.cdx.json": raw_sbom, "runtime-vulnerabilities.json": vulnerability,
        "artifact-secrets.json": secret, "runtime-install.json": pip_report,
        "archive-inspection.json": {"expandedBytes": 42, "filesAndDirectories": 5,
                                    "destination": "/fixture/inspection",
                                    "status": "EXPANDED_FOR_SCANNING_NOT_APPROVED"},
        "scanner-qualification.json": {
            "status": "SCANNER_QUALIFIED_WITH_SYNTHETIC_FIXTURES",
            "observations": [
                {"case": "clean", "exitCode": 0, "secretFindings": 0},
                {"case": "expanded-archives", "exitCode": 1, "secretFindings": 6},
            ],
        },
        "database-metadata.json": database, "package-reproduction.json": reproduction,
        "package-build.json": build, "trivy-receipt.json": {
            "status": "LOCKED_CI_TOOL_VERIFIED", "name": "trivy", "version": "v1.2.3",
        },
    }
    if fault == "sbom":
        raw_sbom["dependencies"][0]["dependsOn"] = []
    elif fault == "vulnerability":
        vulnerability["Results"][0]["Vulnerabilities"] = [{"Severity": "HIGH"}]
    elif fault == "secret":
        secret["Results"] = [{"Secrets": [{"Match": "private-fixture"}]}]
    elif fault == "wheel":
        pip_report["install"][1]["download_info"]["archive_info"]["hashes"]["sha256"] = "9" * 64
    elif fault == "database":
        database["NextUpdate"] = START.isoformat()
    if fault:
        with pytest.raises(ValueError) as exc:
            originals["replay_reports"](record, reports, tmp_path)
        assert "private-fixture" not in str(exc.value)
    else:
        originals["replay_reports"](record, reports, tmp_path)


@pytest.mark.parametrize(("version", "conditional"), [("3.11.18", True), ("3.14.4", False)])
def test_runtime_replay_interprets_candidate_python_markers(version, conditional):
    pin = "a" * 64
    lock = (
        f"base==1.2.3 --hash=sha256:{pin}\n"
        f"conditional==4.0 ; python_full_version < '3.13' --hash=sha256:{pin}\n"
    ).encode()
    reports = {
        "package-build.json": {"interpreter": {
            "implementation": "CPython", "version": version,
            "machine": "x86_64", "system": "Linux",
        }},
        "runtime-install.json": {"environment": {
            "implementation_name": "cpython", "platform_python_implementation": "CPython",
            "platform_machine": "x86_64", "platform_system": "Linux",
            "python_version": version.rsplit(".", 1)[0], "python_full_version": version,
        }},
    }
    base = [("base", "1.2.3", pin)]
    full = [*base, ("conditional", "4.0", pin)]
    verify = originals["ORIGINALS"]["verify_dependency_wheels"]
    verify(full if conditional else base, lock, reports)
    with pytest.raises(ValueError, match="applicable runtime lock"):
        verify(base if conditional else full, lock, reports)


def test_archive_replay_rejects_same_size_changed_expanded_member(tmp_path):
    source = tmp_path / "release"
    source.mkdir()
    tag = "v0.1.0"
    files = originals["ORIGINALS"]["release_scan_artifacts"](tag)
    archive = source / f"certweaver-{tag}.tar.gz"
    member = tarfile.TarInfo("example.txt")
    member.size = 4
    for name in files:
        if name.endswith((".zip", ".whl")):
            with zipfile.ZipFile(source / name, "w") as bundle:
                bundle.writestr("fixture.txt", b"fixture")
        elif name.endswith(".tar.gz"):
            with tarfile.open(source / name, "w:gz") as bundle:
                bundle.addfile(member, io.BytesIO(b"abcd"))
        else:
            (source / name).write_bytes(b"fixture")
    expand = runpy.run_path(str(project_root() / "scripts/expand-release-assets.py"))
    inspection = expand["expand_release"](source, tmp_path / "recorded")
    (source / "SHA256SUMS").write_bytes(b"checksum")
    record = {"tag": tag, "artifacts": dict.fromkeys([*files, "SHA256SUMS"], "a" * 64)}
    verify_archive = originals["ORIGINALS"]["verify_archive_expansion"]
    verify_archive(record, inspection, source)
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.addfile(member, io.BytesIO(b"abce"))
    with pytest.raises(ValueError, match="Original archive scan inputs differ"):
        verify_archive(record, inspection, source)


@pytest.mark.parametrize(
    "change",
    [
        "missing-db",
        "empty-db",
        "missing-metadata",
        "schema",
        "stale",
        "expired",
        "future-update",
        "future-download",
        "old-download",
        "naive-time",
        "reversed-update",
        "duplicate-key",
        "scanner-missing",
        "scanner-count",
        "archive-count",
        "receipt",
        "receipt-mode",
        "tool-tamper",
        "inventory-url",
        "existing-output",
    ],
)
def test_invalid_qualification_cannot_export_a_passing_record(tmp_path, change):
    work, directory, summary = export_fixture(tmp_path)
    metadata_path = work / "trivy-cache/db/metadata.json"
    metadata = json.loads(metadata_path.read_text())
    if change == "missing-db":
        (work / "trivy-cache/db/trivy.db").unlink()
    elif change == "empty-db":
        (work / "trivy-cache/db/trivy.db").write_bytes(b"")
    elif change == "missing-metadata":
        metadata_path.unlink()
    elif change == "schema":
        metadata["Version"] = 1
    elif change == "stale":
        metadata["UpdatedAt"] = (NOW - timedelta(hours=25)).isoformat()
    elif change == "expired":
        metadata["NextUpdate"] = NOW.isoformat()
    elif change == "future-update":
        metadata["UpdatedAt"] = (NOW + timedelta(minutes=6)).isoformat()
    elif change == "future-download":
        metadata["DownloadedAt"] = (NOW + timedelta(minutes=6)).isoformat()
    elif change == "old-download":
        metadata["DownloadedAt"] = (START - timedelta(minutes=6)).isoformat()
    elif change == "naive-time":
        metadata["UpdatedAt"] = "2026-11-03T06:00:00"
    elif change == "reversed-update":
        metadata["NextUpdate"] = metadata["UpdatedAt"]
    elif change == "duplicate-key":
        metadata_path.write_text('{"Version":2,"Version":2}', encoding="utf-8")
    elif change == "scanner-missing":
        (work / "scanner-qualification.json").unlink()
    elif change == "scanner-count":
        summary["scannerQualification"]["observations"][1]["secretFindings"] = 3
        dump(work / "scanner-qualification.json", summary["scannerQualification"])
    elif change == "archive-count":
        dump(work / "archive-inspection.json", {"filesAndDirectories": 0, "expandedBytes": 1})
    elif change in {"receipt", "receipt-mode"}:
        receipt_path = tmp_path / ".certweaver/tools/trivy.receipt.json"
        receipt = json.loads(receipt_path.read_text())
        receipt["status" if change == "receipt" else "archiveVerifiedThisRun"] = True
        dump(receipt_path, receipt)
    elif change == "tool-tamper":
        (tmp_path / ".certweaver/tools/trivy").write_bytes(b"changed after verification")
    elif change == "inventory-url":
        summary["verifiedRuntimeInventory"]["fixture-dependency"] = "https://private/token"
    elif change == "existing-output":
        dump(tmp_path / "release-evidence/operator.json", {"preserve": True})
    if change in {
        "schema",
        "stale",
        "expired",
        "future-update",
        "future-download",
        "old-download",
        "naive-time",
        "reversed-update",
    }:
        dump(metadata_path, metadata)
    with pytest.raises((OSError, ValueError)):
        export(tmp_path, work, directory, summary)
    assert not (tmp_path / "release-evidence/qualification.json").exists()


@pytest.mark.parametrize(
    "change",
    [
        "artifact",
        "extra-artifact",
        "source",
        "policy",
        "expired-at-publication",
        "future-record",
        "wrong-commit",
        "missing-original-hash",
        "bad-original-hash",
        "wrong-database-policy",
        "unscanned",
        "extra-field",
        "wrong-tool",
        "inventory-substitution",
    ],
)
def test_publication_rejects_changed_incomplete_or_expired_evidence(tmp_path, change):
    work, directory, summary = export_fixture(tmp_path)
    output = export(tmp_path, work, directory, summary)
    record = copy.deepcopy(json.loads(output.read_text()))
    now = NOW
    if change == "artifact":
        (directory / "certweaver-0.1.0-py3-none-any.whl").write_bytes(b"substitution")
    elif change == "extra-artifact":
        (directory / "unreviewed.txt").write_bytes(b"unreviewed")
    elif change == "source":
        record["sourceCommit"] = "b" * 40
    elif change == "policy":
        (tmp_path / "ci/secret-scan.yaml").write_text("changed", encoding="utf-8")
    elif change == "expired-at-publication":
        now += timedelta(hours=5)
    elif change == "future-record":
        now -= timedelta(minutes=6)
    elif change == "wrong-commit":
        record["sourceCommit"] = "main"
    elif change == "missing-original-hash":
        record["originalReportSha256"].pop("runtime-vulnerabilities.json")
    elif change == "bad-original-hash":
        record["originalReportSha256"]["runtime-vulnerabilities.json"] = "not-a-hash"
    elif change == "wrong-database-policy":
        record["database"]["policy"]["maximumAgeHours"] = 900
    elif change == "unscanned":
        record["vulnerabilityScan"]["inventoryReconciled"] = False
    elif change == "extra-field":
        record["logs"] = "unexpected raw output"
    elif change == "wrong-tool":
        record["tools"]["trivy"]["executableSha256"] = "f" * 64
    elif change == "inventory-substitution":
        record["runtimeInventory"]["fixture-dependency"] = "9.9.9"
    with pytest.raises(ValueError):
        verify(record, tmp_path, directory, now=now)


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX symlink permission semantics")
def test_linked_database_cannot_be_used_as_original_evidence(tmp_path):
    work, directory, summary = export_fixture(tmp_path)
    database = work / "trivy-cache/db/trivy.db"
    outside = tmp_path / "unrelated.db"
    outside.write_bytes(database.read_bytes())
    database.unlink()
    database.symlink_to(outside)
    with pytest.raises(ValueError, match="regular file"):
        export(tmp_path, work, directory, summary)
