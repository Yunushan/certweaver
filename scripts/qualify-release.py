"""Shared GitHub/GitLab artifact qualification; never publishes or approves production."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ORIGINALS = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "src/certweaver/release_originals.py")
)


def helpers(root: Path) -> dict:
    return {
        name: runpy.run_path(str(root / "scripts" / f"{name}.py"))
        for name in (
            "check-release",
            "install-ci-tool",
            "check-secret-scanner",
            "expand-release-assets",
            "release-evidence",
            "install-python-deps",
            "check-package-reproducibility",
        )
    }


def run_stage(label: str, command: list[str], *, root: Path, work: Path) -> None:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("TRIVY_", "SYFT_", "PIP_"))
    }
    environment["PIP_CONFIG_FILE"] = os.devnull
    result = subprocess.run(
        command, cwd=root, env=environment, capture_output=True, timeout=600, check=False
    )
    log = work / f"{label}.log"
    log.write_bytes(result.stdout + b"\n" + result.stderr)
    log.chmod(0o600)
    if result.returncode:
        raise ValueError(f"Release qualification {label} failed (exit {result.returncode})")


def read_json(path: Path) -> dict:
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("Qualification report exceeds its size limit")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Qualification report must be an object")
    return value


def installed_inventory(runtime: Path) -> dict:
    return ORIGINALS["package_inventory"](
        (dist.metadata.get("Name"), dist.version)
        for dist in importlib.metadata.distributions(path=[str(runtime)])
    )


def verify_runtime_install(
    runtime: Path, work: Path, version: str, wheel: str, lock: bytes,
) -> dict:
    expected = installed_inventory(runtime)
    if expected.get("certweaver") != version:
        raise ValueError("Installed candidate metadata is missing or has the wrong version")
    reports = {
        name: read_json(work / name) for name in ("runtime-install.json", "package-build.json")
    }
    wheel_digest = reports["package-build.json"]["artifacts"][wheel]
    actual = ORIGINALS["verify_install_report"](
        reports["runtime-install.json"], expected, version, wheel_digest,
    )
    ORIGINALS["verify_dependency_wheels"](actual, lock, reports)
    return expected


def verify_runtime_coverage(runtime: Path, sbom: Path, report: Path, expected: dict) -> None:
    if installed_inventory(runtime) != expected:
        raise ValueError("Installed Python inventory changed during qualification")
    data = read_json(report)
    if Path(data.get("ArtifactName", "")).resolve() != runtime.resolve():
        raise ValueError("Vulnerability report target does not match the runtime")
    verify_report_inventory(expected, read_json(sbom), data)


def verify_report_inventory(expected: dict, bill: dict, data: dict) -> None:
    observed_sbom = ORIGINALS["sbom_inventory"](bill)
    if type(data.get("SchemaVersion")) is not int or data["SchemaVersion"] != 2:
        raise ValueError("Unexpected vulnerability report schema")
    results = ORIGINALS["report_entries"](data.get("Results"))
    observed_scan = ORIGINALS["package_inventory"](
        (p.get("Name"), p.get("Version"))
        for entry in results
        if entry.get("Type") == "python-pkg"
        for p in ORIGINALS["report_entries"](entry.get("Packages"))
    )
    if expected != observed_sbom or expected != observed_scan:
        raise ValueError("Installed Python inventory, SBOM and vulnerability scan do not agree")
    if any(
        v.get("Severity") in {"HIGH", "CRITICAL"}
        for entry in results
        for v in ORIGINALS["report_entries"](entry.get("Vulnerabilities"))
    ):
        raise ValueError("Blocking vulnerabilities remain in the candidate report")


def normalize_runtime_sbom(source: Path, destination: Path, version: str) -> None:
    """Remove generation metadata and bind Syft's directory component to a stable identity."""
    raw = ORIGINALS["runtime_sbom_bytes"](read_json(source), version)
    with destination.open("xb") as stream:
        stream.write(raw)


def qualify_release(directory: Path, *, tag: str, commit: str, root: Path) -> dict:
    started = datetime.now(UTC)
    root, directory = root.resolve(), directory.resolve()
    if not directory.is_relative_to(root) or directory.is_symlink():
        raise ValueError("Release candidate directory must be inside the checkout")
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", commit):
        raise ValueError("A full immutable source commit is required")
    scripts = helpers(root)
    release = scripts["check-release"]
    version = release["release_version"](tag, root)
    release["_checkout"](root, commit)
    wheel = f"certweaver-{version}-py3-none-any.whl"
    expected = {
        wheel,
        f"certweaver-{version}.tar.gz",
        f"certweaver-{tag}.tar.gz",
        f"certweaver-{tag}.zip",
    }
    files = list(directory.iterdir())
    if {p.name for p in files} != expected or any(
        p.is_symlink() or not p.is_file() or p.stat().st_size == 0 for p in files
    ):
        raise ValueError("Qualification requires exactly the four fresh regular candidate archives")
    work = root / ".certweaver/release-qualification"
    if not work.resolve().is_relative_to(root) or work.is_symlink():
        raise ValueError("Release qualification work directory escapes the checkout")
    work.mkdir(parents=True, mode=0o700, exist_ok=False)
    reproduction = scripts["check-package-reproducibility"]["qualified_build"](
        root, directory, commit=commit
    )
    for source, name in [
        (root / ".certweaver/package-build/receipt.json", "package-build.json"),
        (root / ".certweaver/package-reproduction/receipt.json", "package-reproduction.json"),
    ]:
        shutil.copyfile(source, work / name)
    tools = {
        name: scripts["install-ci-tool"]["install_tool"](name, root) for name in ("trivy", "syft")
    }
    config, ignore = work / "trivy.yaml", work / "empty.ignore"
    config.write_text("{}\n", encoding="utf-8")
    ignore.write_text("", encoding="utf-8")
    runtime = work / "runtime"
    installer = scripts["install-python-deps"]
    runtime_lock = installer["lock_file"](root, "runtime").read_bytes()
    requirements = installer["candidate_requirements"]
    download_lock = requirements(root, directory / wheel, work / "candidate-runtime-download.lock")
    install_lock = requirements(
        root, directory / wheel, work / "candidate-runtime.lock", offline_version=version,
    )
    wheelhouse = work / "wheelhouse"
    wheelhouse.mkdir()
    pip = [sys.executable, "-I", "-m", "pip"]
    locked = ["--no-input", "--disable-pip-version-check", "--only-binary=:all:",
              "--require-hashes", "--no-cache-dir"]
    run_stage(
        "runtime-download",
        [*pip, "download", *locked, "--index-url", "https://pypi.org/simple",
         "--dest", str(wheelhouse), "-r", str(download_lock)],
        root=root,
        work=work,
    )
    run_stage(
        "runtime-install",
        [
            *pip, "install", *locked,
            "--no-compile",
            "--no-index",
            "--find-links",
            str(wheelhouse),
            "--target",
            str(runtime),
            "--report",
            str(work / "runtime-install.json"),
            "-r",
            str(install_lock),
        ],
        root=root,
        work=work,
    )
    inventory = verify_runtime_install(runtime, work, version, wheel, runtime_lock)
    sbom = directory / f"certweaver-{tag}.sbom.cdx.json"
    raw_sbom = work / "syft-runtime.sbom.cdx.json"
    run_stage(
        "runtime-sbom",
        [
            str(tools["syft"]), "scan", f"dir:{runtime}", "--source-name", "certweaver-runtime",
            "--source-version", version, "-o", f"cyclonedx-json={raw_sbom}",
        ],
        root=root,
        work=work,
    )
    normalize_runtime_sbom(raw_sbom, sbom, version)
    scanner = scripts["check-secret-scanner"]["qualify_scanner"](str(tools["trivy"]))
    (work / "scanner-qualification.json").write_text(
        json.dumps(scanner, indent=2), encoding="utf-8"
    )
    inspection = scripts["expand-release-assets"]["expand_release"](directory, work / "inspection")
    (work / "archive-inspection.json").write_text(
        json.dumps(inspection, indent=2), encoding="utf-8"
    )
    # A new cache directory prevents a restored stale database from qualifying
    # a release. Scanner environment overrides are removed by run_stage().
    run_stage(
        "runtime-vulnerabilities",
        [
            str(tools["trivy"]),
            "rootfs",
            "--disable-telemetry",
            "--config",
            str(config),
            "--ignorefile",
            str(ignore),
            "--pkg-types",
            "library",
            "--list-all-pkgs",
            "--no-progress",
            "--cache-dir",
            str(work / "trivy-cache"),
            "--scanners",
            "vuln",
            "--severity",
            "HIGH,CRITICAL",
            "--exit-code",
            "1",
            "--format",
            "json",
            "--output",
            str(work / "runtime-vulnerabilities.json"),
            str(runtime),
        ],
        root=root,
        work=work,
    )
    verify_runtime_coverage(runtime, sbom, work / "runtime-vulnerabilities.json", inventory)
    run_stage(
        "artifact-secrets",
        [
            str(tools["trivy"]),
            "fs",
            "--disable-telemetry",
            "--config",
            str(config),
            "--ignorefile",
            str(ignore),
            "--secret-config",
            str(root / "ci/secret-scan.yaml"),
            "--scanners",
            "secret",
            "--severity",
            "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
            "--exit-code",
            "1",
            "--format",
            "json",
            "--output",
            str(work / "artifact-secrets.json"),
            str(work / "inspection"),
        ],
        root=root,
        work=work,
    )
    secret_report = read_json(work / "artifact-secrets.json")
    if (
        secret_report.get("SchemaVersion") != 2
        or Path(secret_report.get("ArtifactName", "")).resolve() != (work / "inspection").resolve()
        or any(entry.get("Secrets")
               for entry in ORIGINALS["report_entries"](secret_report.get("Results")))
    ):
        raise ValueError("Artifact secret report is incomplete, mismatched or contains findings")
    artifacts = {}
    for path in sorted(directory.iterdir()):
        with path.open("rb") as stream:
            artifacts[path.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    with (directory / "SHA256SUMS").open("x", encoding="utf-8", newline="\n") as output:
        output.writelines(f"{digest}  {name}\n" for name, digest in artifacts.items())
    errors = release["check_release"](directory, tag=tag, commit=commit, root=root)
    if errors:
        raise ValueError("Final qualified artifact handoff validation failed")
    summary = {
        "status": "ARTIFACT_CHECKS_PASSED_NOT_PRODUCTION_APPROVAL",
        "tag": tag,
        "sourceCommit": commit,
        "artifacts": artifacts,
        "scannerQualification": scanner,
        "packageReproducibility": reproduction,
        "verifiedRuntimeInventory": inventory,
        "tools": {name: scripts["install-ci-tool"]["tool_record"](root, name) for name in tools},
    }
    scripts["release-evidence"]["export_evidence"](
        root, work, directory, summary, started=started, finished=datetime.now(UTC)
    )
    (work / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=Path("dist"))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    try:
        print(
            json.dumps(
                qualify_release(
                    args.directory,
                    tag=args.tag,
                    commit=args.commit,
                    root=Path(__file__).resolve().parents[1],
                ),
                indent=2,
            )
        )
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(f"ERROR: Release qualification failed ({type(exc).__name__}): {exc}")
        raise SystemExit(1) from exc
