"""Verify the exact original release reports bound to an authenticated receipt."""

from __future__ import annotations

import hashlib
import json
import re
import stat
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

REPORT_LIMIT = 32 * 1024 * 1024
RUNTIME_LOCK_PATH = "ci/python-runtime.lock"
ORIGINAL_REPORTS = frozenset({
    "archive-inspection.json",
    "artifact-secrets.json",
    "package-build.json",
    "package-reproduction.json",
    "runtime-install.json",
    "runtime-vulnerabilities.json",
    "scanner-qualification.json",
    "syft-runtime.sbom.cdx.json",
})
ORIGINAL_NAMES = ORIGINAL_REPORTS | {
    "database-metadata.json", "syft-receipt.json", "trivy-receipt.json",
}
ARCHIVE_LIMIT = len(ORIGINAL_NAMES) * (REPORT_LIMIT + 1024) + tarfile.RECORDSIZE
ENCRYPTED_ARCHIVE_LIMIT = ARCHIVE_LIMIT + 1024 * 1024
SCAN_EXPANDED_LIMIT = 256 * 1024 * 1024
_DEVICE_PATH = re.compile(r"(?i)(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])")


def original_archive_custody(value: dict) -> dict:
    """Validate the byte identities recorded by the encryption step."""
    if (
        not isinstance(value, dict) or value.keys() != {"archiveSha256", "ciphertextSha256"}
        or any(not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
               for digest in value.values())
    ):
        raise ValueError("Invalid original qualification archive custody")
    return value


def original_digests(record: dict) -> dict:
    reports, tools = record["originalReportSha256"], record["tools"]
    if reports.keys() != ORIGINAL_REPORTS or tools.keys() != {"syft", "trivy"}:
        raise ValueError("Original evidence receipt has an incomplete inventory")
    return {
        **reports,
        "database-metadata.json": record["database"]["metadataSha256"],
        **{f"{name}-receipt.json": tool["receiptSha256"] for name, tool in tools.items()},
    }


def check_original_digest(raw: bytes, digest: str) -> None:
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Original evidence does not match the qualification receipt")


def verify_originals(archive: Path, record: dict, *, parse_report=None) -> dict:
    expected = original_digests(record)
    if (
        archive.is_symlink() or not archive.is_file()
        or not 0 < archive.stat().st_size <= ARCHIVE_LIMIT
    ):
        raise ValueError("Original evidence archive has an invalid type or size")
    reports = {}
    with tarfile.open(archive, "r:") as bundle:
        for member in bundle:
            if (
                member.name not in expected or member.name in reports
                or member.type != tarfile.REGTYPE
                or not 0 < member.size <= REPORT_LIMIT or member.pax_headers
                or member.offset_data != member.offset + tarfile.BLOCKSIZE
            ):
                raise ValueError("Original evidence archive contains an unsafe or unexpected entry")
            with bundle.extractfile(member) as source:
                raw = source.read()
            check_original_digest(raw, expected[member.name])
            reports[member.name] = parse_report(raw) if parse_report else None
        bundle.fileobj.seek(bundle.offset)
        padding = archive.stat().st_size - bundle.offset
        expected_padding = 2 * tarfile.BLOCKSIZE
        expected_padding += -(bundle.offset + expected_padding) % tarfile.RECORDSIZE
        if padding != expected_padding or any(bundle.fileobj.read(expected_padding)):
            raise ValueError("Original evidence archive has invalid trailing data")
    if reports.keys() != expected.keys():
        raise ValueError("Original evidence archive is missing required reports")
    return reports


def verify_package_claim(record: dict) -> None:
    """Bind the reproduction claim to the candidate wheel, sdist and commit."""
    claim = record["packageReproducibility"]
    version = record["tag"][1:]
    package_names = (f"certweaver-{version}-py3-none-any.whl", f"certweaver-{version}.tar.gz")
    if (
        not isinstance(claim, dict) or claim.keys() != {
            "status", "sourceCommit", "sourceDateEpoch", "artifacts", "freshSourceClone",
            "freshLockedEnvironment", "independentReviewerApproval",
        }
        or claim["status"] != "BYTE_IDENTICAL_PACKAGE_REBUILD_NOT_PRODUCTION_APPROVAL"
        or claim["sourceCommit"] != record["sourceCommit"]
        or type(claim["sourceDateEpoch"]) is not int
        or not 315532800 <= claim["sourceDateEpoch"] <= 4294967295
        or claim["freshSourceClone"] is not True or claim["freshLockedEnvironment"] is not True
        or claim["independentReviewerApproval"] is not False
        or any(name not in record["artifacts"] for name in package_names)
        or claim["artifacts"] != {name: record["artifacts"][name] for name in package_names}
    ):
        raise ValueError("Retained package reproduction does not match the candidate")


def release_scan_artifacts(tag: str) -> set[str]:
    version = tag[1:]
    return {
        f"certweaver-{version}-py3-none-any.whl", f"certweaver-{version}.tar.gz",
        f"certweaver-{tag}.tar.gz", f"certweaver-{tag}.zip", f"certweaver-{tag}.sbom.cdx.json",
    }


def expand_release(
    source: Path,
    destination: Path,
    *,
    max_bytes: int = SCAN_EXPANDED_LIMIT,
    max_members: int = 20000,
    max_depth: int = 3,
    source_names: set[str] | None = None,
) -> dict:
    """Fail closed on unsafe/unbounded archives; never overwrite a prior run."""
    destination.mkdir(parents=True, mode=0o700, exist_ok=False)
    count = total = 0
    files = {}

    def name_path(base: Path, name: str) -> Path:
        relative = PurePosixPath(name)
        if (
            not relative.parts
            or relative.is_absolute()
            or ".." in relative.parts
            or "\\" in name
            or any(
                part.endswith((" ", "."))
                or re.search(r'[<>:"|?*\x00-\x1f]', part)
                or _DEVICE_PATH.fullmatch(part.split(".", 1)[0].rstrip())
                for part in relative.parts
            )
        ):
            raise ValueError("Unsafe release archive member path")
        return base.joinpath(*relative.parts)

    def write(stream, target: Path, size: int, depth: int) -> None:
        nonlocal count, total
        count += 1
        if count > max_members or size < 0 or size > max_bytes - total:
            raise ValueError("Release inspection member/size limit exceeded")
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with target.open("xb") as out:
            target.chmod(0o600)
            copied = 0
            digest = hashlib.sha256()
            while block := stream.read(min(1024 * 1024, max_bytes - total + 1)):
                copied += len(block)
                total += len(block)
                if total > max_bytes or copied > size:
                    raise ValueError("Release archive expanded beyond its declared/bounded size")
                out.write(block)
                digest.update(block)
        if copied != size:
            raise ValueError("Release archive member was truncated")
        files[target.relative_to(destination).as_posix()] = {
            "sha256": digest.hexdigest(), "bytes": copied,
        }
        archive(target, depth)

    def archive(path: Path, depth: int) -> None:
        nonlocal count
        is_zip = path.name.endswith((".whl", ".zip"))
        is_tar = path.name.endswith((".tar.gz", ".tgz", ".tar"))
        if not is_zip and not is_tar:
            return
        if depth >= max_depth:
            raise ValueError("Release inspection archive nesting limit exceeded")
        base = path.with_name(path.name + ".contents")
        base.mkdir(mode=0o700, exist_ok=False)
        seen = set()

        def member(name: str, directory: bool) -> Path:
            nonlocal count
            result = name_path(base, name)
            if result in seen:
                raise ValueError("Duplicate release archive member")
            seen.add(result)
            if directory:
                count += 1
                if count > max_members:
                    raise ValueError("Release inspection member limit exceeded")
                result.mkdir(parents=True, mode=0o700, exist_ok=True)
            return result

        if is_zip:
            with zipfile.ZipFile(path) as bundle:
                for item in bundle.infolist():
                    mode = item.external_attr >> 16
                    if stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in (
                        0,
                        stat.S_IFREG,
                        stat.S_IFDIR,
                    ):
                        raise ValueError("Release archive links/special files are forbidden")
                    target = member(item.filename, item.is_dir())
                    if not item.is_dir():
                        with bundle.open(item) as content:
                            write(content, target, item.file_size, depth + 1)
        else:
            with tarfile.open(path) as bundle:
                for item in bundle:
                    if not item.isfile() and not item.isdir():
                        raise ValueError("Release archive links/special files are forbidden")
                    target = member(item.name, item.isdir())
                    if item.isfile():
                        with bundle.extractfile(item) as content:
                            write(content, target, item.size, depth + 1)

    if not source.is_dir():
        raise ValueError("Release inspection source must be a directory")
    candidates = sorted(path for path in source.iterdir()
                        if source_names is None or path.name in source_names)
    if source_names is not None and {path.name for path in candidates} != source_names:
        raise ValueError("Release inspection is missing an expected source file")
    for path in candidates:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Release inspection inputs must be regular files without links")
        with path.open("rb") as stream:
            write(stream, name_path(destination, path.name), path.stat().st_size, 0)
    if count == 0:
        raise ValueError("Release inspection inputs are empty")
    return {
        "filesAndDirectories": count,
        "expandedBytes": total,
        "destination": str(destination),
        "status": "EXPANDED_FOR_SCANNING_NOT_APPROVED",
        "files": files,
    }


def verify_archive_expansion(record: dict, inspection: dict, distribution: Path) -> None:
    """Reconstruct the expanded scan inputs from the exact verified release artifacts."""
    source_names = release_scan_artifacts(record["tag"])
    if set(record["artifacts"]) - {"SHA256SUMS"} != source_names:
        raise ValueError("Archive replay requires the exact five original inspection inputs")
    with tempfile.TemporaryDirectory(prefix="certweaver-inspection-replay-") as temporary:
        replay = expand_release(distribution, Path(temporary) / "inspection",
                                source_names=source_names)
    if any(replay[name] != inspection.get(name) for name in (
        "filesAndDirectories", "expandedBytes", "files",
    )):
        raise ValueError("Original archive scan inputs differ from the replayed release files")


def verify_package_reports(record: dict, reports: dict) -> None:
    verify_package_claim(record)
    original = reports["package-reproduction.json"]
    build = reports["package-build.json"]
    if (
        any(type(original.get(key)) is not type(value) or original[key] != value
            for key, value in record["packageReproducibility"].items())
        or original["buildReceiptSha256"] != record["originalReportSha256"]["package-build.json"]
        or build.get("status") != "EXACT_SOURCE_PACKAGE_BUILD_NOT_PRODUCTION_APPROVAL"
        or build.get("packageVersion") != record["tag"][1:]
        or build["normalization"]["payloadPreserved"] is not True
        or build["wheelNormalization"]["payloadPreserved"] is not True
        or any(type(build.get(key)) is not type(original[key]) or build[key] != original[key]
               for key in ("sourceCommit", "sourceDateEpoch", "artifacts",
                           "buildTools", "interpreter", "policySha256"))
    ):
        raise ValueError("Original package reports do not support the receipt")


def report_entries(entries) -> list[dict]:
    if entries is None:
        return []
    if not isinstance(entries, list) or any(not isinstance(item, dict) for item in entries):
        raise ValueError("Qualification report contains invalid entries")
    return entries


def report_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Original scanner report timestamp requires a time zone")
    return parsed.astimezone(UTC)


def package_inventory(pairs) -> dict[str, str]:
    result = {}
    for name, version in pairs:
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            raise ValueError("Runtime package identity/version is missing")
        name = re.sub(r"[-_.]+", "-", name).lower()
        if name in result and result[name] != version:
            raise ValueError("Contradictory runtime package versions")
        result[name] = version
    return result


def normalized_runtime_sbom(bill: dict, version: str) -> dict:
    metadata = bill.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    if (
        bill.get("bomFormat") != "CycloneDX" or not isinstance(component, dict)
        or component.get("type") != "file" or component.get("name") != "certweaver-runtime"
        or component.get("version") != version
        or not isinstance(component.get("bom-ref"), str) or not component["bom-ref"]
    ):
        raise ValueError("Unexpected Syft runtime target in CycloneDX SBOM")
    old_ref = component["bom-ref"]
    stable_ref = "certweaver-runtime"
    if any(
        item.get("bom-ref") in {old_ref, stable_ref}
        for item in report_entries(bill.get("components"))
    ):
        raise ValueError("CycloneDX runtime target conflicts with an existing component")
    component["bom-ref"] = stable_ref
    for edge in report_entries(bill.get("dependencies")):
        if edge.get("ref") == old_ref:
            edge["ref"] = stable_ref
        for field in ("dependsOn", "provides"):
            if field in edge:
                entries = edge[field]
                if not isinstance(entries, list) or any(
                    not isinstance(item, str) for item in entries
                ):
                    raise ValueError("Invalid CycloneDX dependency references")
                edge[field] = [stable_ref if item == old_ref else item for item in entries]
    bill.pop("serialNumber", None)
    metadata.pop("timestamp", None)
    return bill


def runtime_sbom_bytes(bill: dict, version: str) -> bytes:
    normalized = normalized_runtime_sbom(bill, version)
    return (json.dumps(normalized, indent=2, ensure_ascii=False, sort_keys=True,
                       allow_nan=False) + "\n").encode("utf-8")


def sbom_inventory(bill: dict) -> dict:
    if bill.get("bomFormat") != "CycloneDX":
        raise ValueError("Runtime SBOM must use CycloneDX")
    return package_inventory(
        (component.get("name"), component.get("version"))
        for component in report_entries(bill.get("components"))
        if component.get("type") == "library"
        and str(component.get("purl", "")).startswith("pkg:pypi/")
    )


def verify_runtime_reports(record: dict, reports: dict) -> list[tuple[str, str, str]]:
    """Bind the original Syft and pip reports to the candidate and receipt."""
    version = record["tag"][1:]
    bill = reports["syft-runtime.sbom.cdx.json"]
    runtime = record["runtimeInventory"]
    if runtime.get("certweaver") != version or sbom_inventory(bill) != runtime:
        raise ValueError("Original SBOM inventory differs from the receipt")
    sbom_name = f"certweaver-{record['tag']}.sbom.cdx.json"
    if hashlib.sha256(runtime_sbom_bytes(bill, version)).hexdigest() != record["artifacts"].get(
        sbom_name
    ):
        raise ValueError("Published SBOM differs from its normalized original")

    wheel = f"certweaver-{version}-py3-none-any.whl"
    return verify_install_report(
        reports["runtime-install.json"], runtime, version, record["artifacts"][wheel],
    )


def verify_install_report(
    report: dict, runtime: dict, version: str, wheel_digest: str,
) -> list[tuple[str, str, str]]:
    """Bind pip's install report to installed packages and the candidate wheel."""
    if report.get("version") != "1":
        raise ValueError("Unsupported pip installation report")
    install = report_entries(report["install"])
    inventory = package_inventory(
        (entry["metadata"]["name"], entry["metadata"]["version"]) for entry in install
    )
    if inventory != runtime or len(install) != len(runtime):
        raise ValueError("Pip installation inventory differs from the expected runtime")
    wheel = f"certweaver-{version}-py3-none-any.whl"
    wheels = []
    for entry in install:
        metadata, download = entry["metadata"], entry["download_info"]
        name = re.sub(r"[-_.]+", "-", metadata["name"]).lower()
        origin = urlsplit(download["url"])
        digest = download["archive_info"]["hashes"]["sha256"]
        if (
            entry["is_direct"] is not False or entry["is_yanked"] is not False
            or origin.scheme != "file" or origin.netloc or origin.query or origin.fragment
            or not origin.path.endswith(".whl")
            or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
            or (name == "certweaver" and (
                PurePosixPath(origin.path).name != wheel or digest != wheel_digest
            ))
        ):
            raise ValueError("Pip report contains an unapproved wheel source")
        wheels.append((name, metadata["version"], digest))
    return wheels


def _runtime_environment(reports: dict) -> dict:
    build = reports["package-build.json"]["interpreter"]
    environment = reports["runtime-install.json"]["environment"]
    version = build["version"]
    implementation = build["implementation"]
    if (
        not isinstance(environment, dict)
        or not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
        or implementation not in ("CPython", "PyPy")
        or environment.get("implementation_name") != implementation.lower()
        or environment.get("platform_python_implementation") != implementation
        or environment.get("python_full_version") != version
        or environment.get("python_version") != version.rsplit(".", 1)[0]
        or any(
            not isinstance(build[field], str) or not build[field] for field in ("machine", "system")
        )
        or environment.get("platform_machine") != build["machine"]
        or environment.get("platform_system") != build["system"]
    ):
        raise ValueError("Pip runtime environment differs from the retained build interpreter")
    return environment


def _active_runtime_pin(marker: str | None, environment: dict) -> bool:
    if not marker:
        return True
    matches = []
    for clause in marker.split(" and "):
        match = re.fullmatch(
            r"(implementation_name|platform_python_implementation|python_full_version)"
            r"""\s*(==|!=|<)\s*(['"])([A-Za-z0-9.]+)\3""",
            clause.strip(),
        )
        if not match:
            raise ValueError("Unsupported marker in the source-bound Python runtime lock")
        field, operator, _, expected = match.groups()
        actual = environment[field]
        if operator == "<":
            if field != "python_full_version" or not re.fullmatch(
                r"[0-9]+(?:\.[0-9]+){1,2}", expected,
            ):
                raise ValueError("Unsupported version marker in the Python runtime lock")
            limit = (*map(int, expected.split(".")), 0)[:3]
            matches.append(tuple(map(int, actual.split("."))) < limit)
        else:
            matches.append((actual == expected) == (operator == "=="))
    return all(matches)


def verify_dependency_wheels(
    wheels: list[tuple[str, str, str]], lock: bytes, reports: dict,
) -> None:
    """Match the complete installed dependency inventory to the applicable committed pins."""
    environment = _runtime_environment(reports)
    pins = {}
    entries = lock.decode("utf-8").replace("\r\n", "\n").replace("\\\n", " ").splitlines()
    for line in entries:
        if not line.strip():
            continue
        match = re.fullmatch(
            r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.!+_-]*)"
            r"(?:\s*;\s*([^#]+?))?\s+"
            r"((?:--hash=sha256:[a-f0-9]{64}\s*)+)",
            line.strip(),
        )
        if not match:
            raise ValueError("Invalid source-bound Python runtime lock entry")
        name, version, marker, hashes = match.groups()
        if not _active_runtime_pin(marker, environment):
            continue
        key = (re.sub(r"[-_.]+", "-", name).lower(), version)
        pins.setdefault(key, set()).update(re.findall(r"sha256:([a-f0-9]{64})", hashes))
    dependencies = [wheel for wheel in wheels if wheel[0] != "certweaver"]
    installed = {(name, version) for name, version, _ in dependencies}
    if (
        not pins or len(pins) != len({name for name, _ in pins})
        or len(dependencies) != len(pins) or installed != pins.keys()
    ):
        raise ValueError("Installed dependency inventory differs from the applicable runtime lock")
    if any(
        digest not in pins.get((name, version), ())
        for name, version, digest in dependencies
    ):
        raise ValueError("Pip dependency wheel differs from the source-bound runtime lock")


def verify_scanner_reports(record: dict, reports: dict) -> None:
    vulnerability = reports["runtime-vulnerabilities.json"]
    secret = reports["artifact-secrets.json"]
    start = report_time(record["startedAt"])
    end = report_time(record["finishedAt"])
    skew = timedelta(minutes=5)
    for report in (vulnerability, secret):
        if (
            type(report.get("SchemaVersion")) is not int or report["SchemaVersion"] != 2
            or report.get("ArtifactType") != "filesystem"
            or report["Trivy"]["Version"] != record["tools"]["trivy"]["version"].removeprefix("v")
            or not start - skew <= report_time(report["CreatedAt"]) <= end + skew
        ):
            raise ValueError("Trivy report identity or observation time differs from the receipt")
    inspection = reports["archive-inspection.json"]
    runtime_path = PurePosixPath(vulnerability["ArtifactName"])
    inspection_path = PurePosixPath(secret["ArtifactName"])
    if (
        not runtime_path.is_absolute() or not inspection_path.is_absolute()
        or runtime_path.name != "runtime" or inspection_path.name != "inspection"
        or runtime_path.parent != inspection_path.parent
        or inspection["destination"] != secret["ArtifactName"]
        or inspection.get("status") != "EXPANDED_FOR_SCANNING_NOT_APPROVED"
        or set(record["archiveInspection"]) != {"filesAndDirectories", "expandedBytes"}
        or any(
            type(value) is not int or value <= 0
            or type(inspection[key]) is not int or inspection[key] != value
            for key, value in record["archiveInspection"].items()
        )
        or any(
            report_entries(entry.get("Secrets")) for entry in report_entries(secret.get("Results"))
        )
    ):
        raise ValueError("Archive and secret scan observations differ from the receipt")
    results = report_entries(vulnerability.get("Results"))
    if any(item.get("Severity") in {"HIGH", "CRITICAL"}
           for entry in results for item in report_entries(entry.get("Vulnerabilities"))):
        raise ValueError("Original vulnerability report contains a blocking finding")
    scanned = package_inventory(
        (package["Name"], package["Version"])
        for entry in results if entry.get("Type") == "python-pkg"
        for package in report_entries(entry.get("Packages"))
    )
    if not scanned or scanned != record["runtimeInventory"]:
        raise ValueError("Original vulnerability inventory differs from the receipt")

    controls = reports["scanner-qualification.json"]
    if (
        controls["status"] != "SCANNER_QUALIFIED_WITH_SYNTHETIC_FIXTURES"
        or controls["observations"] != [
            {"case": "clean", "exitCode": 0, "secretFindings": 0},
            {"case": "expanded-archives", "exitCode": 1, "secretFindings": 6},
        ]
    ):
        raise ValueError("Scanner controls did not demonstrate clean and seeded behavior")
    metadata = reports["database-metadata.json"]
    if any(
        type(metadata[key]) is not type(value) or metadata[key] != value
        for key, value in record["database"]["metadata"].items()
    ):
        raise ValueError("Original database metadata differs from the receipt")
    for name, tool in record["tools"].items():
        original = reports[f"{name}-receipt.json"]
        if (
            original.get("status") != "LOCKED_CI_TOOL_VERIFIED" or original.get("name") != name
            or any(
                original.get(key) != value for key, value in tool.items() if key != "receiptSha256"
            )
        ):
            raise ValueError("Original scanner identity differs from the receipt")
