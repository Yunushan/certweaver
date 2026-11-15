"""Encrypt qualifying original reports and verify them against a retained signed receipt."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import runpy
import subprocess
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = runpy.run_path(str(ROOT / "scripts/release-evidence.py"))
ORIGINALS = runpy.run_path(str(ROOT / "src/certweaver/release_originals.py"))
REPORT_LIMIT = ORIGINALS["REPORT_LIMIT"]
RECIPIENT = re.compile(r"age1[0-9a-z]{58}")


def pack_originals(root: Path, record: dict, recipient: str, output: Path) -> dict:
    if not RECIPIENT.fullmatch(recipient) or output.suffix != ".age":
        raise ValueError("An approved native age X25519 recipient and .age output are required")
    if output.exists() or output.is_symlink():
        raise ValueError("Refusing to replace an original-evidence archive")
    work = root / ".certweaver/release-qualification"
    inputs = {name: work / name for name in EVIDENCE["REPORTS"]}
    inputs["database-metadata.json"] = work / "trivy-cache/db/metadata.json"
    for name in ("trivy", "syft"):
        inputs[f"{name}-receipt.json"] = root / f".certweaver/tools/{name}.receipt.json"
    tools = runpy.run_path(str(root / "scripts/install-ci-tool.py"))
    binary = tools["install_tool"]("age", root)
    expected = ORIGINALS["original_digests"](record)
    plaintext_digest = hashlib.sha256()
    environment = {key: val for key, val in os.environ.items() if not key.startswith("AGE_")}
    with tempfile.TemporaryDirectory(prefix="certweaver-originals-", dir=output.parent) as folder:
        encrypted = Path(folder) / "originals.age"
        with encrypted.open("xb") as target, subprocess.Popen(
            [str(binary), "--encrypt", "--recipient", recipient],
            stdin=subprocess.PIPE, stdout=target, stderr=subprocess.DEVNULL, env=environment,
        ) as process:
            class DigestingWriter:
                size = 0

                def write(self, data):
                    self.size += len(data)
                    if self.size > ORIGINALS["ARCHIVE_LIMIT"]:
                        raise ValueError("Original qualification archive exceeds its size limit")
                    written = process.stdin.write(data)
                    if written != len(data):
                        raise OSError("Short write to original evidence encryption process")
                    plaintext_digest.update(data)
                    return written

            try:
                with tarfile.open(
                    fileobj=DigestingWriter(), mode="w|", format=tarfile.USTAR_FORMAT
                ) as bundle:
                    for name, digest in sorted(expected.items()):
                        raw = EVIDENCE["regular"](inputs[name], REPORT_LIMIT)
                        ORIGINALS["check_original_digest"](raw, digest)
                        member = tarfile.TarInfo(name)
                        member.mode = 0o600
                        member.size = len(raw)
                        bundle.addfile(member, io.BytesIO(raw))
                process.stdin.close()
                if process.wait(timeout=60):
                    raise ValueError("Original evidence encryption failed")
            finally:
                if process.poll() is None:
                    process.kill()
        with encrypted.open("rb") as stream:
            if stream.readline(64) != b"age-encryption.org/v1\n":
                raise ValueError("Original evidence is missing the expected encryption header")
        ciphertext_digest = EVIDENCE["sha256"](encrypted, ORIGINALS["ENCRYPTED_ARCHIVE_LIMIT"])
        encrypted.chmod(0o600)
        os.link(encrypted, output)
    return {
        "archiveSha256": plaintext_digest.hexdigest(),
        "ciphertextSha256": ciphertext_digest,
    }


def bind_custody(receipt: Path, record: dict, custody: dict) -> None:
    ORIGINALS["original_archive_custody"](custody)
    if "originalArchiveCustody" in record or EVIDENCE["document"](receipt) != record:
        raise ValueError("The qualification receipt already has custody or changed during packing")
    with tempfile.TemporaryDirectory(prefix=".certweaver-custody-", dir=receipt.parent) as temp:
        updated = Path(temp) / "qualification.json"
        with updated.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump({**record, "originalArchiveCustody": custody}, stream, indent=2)
            stream.write("\n")
        updated.chmod(0o600)
        os.replace(updated, receipt)


def verify_originals(archive: Path, record: dict) -> dict:
    def parse_report(raw):
        report = json.loads(raw, object_pairs_hook=EVIDENCE["pairs"])
        if not isinstance(report, dict):
            raise ValueError("Original evidence report is not a JSON object")
        return report

    return ORIGINALS["verify_originals"](archive, record, parse_report=parse_report)


def replay_reports(record: dict, reports: dict, distribution: Path) -> None:
    sbom = f"certweaver-{record['tag']}.sbom.cdx.json"
    ORIGINALS["check_original_digest"](
        EVIDENCE["regular"](distribution / sbom, REPORT_LIMIT), record["artifacts"][sbom],
    )
    wheels = ORIGINALS["verify_runtime_reports"](record, reports)
    installer = runpy.run_path(str(ROOT / "scripts/install-python-deps.py"))
    lock = installer["lock_file"](ROOT, "runtime")
    ORIGINALS["verify_dependency_wheels"](wheels, lock.read_bytes(), reports)
    ORIGINALS["verify_scanner_reports"](record, reports)
    ORIGINALS["verify_package_reports"](record, reports)
    ORIGINALS["verify_archive_expansion"](record, reports["archive-inspection.json"], distribution)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("pack", "verify"):
        command = sub.add_parser(name)
        command.add_argument("distribution", type=Path)
        command.add_argument("archive", type=Path, help="Encrypted output or decrypted tar")
        command.add_argument(
            "--receipt", type=Path, default=Path("release-evidence/qualification.json")
        )
        command.add_argument("--commit", required=True)
        command.add_argument("--tag", required=True)
        if name == "pack":
            command.add_argument("--bind-custody", action="store_true")
    args = parser.parse_args()
    try:
        record = EVIDENCE["document"](args.receipt)
        now = datetime.now(UTC)
        finished = EVIDENCE["timestamp"](record["finishedAt"])
        if finished > now + EVIDENCE["CLOCK_SKEW"]:
            raise ValueError("Qualification receipt comes from the future")
        EVIDENCE["verify_record"](
            record, directory=args.distribution, root=ROOT, tag=args.tag, commit=args.commit,
            now=now if args.command == "pack" else finished,
        )
        if args.command == "pack":
            if args.bind_custody and "originalArchiveCustody" in record:
                raise ValueError("The qualification receipt already records archive custody")
            custody = pack_originals(
                ROOT, record, os.environ.get("CERTWEAVER_EVIDENCE_RECIPIENT", ""), args.archive
            )
            if args.bind_custody:
                try:
                    bind_custody(args.receipt, record, custody)
                except (OSError, ValueError):
                    args.archive.unlink(missing_ok=True)
                    raise
            print("Encrypted original qualification evidence was retained")
        else:
            if "originalArchiveCustody" in record:
                custody = ORIGINALS["original_archive_custody"](record["originalArchiveCustody"])
                if EVIDENCE["sha256"](args.archive, ORIGINALS["ARCHIVE_LIMIT"]) != custody[
                    "archiveSha256"
                ]:
                    raise ValueError("Decrypted archive differs from the qualification receipt")
            reports = verify_originals(args.archive, record)
            replay_reports(record, reports, args.distribution)
            print("Original reports support the recorded qualification checks")
    except (
        OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError,
        tarfile.TarError, zipfile.BadZipFile, subprocess.SubprocessError
    ) as exc:
        parser.exit(1, f"ERROR: Original qualification evidence failed ({type(exc).__name__})\n")


if __name__ == "__main__":
    main()
