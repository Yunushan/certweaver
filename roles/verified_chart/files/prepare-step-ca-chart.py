#!/usr/bin/env python3
"""Derive the existing-CA chart from the reviewed Smallstep archive."""

import argparse
import gzip
import hashlib
import io
import os
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

UPSTREAM_SHA256 = "1a211cfa59eab3bea4712a7b344e8c8e8714ee784655b6ba36d9689870044c03"
STATEFULSET = "step-certificates/templates/ca.yaml"
POD_SPEC = b"\n    spec:\n"
SERVICE_ACCOUNT = b"      {{- if or .Values.serviceaccount.create "
POD_MARKER = POD_SPEC + SERVICE_ACCOUNT
OMIT = {
    "step-certificates/templates/bootstrap.yaml",
    "step-certificates/templates/rbac.yaml",
    "step-certificates/templates/tests/test-connection.yaml",
}
MAX_BYTES = 2 * 1024 * 1024


def derive(source, destination):
    with source.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != UPSTREAM_SHA256:
        raise ValueError("Existing-CA mode requires the reviewed Smallstep chart archive")

    buffer = io.BytesIO()
    with (
        tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive,
        gzip.GzipFile(fileobj=buffer, mode="wb", filename="", mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w|") as output,
    ):
        names = set()
        total = 0
        for member in archive:
            path = PurePosixPath(member.name)
            total += member.size
            if (
                path.parts[:1] != ("step-certificates",)
                or tuple(path.parts) != tuple(member.name.split("/"))
                or ".." in path.parts
                or member.name in names
                or not member.isfile()
                or total > MAX_BYTES
            ):
                raise ValueError("Unexpected Smallstep chart archive member")
            names.add(member.name)
            if member.name not in OMIT:
                with archive.extractfile(member) as content:
                    payload = content.read()
                if member.name == STATEFULSET:
                    if payload.count(POD_MARKER) != 1:
                        raise ValueError("Smallstep workload template does not match")
                    payload = payload.replace(
                        POD_MARKER,
                        POD_SPEC + b"      automountServiceAccountToken: false\n" + SERVICE_ACCOUNT,
                    )
                normalized = tarfile.TarInfo(member.name)
                normalized.size = len(payload)
                output.addfile(normalized, io.BytesIO(payload))
        if not (OMIT | {STATEFULSET, "step-certificates/Chart.yaml"}) <= names:
            raise ValueError("Smallstep chart templates did not match the reviewed archive")

    result = buffer.getvalue()
    if not destination.is_symlink() and destination.is_file():
        with destination.open("rb") as current:
            if current.read(len(result) + 1) == result:
                return False
    path = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=destination.parent, prefix=".step-ca-", delete=False
        ) as ready:
            path = Path(ready.name)
            ready.write(result)
            ready.flush()
            os.fsync(ready.fileno())
        os.replace(path, destination)
    finally:
        if path is not None:
            path.unlink(missing_ok=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        changed = derive(args.source, args.destination)
    except (OSError, EOFError, ValueError, tarfile.TarError) as exc:
        parser.exit(2, f"Step CA chart preparation: {exc}\n")
    print("Prepared reviewed existing-CA chart" if changed else "Existing-CA chart unchanged")


if __name__ == "__main__":
    main()
