#!/usr/bin/env python3
"""Atomically write one unapproved identity candidate to a private directory."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path


class WriteError(Exception):
    pass


def write_candidate(destination, candidate):
    if not isinstance(destination, str) or not os.path.isabs(destination):
        raise WriteError("Candidate destination must be absolute")
    path = Path(destination)
    if path.name in ("", ".", ".."):
        raise WriteError("Invalid candidate filename")
    if (
        not isinstance(candidate, dict)
        or set(candidate) - {"uploadSecretUID"}
        != {
            "schema",
            "status",
            "bootstrapNode",
            "bootstrapAddress",
            "apiEndpoint",
            "caCertificateSHA256",
            "caSPKIPin",
            "etcdClusterID",
            "etcdMemberID",
            "etcdEndpoint",
        }
        or candidate.get("schema") != "certweaver.kubeadm-identity-candidate.v1"
        or candidate.get("status") != "OBSERVED_NOT_APPROVED"
        or not isinstance(candidate.get("caCertificateSHA256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", candidate["caCertificateSHA256"])
        or not isinstance(candidate.get("caSPKIPin"), str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", candidate["caSPKIPin"])
        or (
            "uploadSecretUID" in candidate
            and (
                not isinstance(candidate["uploadSecretUID"], str)
                or not re.fullmatch(
                    r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", candidate["uploadSecretUID"]
                )
            )
        )
        or type(candidate.get("etcdClusterID")) is not int
        or candidate["etcdClusterID"] <= 0
        or type(candidate.get("etcdMemberID")) is not int
        or candidate["etcdMemberID"] <= 0
        or any(
            not isinstance(candidate.get(key), str) or not candidate[key]
            for key in ("bootstrapNode", "bootstrapAddress", "apiEndpoint", "etcdEndpoint")
        )
    ):
        raise WriteError("Only an unapproved kubeadm identity candidate can be written")
    encoded = (json.dumps(candidate, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(encoded) > 65536:
        raise WriteError("Candidate exceeds size limit")
    try:
        directory = os.open(
            path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        try:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise WriteError(
                    "Candidate parent directory must be private and owned by the controller user"
                )
            fd = os.open(
                path.name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=directory,
            )
            with os.fdopen(fd, "wb") as output:
                output.write(encoded)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as exc:
        raise WriteError(
            "Could not create candidate safely; existing files are never overwritten"
        ) from exc


def main():
    try:
        raw = sys.stdin.buffer.read(131073)
        if len(raw) > 131072:
            raise WriteError("Candidate input exceeds size limit")
        payload = json.loads(raw)
        write_candidate(payload["destination"], payload["candidate"])
    except (WriteError, KeyError, TypeError, ValueError) as exc:
        print(f"identity candidate: {exc}", file=sys.stderr)
        return 2
    print("Unapproved identity candidate recorded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
