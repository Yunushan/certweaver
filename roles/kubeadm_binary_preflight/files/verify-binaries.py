#!/usr/bin/env python3
"""Check exact pinned kubeadm and kubelet binaries for initial provisioning."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile


class VerificationError(Exception):
    pass


def check_binary(path, digest, args, expected):
    if (not isinstance(path, str) or not os.path.isabs(path) or ".." in path.split("/")
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise VerificationError("Invalid approved executable path or checksum")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as binary, tempfile.TemporaryFile() as output:
            details = os.fstat(binary.fileno())
            if (not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid()
                    or details.st_mode & 0o022 or not details.st_mode & 0o100
                    or details.st_nlink != 1
                    or hashlib.file_digest(binary, "sha256").hexdigest() != digest):
                raise VerificationError("Executable identity or permissions are invalid")
            result = subprocess.run(
                [f"/proc/self/fd/{binary.fileno()}", *args],
                pass_fds=(binary.fileno(),), stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.DEVNULL, check=False, timeout=15,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
            )
            if result.returncode or output.tell() > 4096:
                raise VerificationError("Version command failed or returned oversized output")
            output.seek(0)
            if output.read().decode("utf-8").strip() != expected:
                raise VerificationError("Executable version does not match the approved version")
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        raise VerificationError("Cannot safely inspect the approved executable") from exc


def verify(request):
    version = request.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", version):
        raise VerificationError("Invalid approved Kubernetes version")
    check_binary(request.get("kubeadm"), request.get("kubeadmSHA256"),
                 ["version", "-o", "short"], version)
    check_binary(request.get("kubelet"), request.get("kubeletSHA256"),
                 ["--version"], "Kubernetes " + version)


def main():
    try:
        request = json.load(sys.stdin)
        if not isinstance(request, dict):
            raise VerificationError("Invalid version verification input")
        verify(request)
    except (VerificationError, ValueError, TypeError) as exc:
        print(f"Binary preflight failed: {exc}", file=sys.stderr)
        return 1
    print("Approved kubeadm and kubelet versions match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
