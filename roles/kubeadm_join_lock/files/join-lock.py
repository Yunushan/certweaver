#!/usr/bin/env python3
"""Exclusive, fail-closed per-transition lock on the kubeadm bootstrap host."""

from __future__ import annotations

import hmac
import os
import re
import stat
import sys

LOCK_PATH = "/run/lock/certweaver-kubeadm-control-plane.lock"


class LockError(Exception):
    pass


def _check_token(token):
    if not isinstance(token, bytes) or not re.fullmatch(rb"[a-z0-9]{64}", token):
        raise LockError("Invalid lock owner token")


def acquire(token, *, path=LOCK_PATH):
    _check_token(token)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError as exc:
        raise LockError("Control-plane transition lock already exists") from exc
    except OSError as exc:
        raise LockError("Cannot create control-plane transition lock") from exc
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise LockError("Unsafe control-plane lock directory")
            fd = os.open(
                "owner",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=directory,
            )
            with os.fdopen(fd, "wb") as owner:
                owner.write(token)
                owner.flush()
                os.fsync(owner.fileno())
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as exc:
        raise LockError("Cannot record lock ownership; inspect the retained lock") from exc


def release(token, *, path=LOCK_PATH):
    _check_token(token)
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(directory)
            current = os.stat(path, follow_symlinks=False)
            if (
                info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700
                or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
                or os.listdir(directory) != ["owner"]
            ):
                raise LockError("Unsafe or unexpected control-plane lock contents")
            fd = os.open("owner", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            with os.fdopen(fd, "rb") as owner:
                owner_info = os.fstat(owner.fileno())
                if (
                    not stat.S_ISREG(owner_info.st_mode)
                    or owner_info.st_uid != os.geteuid()
                    or stat.S_IMODE(owner_info.st_mode) != 0o600
                    or owner_info.st_nlink != 1
                    or not hmac.compare_digest(owner.read(65), token)
                ):
                    raise LockError("Control-plane lock belongs to another owner")
            os.unlink("owner", dir_fd=directory)
            os.rmdir(path)
        finally:
            os.close(directory)
    except OSError as exc:
        raise LockError("Cannot safely release control-plane transition lock") from exc


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("acquire", "release") or os.geteuid() != 0:
        print("Invalid lock operation or insufficient privileges", file=sys.stderr)
        return 2
    try:
        token = sys.stdin.buffer.read(65)
        (acquire if sys.argv[1] == "acquire" else release)(token)
    except LockError as exc:
        print(f"kubeadm transition lock: {exc}", file=sys.stderr)
        return 2
    print(
        "Control-plane transition lock " + ("acquired" if sys.argv[1] == "acquire" else "released")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
