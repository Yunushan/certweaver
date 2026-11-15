#!/usr/bin/env python3
"""Fail closed if Keepalived rejects, skips or warns about a candidate config."""

import os
import stat
import subprocess
import sys


def validate(path, binary="/usr/sbin/keepalived"):
    try:
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_size == 0 or info.st_uid != os.geteuid()
                or info.st_mode & 0o111 or info.st_nlink != 1):
            return False
        result = subprocess.run(
            [binary, "--config-test", "--use-file", path],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
        )
        return result.returncode == 0 and not result.stdout.strip() and not result.stderr.strip()
    except (OSError, subprocess.TimeoutExpired):
        return False


if __name__ == "__main__":
    if len(sys.argv) != 2 or not validate(sys.argv[1]):
        print("Keepalived configuration validation failed or emitted a warning", file=sys.stderr)
        sys.exit(1)
