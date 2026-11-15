#!/usr/bin/env python3
"""Read the filesystems that will hold kubeadm provisioning data."""

import os
import stat
import sys
from pathlib import Path


def existing_directory(path):
    for candidate in (path, *path.parents):
        try:
            info = candidate.stat()
        except FileNotFoundError:
            if not candidate.is_symlink():
                continue
            raise ValueError(f"{candidate} is an unresolved symbolic link") from None
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"{candidate} is not a directory")
        return candidate
    raise ValueError(f"no existing parent for {path}")


def check_storage(paths):
    for path in dict.fromkeys(paths):
        directory = existing_directory(path)
        filesystem = os.statvfs(directory)
        if filesystem.f_flag & os.ST_RDONLY:
            raise ValueError(f"{path} uses a read-only filesystem at {directory}")
        if filesystem.f_bavail <= 0:
            raise ValueError(f"{path} has no available filesystem blocks at {directory}")
        if filesystem.f_files > 0 and filesystem.f_favail <= 0:
            raise ValueError(f"{path} has no available filesystem inodes at {directory}")


if __name__ == "__main__":
    try:
        check_storage(map(Path, sys.argv[1:]))
    except (OSError, ValueError) as error:
        sys.exit(f"Cannot use kubeadm provisioning storage: {error}")
