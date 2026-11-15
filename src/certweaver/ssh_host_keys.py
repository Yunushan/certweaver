"""Approved OpenSSH endpoint keys for Linux Ansible controllers."""

from __future__ import annotations

import hashlib
import os
import shlex
import stat
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_ssh_public_key

from .errors import ConfigurationError

MAX_KNOWN_HOSTS_BYTES = 65536


def snapshot_ssh_host_keys(path: Path, expected_hosts: dict, destination: Path | None) -> str:
    """Check a literal known_hosts inventory and optionally snapshot those exact bytes."""
    if os.name != "posix":
        raise ConfigurationError("Pinned SSH host keys require a POSIX controller")
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022
                or info.st_uid not in (0, os.geteuid())
            ):
                raise ValueError("Known hosts file is not protected")
            raw = source.read(MAX_KNOWN_HOSTS_BYTES + 1)
        if not raw or len(raw) > MAX_KNOWN_HOSTS_BYTES or b"\x00" in raw:
            raise ValueError("Known hosts file size or format is invalid")
        endpoints = {
            host["ansible_host"] if host["ansible_port"] == 22
            else f"[{host['ansible_host']}]:{host['ansible_port']}"
            for host in expected_hosts.values()
        }
        seen = set()
        key_types = {"ssh-ed25519", "ssh-rsa",
                     "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
        for line in raw.decode("ascii").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            fields = line.split(maxsplit=3)
            if len(fields) < 3:
                raise ValueError("Expected a literal OpenSSH host key")
            endpoint, key_type, encoded = fields[:3]
            if endpoint not in endpoints or key_type not in key_types:
                raise ValueError("Unexpected endpoint or unsupported host key type")
            load_ssh_public_key(f"{key_type} {encoded}".encode("ascii"))
            entry = (endpoint, key_type)
            if entry in seen:
                raise ValueError("Duplicate host key algorithm for an endpoint")
            seen.add(entry)
        if {endpoint for endpoint, _ in seen} != endpoints or not seen:
            raise ValueError("Host keys do not cover the exact reviewed SSH endpoints")
        if destination is not None:
            descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as snapshot:
                snapshot.write(raw)
        return hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError, UnsupportedAlgorithm) as exc:
        raise ConfigurationError(
            "Supply a protected literal SSH known_hosts file for every reviewed host and port"
        ) from exc



def pinned_ssh_args(known_hosts: str | Path) -> str:
    """Disable fallback trust and connection reuse for a run with approved host keys."""
    # OpenSSH parses this value after Ansible splits the shell words.
    path = str(known_hosts)
    if " " in path:
        path = f'"{path}"'
    return shlex.join([
        "-F", "/dev/null", "-o", "ControlPath=none", "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=none", "-o", "KnownHostsCommand=none",
        "-o", "UpdateHostKeys=no", "-o", f"UserKnownHostsFile={path}",
        "-o", "VerifyHostKeyDNS=no",
    ])
