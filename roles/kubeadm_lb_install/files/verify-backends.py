"""Verify the live, HTTPS-checked API backend pool on a managed kubeadm proxy."""

import csv
import ipaddress
import json
import socket
import stat
import sys
import time
from pathlib import Path

SOCKET = Path("/run/certweaver-kubeadm-haproxy/observe.sock")
MAX_BYTES = 256 * 1024


def query(path):
    directory, endpoint = path.parent.lstat(), path.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode) or stat.S_IMODE(directory.st_mode) != 0o700
        or not stat.S_ISSOCK(endpoint.st_mode) or stat.S_IMODE(endpoint.st_mode) != 0o600
        or directory.st_uid != endpoint.st_uid
    ):
        raise ValueError("Expected the private HAProxy runtime directory and socket")
    deadline = time.monotonic() + 3
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.connect(str(path))
        connection.sendall(b"show stat kube_api_servers 4 -1\n")
        connection.shutdown(socket.SHUT_WR)
        response = bytearray()
        while len(response) <= MAX_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HAProxy runtime query timed out")
            connection.settimeout(remaining)
            chunk = connection.recv(16384)
            if not chunk:
                return response.decode("ascii")
            response.extend(chunk)
    raise ValueError("HAProxy runtime response exceeds the size limit")


def verify(raw, expected):
    if not isinstance(expected, dict) or not 3 <= len(expected) <= 100:
        raise ValueError("Expected three to 100 approved control-plane backends")
    if any(not isinstance(address, str) for address in expected.values()):
        raise ValueError("Approved backend addresses must be IPv4 address strings")
    targets = {name: f"{ipaddress.IPv4Address(address)}:6443" for name, address in expected.items()}
    if not raw.startswith("# "):
        raise ValueError("HAProxy did not return a CSV statistics header")
    rows = csv.DictReader(raw[2:].splitlines(), strict=True)
    fields = rows.fieldnames or []
    required = {
        "pxname", "svname", "type", "addr", "status", "check_status", "check_code", "weight", "bck",
    }
    if not required <= set(fields) or len(set(fields)) != len(fields):
        raise ValueError("HAProxy statistics are missing unique required fields")
    observed = set()
    for row in rows:
        name = row["svname"]
        if (
            None in row or None in row.values()
            or row["pxname"] != "kube_api_servers" or row["type"] != "2"
            or name not in targets or name in observed or row["addr"] != targets[name]
        ):
            raise ValueError("The live HAProxy pool differs from the approved API backends")
        if (
            row["status"] != "UP" or row["check_status"] not in {"L7OK", "* L7OK"}
            or row["check_code"] != "200"
            or not row["weight"] or not row["weight"].isdecimal() or int(row["weight"]) <= 0
            or row["bck"] != "0"
        ):
            raise ValueError(f"HAProxy backend {name} is not healthy and eligible for traffic")
        observed.add(name)
    if observed != targets.keys():
        raise ValueError("The live HAProxy pool is missing approved API backends")


def main():
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise ValueError("Approved backend input exceeds the size limit")
        verify(query(SOCKET), json.loads(raw))
    except (OSError, ValueError, csv.Error) as exc:
        sys.exit(f"Managed kubeadm proxy verification failed: {exc}")


if __name__ == "__main__":
    main()
