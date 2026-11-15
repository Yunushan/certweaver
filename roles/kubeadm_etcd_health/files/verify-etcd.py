#!/usr/bin/env python3
"""Fail-closed verification of pinned stacked-etcd membership and health evidence."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
from urllib.parse import urlsplit


class HealthError(Exception):
    pass


def run_client(executable, digest, operation, endpoints):
    """Run the same root-owned etcdctl inode that was checked against the digest."""
    if (
        not os.path.isabs(executable)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or operation not in ("member", "status", "health")
    ):
        raise HealthError("Invalid etcd client inputs")
    arguments = ["member", "list"] if operation == "member" else ["endpoint", operation]
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        fd = os.open(executable, flags)
        with os.fdopen(fd, "rb") as stream:
            details = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(details.st_mode)
                or details.st_uid != os.geteuid()
                or details.st_mode & 0o022
                or not details.st_mode & 0o100
                or details.st_nlink != 1
                or hashlib.file_digest(stream, "sha256").hexdigest() != digest
            ):
                raise HealthError("Etcd client identity or permissions are invalid")
            environment = os.environ.copy()
            for name in (
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ):
                environment.pop(name, None)
            environment["ETCDCTL_API"] = "3"
            result = subprocess.run(
                [
                    f"/proc/self/fd/{stream.fileno()}",
                    f"--endpoints={endpoints}",
                    "--cacert=/etc/kubernetes/pki/etcd/ca.crt",
                    "--cert=/etc/kubernetes/pki/etcd/healthcheck-client.crt",
                    "--key=/etc/kubernetes/pki/etcd/healthcheck-client.key",
                    "--dial-timeout=5s",
                    "--command-timeout=15s",
                    "--write-out=json",
                    *arguments,
                ],
                pass_fds=(stream.fileno(),),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
                env=environment,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HealthError("Could not safely execute the etcd client") from exc
    if result.returncode != 0 or len(result.stdout) > 1024 * 1024:
        raise HealthError("Etcd client returned an error or oversized response")
    return result.stdout


def verify(data):
    try:
        expected = data["expectedMembers"]
        cluster_id = data["expectedClusterID"]
        membership = data["membership"]
        members = membership["members"]
        observed_cluster = membership["header"]["cluster_id"]
        phase = data["phase"]
    except (TypeError, KeyError) as exc:
        raise HealthError("Missing etcd health inputs") from exc
    if (
        phase not in ("membership", "complete")
        or not isinstance(expected, dict)
        or not expected
        or type(cluster_id) is not int
        or cluster_id <= 0
        or type(observed_cluster) is not int
        or observed_cluster != cluster_id
        or not isinstance(members, list)
        or len(members) != len(expected)
    ):
        raise HealthError("Invalid expected cluster identity or member count")
    endpoints = set()
    for name, endpoint in expected.items():
        if not isinstance(name, str) or not name or not isinstance(endpoint, str):
            raise HealthError("Invalid approved member or endpoint")
        try:
            parsed = urlsplit(endpoint)
            address = ipaddress.ip_address(parsed.hostname)
            valid = (
                parsed.scheme == "https"
                and address.version == 4
                and parsed.port == 2379
                and not parsed.username
                and not parsed.password
                and not parsed.path
                and not parsed.query
                and not parsed.fragment
                and not address.is_multicast
                and not address.is_unspecified
                and not address.is_loopback
                and not address.is_link_local
                and not address.is_reserved
                and parsed.netloc == f"{address}:2379"
            )
        except (TypeError, ValueError):
            valid = False
        if not valid or endpoint in endpoints:
            raise HealthError("Approved etcd endpoints must be unique HTTPS IPv4 endpoints")
        endpoints.add(endpoint)
    member_ids = set()
    names = set()
    endpoint_ids = {}
    for member in members:
        if not isinstance(member, dict):
            raise HealthError("Invalid etcd member record")
        name = member.get("name")
        member_id = member.get("ID")
        if (
            not isinstance(name, str)
            or name not in expected
            or name in names
            or type(member_id) is not int
            or member_id <= 0
            or member_id in member_ids
            or member.get("isLearner", False) is not False
            or member.get("clientURLs") != [expected[name]]
        ):
            raise HealthError("Etcd membership does not match the approved topology")
        names.add(name)
        member_ids.add(member_id)
        endpoint_ids[expected[name]] = member_id
    if phase == "membership":
        return
    statuses = data.get("statuses")
    health = data.get("health")
    if not isinstance(statuses, list) or not isinstance(health, list):
        raise HealthError("Missing endpoint status or health results")
    status_endpoints = set()
    status_ids = set()
    leaders = set()
    for entry in statuses:
        try:
            endpoint = entry["Endpoint"]
            status = entry["Status"]
            header = status["header"]
            member_id = header["member_id"]
            leader = status["leader"]
            if (
                endpoint not in endpoints
                or endpoint in status_endpoints
                or type(header["cluster_id"]) is not int
                or header["cluster_id"] != cluster_id
                or type(member_id) is not int
                or endpoint_ids[endpoint] != member_id
                or member_id in status_ids
                or type(leader) is not int
                or leader not in member_ids
                or status.get("errors") not in (None, [])
                or status.get("isLearner", False) is not False
            ):
                raise HealthError("Etcd endpoint status is inconsistent or unhealthy")
        except (KeyError, TypeError) as exc:
            raise HealthError("Invalid etcd endpoint status") from exc
        status_endpoints.add(endpoint)
        status_ids.add(member_id)
        leaders.add(leader)
    if status_endpoints != endpoints or status_ids != member_ids or len(leaders) != 1:
        raise HealthError("Etcd members do not agree on a healthy leader")
    health_endpoints = set()
    for entry in health:
        if not isinstance(entry, dict):
            raise HealthError("Invalid etcd endpoint health")
        endpoint = entry.get("endpoint")
        if (
            endpoint not in endpoints
            or endpoint in health_endpoints
            or entry.get("health") is not True
            or entry.get("error", "") != ""
        ):
            raise HealthError("Etcd endpoint health is incomplete or unhealthy")
        health_endpoints.add(endpoint)
    if health_endpoints != endpoints:
        raise HealthError("Etcd endpoint health does not cover every member")


def main():
    try:
        if len(sys.argv) > 1:
            if len(sys.argv) != 6 or sys.argv[1] != "run":
                raise HealthError("Invalid etcd verifier invocation")
            print(run_client(*sys.argv[2:]), end="")
            return 0
        payload = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(payload) > 1024 * 1024:
            raise HealthError("Etcd evidence exceeds size limit")
        data = json.loads(payload)
        verify(data)
    except (HealthError, ValueError, TypeError) as exc:
        print(f"etcd health: {exc}", file=sys.stderr)
        return 2
    print(
        "etcd membership verified"
        if data["phase"] == "membership"
        else "etcd membership and endpoint health verified"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
