#!/usr/bin/env python3
"""Apply an approved digest-pinned CNI manifest to the pinned Kubernetes API."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


class ApplyError(Exception):
    pass


def apply(data, *, kubeconfig_path="/etc/kubernetes/admin.conf", helper_path=None):
    try:
        executable = data["kubectl"]
        binary_hash = data["kubectlSHA256"]
        manifest_hash = data["manifestSHA256"]
        server = data["server"]
        ca_hash = data["caCertificateSHA256"]
        crds = data.get("waitForCRDs", [])
        discoveries = data.get("waitForDiscovery", [])
        manifest = base64.b64decode(data["manifestBase64"], validate=True)
        if (
            not isinstance(executable, str)
            or not os.path.isabs(executable)
            or not isinstance(binary_hash, str)
            or not re.fullmatch(r"[0-9a-f]{64}", binary_hash)
            or not isinstance(manifest_hash, str)
            or not re.fullmatch(r"[0-9a-f]{64}", manifest_hash)
            or not isinstance(ca_hash, str)
            or not re.fullmatch(r"[0-9a-f]{64}", ca_hash)
            or not isinstance(server, str)
            or not server.startswith("https://")
            or not manifest
            or len(manifest) > 16 * 1024 * 1024
            or hashlib.sha256(manifest).hexdigest() != manifest_hash
            or not isinstance(crds, list)
            or len(crds) > 256
            or any(
                not isinstance(name, str)
                or len(name) > 253
                or not re.fullmatch(
                    r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*", name
                )
                or any(len(label) > 63 for label in name.split("."))
                for name in crds
            )
            or len(set(crds)) != len(crds)
            or not isinstance(discoveries, list)
            or len(discoveries) > 1024
        ):
            raise ApplyError("Invalid or unapproved CNI application inputs")
        discovered_names = set()
        seen_discoveries = set()
        for discovery in discoveries:
            if not isinstance(discovery, dict) or set(discovery) != {"groupVersion", "resource"}:
                raise ApplyError("Invalid CRD discovery input")
            group_version, resource = discovery["groupVersion"], discovery["resource"]
            if not isinstance(group_version, str) or not isinstance(resource, str):
                raise ApplyError("Invalid CRD discovery input")
            parts = group_version.split("/")
            if (
                len(parts) != 2
                or len(parts[0]) > 253
                or len(parts[1]) > 63
                or not re.fullmatch(
                    r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*",
                    parts[0],
                )
                or any(len(label) > 63 for label in parts[0].split("."))
                or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", parts[1])
                or len(resource) > 63
                or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", resource)
                or (group_version, resource) in seen_discoveries
            ):
                raise ApplyError("Invalid CRD discovery input")
            seen_discoveries.add((group_version, resource))
            discovered_names.add(f"{resource}.{parts[0]}")
        if discovered_names != set(crds):
            raise ApplyError("CRD discovery inputs do not match the reviewed CRD set")
        api = runpy.run_path(str(helper_path or Path(__file__).with_name("verify-api.py")))
        config_fd = os.open(kubeconfig_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(config_fd, "rb") as config:
            config_info = os.fstat(config.fileno())
            if (
                not stat.S_ISREG(config_info.st_mode)
                or config_info.st_uid != os.geteuid()
                or config_info.st_mode & 0o077
                or config_info.st_nlink != 1
            ):
                raise ApplyError("Kubeconfig ownership or permissions are unsafe")
            try:
                config_json = api["_run"](
                    executable,
                    binary_hash,
                    ["config", "view", "--minify", "--raw", "-o", "json"],
                    config.fileno(),
                )
                api["verify_client_config"](json.loads(config_json), server, ca_hash)
                if (
                    api["_run"](
                        executable,
                        binary_hash,
                        ["--request-timeout=10s", "get", "--raw=/readyz"],
                        config.fileno(),
                    ).strip()
                    != "ok"
                ):
                    raise ApplyError("Kubernetes API is not ready")
            except api["HealthError"]:
                raise ApplyError("Kubernetes API identity verification failed") from None
            binary_fd = os.open(executable, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            with (
                os.fdopen(binary_fd, "rb") as binary,
                tempfile.TemporaryDirectory(prefix="certweaver-cni-discovery-") as discovery_cache,
            ):
                binary_info = os.fstat(binary.fileno())
                if (
                    not stat.S_ISREG(binary_info.st_mode)
                    or binary_info.st_uid != os.geteuid()
                    or binary_info.st_mode & 0o022
                    or not binary_info.st_mode & 0o100
                    or binary_info.st_nlink != 1
                    or hashlib.file_digest(binary, "sha256").hexdigest() != binary_hash
                ):
                    raise ApplyError("kubectl identity or permissions are invalid")
                env = os.environ.copy()
                for key in (
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                    "KUBECONFIG",
                ):
                    env.pop(key, None)
                result = subprocess.run(
                    [
                        f"/proc/self/fd/{binary.fileno()}",
                        f"--kubeconfig=/proc/self/fd/{config.fileno()}",
                        f"--cache-dir={discovery_cache}",
                        "--request-timeout=60s",
                        "apply",
                        "--server-side",
                        "--field-manager=certweaver-cni",
                        "-f",
                        "-",
                    ],
                    pass_fds=(binary.fileno(), config.fileno()),
                    input=manifest,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    timeout=180,
                    env=env,
                )
                if result.returncode:
                    raise ApplyError(
                        "CNI apply failed; inspect the cluster through an approved channel"
                    )
                for name in crds:
                    result = subprocess.run(
                        [
                            f"/proc/self/fd/{binary.fileno()}",
                            f"--kubeconfig=/proc/self/fd/{config.fileno()}",
                            f"--cache-dir={discovery_cache}",
                            "--request-timeout=130s",
                            "wait",
                            "--for=condition=Established",
                            "--timeout=120s",
                            f"customresourcedefinition/{name}",
                        ],
                        pass_fds=(binary.fileno(), config.fileno()),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                        timeout=150,
                        env=env,
                    )
                    if result.returncode:
                        raise ApplyError(
                            "CNI CRD did not become Established; later stages were not applied"
                        )
                for discovery in discoveries:
                    found = False
                    for attempt in range(10):
                        try:
                            response = json.loads(
                                api["_run"](
                                    executable,
                                    binary_hash,
                                    [
                                        "--request-timeout=5s",
                                        "get",
                                        f"--raw=/apis/{discovery['groupVersion']}",
                                    ],
                                    config.fileno(),
                                )
                            )
                            found = (
                                isinstance(response, dict)
                                and response.get("apiVersion") == "v1"
                                and response.get("kind") == "APIResourceList"
                                and response.get("groupVersion") == discovery["groupVersion"]
                                and isinstance(response.get("resources"), list)
                                and any(
                                    isinstance(resource, dict)
                                    and resource.get("name") == discovery["resource"]
                                    for resource in response["resources"]
                                )
                            )
                        except (api["HealthError"], ValueError, TypeError):
                            found = False
                        if found:
                            break
                        if attempt < 9:
                            time.sleep(2)
                    if not found:
                        raise ApplyError(
                            "CNI CRD discovery is not ready; later stages were not applied"
                        )
    except (KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        raise ApplyError("Cannot safely apply the approved CNI manifest") from exc


def main():
    try:
        raw = sys.stdin.buffer.read(24 * 1024 * 1024 + 1)
        if len(raw) > 24 * 1024 * 1024:
            raise ApplyError("CNI input exceeds size limit")
        apply(json.loads(raw))
    except (ApplyError, ValueError, TypeError) as exc:
        print(f"CNI apply: {exc}", file=sys.stderr)
        return 2
    print("Approved CNI manifest submitted; networking readiness is not established")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
