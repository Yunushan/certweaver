#!/usr/bin/env python3
"""Check CRI runtime readiness using a digest-pinned local crictl executable."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile


class ProbeError(Exception):
    pass


WORKER_IMAGES = ("pause", "coredns", "kube-proxy")
IMAGE_TAG = re.compile(r"[a-z0-9][a-z0-9._:/-]*:[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")


def _image_status(query, ref):
    status = json.loads(query(["inspecti", "--quiet", ref]))["status"]
    if (
        not isinstance(status, dict)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", status.get("id", ""))
        or any(not isinstance(status.get(field, []), list) for field in ("repoTags", "repoDigests"))
    ):
        raise ProbeError(f"Invalid local CRI image identity for {ref}")
    return status


def _verify_images(query, policy, listed, control_plane):
    if not isinstance(policy, dict) or set(policy) != {"repository", "digests"}:
        raise ProbeError("Invalid Kubernetes image policy")
    pins = policy["digests"]
    if (
        type(control_plane) is not bool or not isinstance(pins, dict)
        or not 1 <= len(pins) <= 16
        or len(listed) != len(pins) or set(listed) != set(pins)
    ):
        raise ProbeError("Approved Kubernetes image set differs from the pinned kubeadm image list")
    for tag, digest in pins.items():
        repository = tag.rsplit(":", 1)[0]
        if (
            not tag.startswith(policy["repository"] + "/")
            or not IMAGE_TAG.fullmatch(tag)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise ProbeError("Invalid Kubernetes image pin")
        if not control_plane and repository.rsplit("/", 1)[-1] not in WORKER_IMAGES:
            continue
        pin = f"{repository}@sha256:{digest}"
        tagged = _image_status(query, tag)
        if (
            tag not in tagged.get("repoTags", [])
            or pin not in tagged.get("repoDigests", [])
            or _image_status(query, pin)["id"] != tagged["id"]
        ):
            raise ProbeError(f"Local CRI tag does not resolve to its approved digest: {tag}")


def _list_images(kubeadm, digest, version, repository):
    if not (
        isinstance(kubeadm, str) and os.path.isabs(kubeadm)
        and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
        and isinstance(version, str) and re.fullmatch(r"v1\.[0-9]+\.[0-9]+", version)
        and isinstance(repository, str)
        and re.fullmatch(r"[a-z0-9][a-z0-9._:/-]{0,219}", repository)
    ):
        raise ProbeError("Invalid kubeadm image list inputs")
    fd = os.open(kubeadm, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as executable:
        _verify_executable(executable, digest)
        result = subprocess.run(
            [
                f"/proc/self/fd/{executable.fileno()}", "config", "images", "list",
                f"--kubernetes-version={version}", f"--image-repository={repository}",
            ],
            pass_fds=(executable.fileno(),), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            timeout=15, check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        )
    if result.returncode or len(result.stdout) > 16384:
        raise ProbeError("Cannot list images from the approved kubeadm binary")
    return result.stdout.splitlines()


def _verify_executable(executable, digest):
    info = os.fstat(executable.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022 or not info.st_mode & 0o100 or info.st_nlink != 1
            or hashlib.file_digest(executable, "sha256").hexdigest() != digest):
        raise ProbeError("Pinned executable identity or permissions are invalid")


def probe(binary, digest, endpoint, *, images=None):
    if (not isinstance(binary, str) or not binary.startswith("/")
            or ".." in binary.split("/") or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not re.fullmatch(r"unix:///[A-Za-z0-9_./-]+", endpoint)
            or ".." in endpoint.split("/")):
        raise ProbeError("Invalid approved CRI probe inputs")
    try:
        fd = os.open(binary, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as executable, tempfile.TemporaryFile() as config:
            _verify_executable(executable, digest)
            config.write(b"{}\n")
            config.flush()
            def query(command):
                config.seek(0)
                with tempfile.TemporaryFile() as output:
                    result = subprocess.run(
                        [f"/proc/self/fd/{executable.fileno()}",
                         f"--config=/proc/self/fd/{config.fileno()}",
                         f"--runtime-endpoint={endpoint}", f"--image-endpoint={endpoint}",
                         "--timeout=5s", *command],
                        pass_fds=(executable.fileno(), config.fileno()),
                        stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                        timeout=15, check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
                    )
                    if result.returncode or output.tell() > 1024 * 1024:
                        raise ProbeError(f"CRI {command[0]} failed or response is too large")
                    output.seek(0)
                    return output.read().decode("utf-8")

            data = json.loads(query(["info"]))
            configuration = query(["runtime-config"])
            if not re.fullmatch(r"cgroup driver:[ \t]+SYSTEMD[ \t]*\n?", configuration):
                raise ProbeError("CRI runtime does not report the required systemd cgroup driver")
            conditions = data["status"]["conditions"]
            if not isinstance(conditions, list):
                raise ProbeError("CRI status conditions are invalid")
            ready = [item for item in conditions if isinstance(item, dict)
                     and item.get("type") == "RuntimeReady"]
            if len(ready) != 1 or ready[0].get("status") is not True:
                raise ProbeError("CRI RuntimeReady is missing, ambiguous or false")
            if images is not None:
                policy = images["policy"]
                listed = _list_images(
                    images["kubeadm"], images["kubeadmSHA256"], images["version"],
                    policy["repository"],
                )
                _verify_images(query, policy, listed, images["controlPlane"])
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as exc:
        raise ProbeError("Cannot safely inspect the approved CRI runtime") from exc


def main():
    try:
        request = json.load(sys.stdin)
        probe(
            request["crictl"], request["sha256"], request["endpoint"], images=request.get("images")
        )
    except (ProbeError, ValueError, KeyError, TypeError) as exc:
        print(f"CRI preflight failed: {exc}", file=sys.stderr)
        return 1
    print("Approved CRI runtime reports RuntimeReady")
    return 0


if __name__ == "__main__":
    sys.exit(main())
