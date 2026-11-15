#!/usr/bin/env python3
"""Run one kubeadm bootstrap with private inputs and fail-closed host checks."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

STATE_PATHS = ("/var/lib/etcd",)
PACKAGE_DIRECTORIES = (
    "/etc/kubernetes",
    "/etc/kubernetes/manifests",
    "/etc/cni/net.d",
    "/var/lib/kubelet",
)
PACKAGE_MARKERS = {
    "/etc/kubernetes/manifests": ".kubelet-keep",
    "/etc/cni/net.d": ".kubernetes-cni-keep",
    "/var/lib/kubelet": ".kubelet-keep",
}


class BootstrapError(Exception):
    pass


def _check_directory_entries(path: str, directory: int) -> None:
    with os.scandir(directory) as entries:
        for entry in entries:
            if (
                path == "/etc/kubernetes"
                and entry.name == "manifests"
                and entry.is_dir(follow_symlinks=False)
            ):
                continue
            if entry.name == PACKAGE_MARKERS.get(path):
                info = entry.stat(follow_symlinks=False)
                if (
                    stat.S_ISREG(info.st_mode)
                    and info.st_size == 0
                    and info.st_nlink == 1
                    and info.st_uid == os.geteuid()
                    and info.st_gid == os.getegid()
                    and stat.S_IMODE(info.st_mode) == 0o644
                ):
                    continue
            raise BootstrapError("Existing Kubernetes or CNI configuration; refusing kubeadm")


@contextmanager
def _empty_package_directory(path: str, *, prepare: bool = False):
    if os.path.realpath(path) != path:
        raise BootstrapError("A precreated kubeadm configuration path is not canonical")
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        yield None
        return
    try:
        details = os.fstat(directory)
        if (
            details.st_uid != os.geteuid()
            or details.st_gid != os.getegid()
            or stat.S_IMODE(details.st_mode)
            not in ((0o700, 0o750, 0o755, 0o775) if prepare else (0o700, 0o750, 0o755))
        ):
            raise BootstrapError("A precreated kubeadm configuration directory is unsafe")
        _check_directory_entries(path, directory)
        yield (directory, details)
    finally:
        os.close(directory)


@contextmanager
def _host_lock(runtime_dir: str):
    lock_path = os.path.join(runtime_dir, "certweaver-kubeadm-bootstrap.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "r+") as lock:
        details = os.fstat(lock.fileno())
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != os.geteuid()
            or details.st_mode & 0o077
            or details.st_nlink != 1
        ):
            raise BootstrapError("Bootstrap lock ownership or permissions are unsafe")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise BootstrapError("Another kubeadm bootstrap or preparation is running") from exc
        yield


def _require_absent_cluster_state(state_paths: tuple[str, ...]) -> None:
    if any(os.path.lexists(path) for path in state_paths):
        raise BootstrapError("Existing or ambiguous cluster state; refusing kubeadm")


def prepare_package_directories(
    *,
    runtime_dir: str = "/run",
    state_paths: tuple[str, ...] = STATE_PATHS,
    package_directories: tuple[str, ...] = PACKAGE_DIRECTORIES,
) -> bool:
    """Restrict group write on empty root-owned directories created by kubelet packages."""
    try:
        with _host_lock(runtime_dir):
            _require_absent_cluster_state(state_paths)
            return _protect_package_directories(package_directories)
    except OSError as exc:
        raise BootstrapError("Could not safely prepare kubeadm package directories") from exc


def _protect_package_directories(package_directories: tuple[str, ...], *, inspect_only=False):
    with ExitStack() as stack:
        opened = [
            (path, stack.enter_context(_empty_package_directory(path, prepare=True)))
            for path in package_directories
        ]
        targets = [(path, file) for path, file in opened if file is not None]
        for path, (_, original) in targets:
            current = os.stat(path, follow_symlinks=False)
            if not os.path.samestat(original, current):
                raise BootstrapError("Kubeadm configuration directory changed during preparation")
        changed = False
        for path, (directory, original) in targets:
            if not inspect_only and stat.S_IMODE(original.st_mode) == 0o775:
                os.fchmod(directory, 0o755)
                _check_directory_entries(path, directory)
                changed = True
        return changed


def _run_pinned(executable: str, digest: str, arguments: list[str], *, capture: bool = False):
    """Hash and execute the same opened inode to prevent path replacement races."""
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        binary = os.open(executable, flags)
        with os.fdopen(binary, "rb") as stream:
            details = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(details.st_mode)
                or details.st_uid != os.geteuid()
                or details.st_mode & 0o022
                or not details.st_mode & 0o100
                or details.st_nlink != 1
            ):
                raise BootstrapError("kubeadm binary ownership or permissions are unsafe")
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise BootstrapError("kubeadm binary checksum mismatch")
            return subprocess.run(
                [f"/proc/self/fd/{stream.fileno()}", *arguments],
                pass_fds=(stream.fileno(),),
                stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
                check=False,
            )
    except OSError as exc:
        raise BootstrapError("Cannot inspect or execute kubeadm binary") from exc


def _run_operation(
    config: bytes,
    executable: str,
    digest: str,
    version: str,
    upload_certs: bool,
    *,
    operation: str,
    runtime_dir: str = "/run",
    state_paths: tuple[str, ...] = STATE_PATHS,
    package_directories: tuple[str, ...] = PACKAGE_DIRECTORIES,
) -> None:
    if not config or len(config) > 1024 * 1024:
        raise BootstrapError("Invalid bootstrap configuration size")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise BootstrapError("Invalid kubeadm SHA-256")
    if not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", version):
        raise BootstrapError("Invalid kubeadm version")
    if not os.path.isabs(executable):
        raise BootstrapError("kubeadm executable path must be absolute")
    try:
        with _host_lock(runtime_dir):
            _require_absent_cluster_state(state_paths)
            for package_directory in package_directories:
                with _empty_package_directory(package_directory):
                    pass
            observed = _run_pinned(executable, digest, ["version", "-o", "short"], capture=True)
            if observed.returncode != 0 or observed.stdout.strip() != version:
                raise BootstrapError(
                    "Installed kubeadm version does not match the approved version"
                )
            with tempfile.TemporaryDirectory(prefix="certweaver-kubeadm-", dir=runtime_dir) as temp:
                config_path = Path(temp) / "configuration.yaml"
                fd = os.open(config_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "wb") as output:
                    output.write(config)
                operation_args = [operation, "--config", str(config_path)]
                if operation == "init" and upload_certs:
                    operation_args.append("--upload-certs")
                for arguments in (
                    ["config", "validate", "--config", str(config_path)],
                    operation_args,
                ):
                    result = _run_pinned(executable, digest, arguments)
                    if result.returncode:
                        raise BootstrapError(
                            f"kubeadm {arguments[0]} failed; inspect host securely"
                        )
    except OSError as exc:
        raise BootstrapError("Could not safely execute kubeadm bootstrap") from exc


def bootstrap(
    config: bytes,
    executable: str,
    digest: str,
    version: str,
    upload_certs: bool,
    *,
    runtime_dir: str = "/run",
    state_paths: tuple[str, ...] = STATE_PATHS,
    package_directories: tuple[str, ...] = PACKAGE_DIRECTORIES,
) -> None:
    _run_operation(
        config,
        executable,
        digest,
        version,
        upload_certs,
        operation="init",
        runtime_dir=runtime_dir,
        state_paths=state_paths,
        package_directories=package_directories,
    )


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BootstrapError("Duplicate JSON key in join input")
        result[key] = value
    return result


def join(
    envelope: bytes,
    executable: str,
    digest: str,
    version: str,
    *,
    runtime_dir: str = "/run",
    state_paths: tuple[str, ...] = STATE_PATHS,
    package_directories: tuple[str, ...] = PACKAGE_DIRECTORIES,
) -> None:
    """Require the separately approved node, endpoint and CA pin before joining."""
    if not envelope or len(envelope) > 1024 * 1024:
        raise BootstrapError("Invalid join input size")
    try:
        data = json.loads(envelope, object_pairs_hook=_unique_pairs)
        config = data["configuration"]
        discovery = config["discovery"]
        token = discovery["bootstrapToken"]
        registration = config["nodeRegistration"]
        expected_node = data["expectedNode"]
        expected_address = data["expectedAddress"]
        expected_cri_socket = data["expectedCRISocket"]
        expected_endpoint = data["expectedEndpoint"]
        expected_pin = data["expectedCAPin"]
        expected_role = data["expectedRole"]
        schedule_control_plane = data.get("allowControlPlaneWorkloads", False)
        preloaded_images = data.get("preloadedImages", False)
    except (ValueError, KeyError, TypeError) as exc:
        raise BootstrapError("Invalid join input structure") from exc
    expected_registration = {
        "name": expected_node,
        "criSocket": expected_cri_socket,
        "kubeletExtraArgs": [{"name": "node-ip", "value": expected_address}],
    }
    if schedule_control_plane is True:
        expected_registration["taints"] = []
    if preloaded_images is True:
        expected_registration["imagePullPolicy"] = "Never"
    if (
        not isinstance(config, dict)
        or config.get("apiVersion") != "kubeadm.k8s.io/v1beta4"
        or config.get("kind") != "JoinConfiguration"
        or not isinstance(discovery, dict)
        or set(discovery) != {"bootstrapToken"}
        or not isinstance(token, dict)
        or token.get("unsafeSkipCAVerification", False) is not False
        or not isinstance(expected_node, str)
        or not expected_node
        or not isinstance(expected_address, str)
        or not expected_address
        or not isinstance(expected_cri_socket, str)
        or not expected_cri_socket.startswith("unix:///")
        or type(schedule_control_plane) is not bool
        or type(preloaded_images) is not bool
        or (schedule_control_plane and expected_role != "control-plane")
        or registration != expected_registration
        or not isinstance(expected_endpoint, str)
        or not expected_endpoint
        or token.get("apiServerEndpoint") != expected_endpoint
        or not isinstance(expected_pin, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_pin)
        or token.get("caCertHashes") != [expected_pin]
        or not isinstance(token.get("token"), str)
        or not re.fullmatch(r"[a-z0-9]{6}\.[a-z0-9]{16}", token["token"])
        or expected_role not in ("worker", "control-plane")
        or set(config) != {
            "apiVersion", "kind", "discovery", "nodeRegistration",
            *({"controlPlane"} if expected_role == "control-plane" else ()),
        }
    ):
        raise BootstrapError("Join discovery or node identity does not match approved inputs")
    if expected_role == "control-plane":
        control = config.get("controlPlane")
        if not isinstance(control, dict) or not isinstance(control.get("certificateKey"), str):
            raise BootstrapError("Control-plane join requires an approved certificate key")
        if not re.fullmatch(r"[0-9a-f]{64}", control["certificateKey"]):
            raise BootstrapError("Invalid control-plane certificate key")
        api = control.get("localAPIEndpoint")
        if (
            not isinstance(api, dict)
            or api.get("advertiseAddress") != expected_address
            or api.get("bindPort") != 6443
        ):
            raise BootstrapError("Control-plane API address does not match the approved node")
    encoded = json.dumps(config, separators=(",", ":")).encode("utf-8")
    _run_operation(
        encoded,
        executable,
        digest,
        version,
        False,
        operation="join",
        runtime_dir=runtime_dir,
        state_paths=state_paths,
        package_directories=package_directories,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeadm")
    parser.add_argument("--sha256")
    parser.add_argument("--version")
    parser.add_argument("--upload-certs", choices=("yes", "no"))
    parser.add_argument("--operation", choices=("init", "join", "prepare-dirs"), default="init")
    args = parser.parse_args()
    bootstrap_inputs = (args.kubeadm, args.sha256, args.version, args.upload_certs)
    if args.operation == "prepare-dirs":
        if any(value is not None for value in bootstrap_inputs):
            parser.error("directory preparation takes no bootstrap arguments")
    elif not all(bootstrap_inputs):
        parser.error("init and join require --kubeadm, --sha256, --version and --upload-certs")
    if os.geteuid() != 0:
        print("Bootstrap requires root", file=sys.stderr)
        return 2
    try:
        if args.operation == "prepare-dirs":
            changed = prepare_package_directories()
            print(
                "Package directory permissions restricted"
                if changed
                else "Package directories already safe"
            )
            return 0
        contents = sys.stdin.buffer.read(1024 * 1024 + 1)
        if args.operation == "join":
            if args.upload_certs != "no":
                raise BootstrapError("Join cannot upload certificates")
            join(contents, args.kubeadm, args.sha256, args.version)
        else:
            bootstrap(contents, args.kubeadm, args.sha256, args.version, args.upload_certs == "yes")
    except BootstrapError as exc:
        print(f"kubeadm bootstrap: {exc}", file=sys.stderr)
        return 2
    print("kubeadm bootstrap completed; cluster readiness has not been established")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
