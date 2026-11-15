#!/usr/bin/env python3
"""Prepare an explicitly pinned containerd runtime on a fresh kubeadm host."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from bootstrap import (
    PACKAGE_DIRECTORIES,
    STATE_PATHS,
    BootstrapError,
    _empty_package_directory,
    _host_lock,
    _require_absent_cluster_state,
)

BIN_NAMES = ("containerd", "containerd-shim-runc-v2", "runc")
BIN = Path("/usr/local/bin")
CONFIG = Path("/etc/containerd/config.toml")
RECEIPT = CONFIG.parent / "certweaver-kubeadm-runtime.json"
UNIT = Path("/etc/systemd/system/containerd.service")
DATA = Path("/var/lib/containerd")
SOCKET = Path("/run/containerd/containerd.sock")
RUNTIME_PLUGIN = "io.containerd.cri.v1.runtime"
IMAGE_PLUGIN = "io.containerd.cri.v1.images"
GRPC_PLUGIN = "io.containerd.grpc.v1.cri"
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENVIRONMENT = {"PATH": SYSTEM_PATH, "LC_ALL": "C"}
MAX_BINARY = 128 * 1024 * 1024
ELF_MACHINE = {"x86_64": b"\x3e\x00", "aarch64": b"\xb7\x00"}
SERVICE = b"""[Unit]
Description=CertWeaver kubeadm container runtime
After=network.target

[Service]
Type=notify
ExecStart=/usr/local/bin/containerd --config /etc/containerd/config.toml
Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Delegate=yes
KillMode=process
Restart=on-failure
RestartSec=5s
TasksMax=infinity
UMask=0027

[Install]
WantedBy=multi-user.target
"""


class RuntimePreparationError(Exception):
    pass


def configuration(pins, platform):
    if not isinstance(pins, dict) or set(pins) != {
        "containerdVersion", "runcVersion", "binarySHA256", "sandboxImage"
    }:
        raise RuntimePreparationError("Invalid runtime pin record")
    hashes = pins["binarySHA256"]
    if (
        not isinstance(hashes, dict)
        or set(hashes) != set(BIN_NAMES)
        or any(
            not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
            for digest in hashes.values()
        )
    ):
        raise RuntimePreparationError("A SHA-256 pin is required for each of the three executables")
    release = r"(0|[1-9][0-9]{0,2})"
    containerd = re.fullmatch(rf"2\.{release}\.{release}", str(pins["containerdVersion"]))
    if (
        not isinstance(pins["containerdVersion"], str)
        or containerd is None
        or int(containerd[1]) < 4
        or not isinstance(pins["runcVersion"], str)
        or not re.fullmatch(rf"1\.{release}\.{release}", pins["runcVersion"])
    ):
        raise RuntimePreparationError("Require exact containerd 2.4+ (2.x) and runc 1.x versions")
    sandbox = pins["sandboxImage"]
    registry = r"(?:[a-z0-9]+(?:[.-][a-z0-9]+)*\.[a-z0-9]+(?::[0-9]{1,5})?"
    registry += r"|[a-z0-9]+(?:[.-][a-z0-9]+)*:[0-9]{1,5})"
    image = (
        registry + r"(?:/[a-z0-9][a-z0-9._-]*)+"
        r"(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?@sha256:[a-f0-9]{64}"
    )
    if not isinstance(sandbox, str) or len(sandbox) > 512 or not re.fullmatch(image, sandbox):
        raise RuntimePreparationError("Require a fully qualified digest-pinned sandbox image")
    if platform not in {"rocky-10", "ubuntu-26.04"}:
        raise RuntimePreparationError("Unsupported runtime operating system")
    selinux = str(platform == "rocky-10").lower()
    return f"""version = 4
root = "{DATA}"
state = "{SOCKET.parent}"
disabled_plugins = []
required_plugins = ["{RUNTIME_PLUGIN}", "{IMAGE_PLUGIN}", "{GRPC_PLUGIN}"]

[grpc]
  address = "{SOCKET}"
  uid = 0
  gid = 0

[plugins."{IMAGE_PLUGIN}".pinned_images]
  sandbox = "{sandbox}"

[plugins."{RUNTIME_PLUGIN}"]
  enable_selinux = {selinux}
  disable_apparmor = false

[plugins."{RUNTIME_PLUGIN}".cni]
  bin_dirs = ["/opt/cni/bin"]
  conf_dir = "/etc/cni/net.d"

[plugins."{RUNTIME_PLUGIN}".containerd]
  default_runtime_name = "runc"

[plugins."{RUNTIME_PLUGIN}".containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
  runtime_path = "{BIN}/containerd-shim-runc-v2"

[plugins."{RUNTIME_PLUGIN}".containerd.runtimes.runc.options]
  BinaryName = "{BIN}/runc"
  SystemdCgroup = true

[plugins."{GRPC_PLUGIN}"]
  disable_tcp_service = true
  stream_server_address = "127.0.0.1"
""".encode("ascii")


def read_regular(path, limit, *, mode=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size <= limit
            or (mode is not None and (
                (info.st_uid, info.st_gid) != (0, 0)
                or stat.S_IMODE(info.st_mode) != mode
                or info.st_nlink != 1
            ))
        ):
            raise RuntimePreparationError(f"Unsafe runtime input or managed file: {path.name}")
        raw = source.read(limit + 1)
        if len(raw) != info.st_size:
            raise RuntimePreparationError(f"Runtime file changed while it was read: {path.name}")
        return raw


def review(stage, pins, platform, architecture, *, host=False):
    config = configuration(pins, platform)
    if architecture not in ELF_MACHINE or (host and os.uname().machine != architecture):
        raise RuntimePreparationError("Runtime bundle does not match the approved architecture")
    if not stage.is_absolute() or stage.resolve(strict=True) != stage or not stage.is_dir():
        raise RuntimePreparationError("Runtime bundle must be an absolute canonical directory")
    if host:
        safe_directory(stage, mode=0o700)
    binaries = {
        name: read_regular(stage / name, MAX_BINARY, mode=0o700 if host else None)
        for name in BIN_NAMES
    }
    for name, data in binaries.items():
        if hashlib.sha256(data).hexdigest() != pins["binarySHA256"][name]:
            raise RuntimePreparationError(f"Runtime executable checksum mismatch: {name}")
        if data[:7] != b"\x7fELF\x02\x01\x01" or data[18:20] != ELF_MACHINE[architecture]:
            raise RuntimePreparationError(f"Wrong ELF architecture for runtime executable: {name}")
    return config, binaries


def command(argv, *, allowed=(0,), timeout=20):
    output = subprocess.run(
        argv, check=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env=ENVIRONMENT, timeout=timeout, text=True,
    )
    if output.returncode not in allowed or len(output.stdout) > 128 * 1024:
        raise RuntimePreparationError(f"Runtime preparation command failed: {Path(argv[0]).name}")
    return output.stdout


def write_private(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as target:
        os.fchmod(target.fileno(), mode)
        target.write(raw)
        target.flush()
        os.fsync(target.fileno())


def verify_executables(config, binaries, pins):
    with tempfile.TemporaryDirectory(prefix=".certweaver-runtime-verify-", dir=BIN) as directory:
        app = Path(directory)
        for name, binary in binaries.items():
            write_private(app / name, binary, 0o700)
        containerd = command([app / "containerd", "--version"])
        shim = command([app / "containerd-shim-runc-v2", "--version"])
        runc = command([app / "runc", "--version"])
        expect = f"v{pins['containerdVersion']}"
        daemon_match = re.fullmatch(
            r"containerd\s+github\.com/containerd/containerd/v2\s+(\S+)\s+(\S+)", containerd.strip()
        )
        shim_version = re.search(r"(?m)^\s*Version:\s+(\S+)$", shim)
        shim_revision = re.search(r"(?m)^\s*Revision:\s+(\S+)$", shim)
        if (
            daemon_match is None or daemon_match[1] != expect
            or shim_version is None or shim_version[1] != expect
            or shim_revision is None or shim_revision[1] != daemon_match[2]
            or runc.partition("\n")[0] != f"runc version {pins['runcVersion']}"
        ):
            raise RuntimePreparationError("Runtime versions or containerd/shim revisions differ")
        path = app / "config.toml"
        write_private(path, config, 0o600)
        actual = tomllib.loads(command([app / "containerd", "--config", path, "config", "dump"]))
        approved = tomllib.loads(config.decode("ascii"))
        # Upstream merges this default import path even when TOML supplies an empty list.
        # inspect_installation refuses the conf.d directory (and every other foreign entry).
        approved["imports"] = ["/etc/containerd/conf.d/*.toml"]
        # The dump omits the gRPC ownership fields when they are zero.
        actual["grpc"] = {"uid": 0, "gid": 0, **actual.get("grpc", {})}
        verify_effective_config(actual, approved)


def verify_effective_config(actual, approved):
    if not isinstance(actual, dict):
        raise RuntimePreparationError("Invalid effective containerd configuration section")
    for key, value in approved.items():
        if isinstance(value, dict):
            verify_effective_config(actual.get(key, {}), value)
        elif actual.get(key) != value:
            raise RuntimePreparationError(f"Effective containerd configuration differs at {key}")


def safe_directory(path, *, mode=None):
    for component in (*reversed(path.parents), path):
        info = component.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or (info.st_uid, info.st_gid) != (0, 0)
            or (info.st_mode & 0o022 and component != Path("/var/tmp"))
            or (component == Path("/var/tmp") and stat.S_IMODE(info.st_mode) != 0o1777)
            or (component == path and mode is not None and stat.S_IMODE(info.st_mode) != mode)
        ):
            raise RuntimePreparationError(f"Unsafe runtime directory: {component}")


def publish(path, raw, mode):
    """Atomically add one complete file without replacing any existing entry."""
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".certweaver-runtime-")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), mode)
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path, follow_symlinks=False)
    finally:
        temporary.unlink()
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def systemctl(*args, allowed=(0,), timeout=20):
    return command(["/usr/bin/systemctl", *args], allowed=allowed, timeout=timeout)


def service_state():
    output = systemctl(
        "show", "containerd.service",
        "--property=LoadState,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload,UnitFileState,MainPID",
        allowed=(0, 1, 4),
    )
    state = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if (
        state.get("LoadState") not in {"loaded", "not-found"}
        or state.get("ActiveState") not in {"active", "inactive", "failed"}
        or state.get("DropInPaths") != ""
    ):
        raise RuntimePreparationError("Containerd systemd unit is masked, overridden or ambiguous")
    return state


def check_host_requirements(platform):
    if (
        command(["/usr/bin/stat", "-f", "-c", "%T", "/sys/fs/cgroup"]).strip() != "cgroup2fs"
        or Path("/proc/sys/net/ipv4/ip_forward").read_text(encoding="ascii").strip() != "1"
    ):
        raise RuntimePreparationError("Containerd requires cgroup v2 and IPv4 forwarding")
    if platform == "rocky-10":
        if command(["/usr/sbin/getenforce"]).strip() != "Enforcing":
            raise RuntimePreparationError("Rocky Linux requires enforcing SELinux")
    elif Path("/sys/module/apparmor/parameters/enabled").read_bytes().strip() != b"Y":
        raise RuntimePreparationError("Ubuntu requires enabled AppArmor")


def selinux_labels(paths):
    labels = {
        path: command(["/usr/sbin/matchpathcon", "-n", path]).strip()
        for path in paths
    }
    for path in (BIN / name for name in BIN_NAMES):
        if labels[path].split(":")[2:3] != ["container_runtime_exec_t"]:
            raise RuntimePreparationError("Container SELinux policy is missing the runtime labels")
    return labels


def verify_labels(labels, *, repair):
    if repair:
        command(["/usr/sbin/restorecon", "-F", *labels])
    for path, expected in labels.items():
        actual = os.getxattr(path, "security.selinux").rstrip(b"\0").decode("ascii")
        if actual != expected:
            raise RuntimePreparationError(f"Unexpected SELinux label: {path.name}")


def inspect_installation(files, marker):
    safe_directory(BIN)
    safe_directory(CONFIG.parent.parent)
    safe_directory(UNIT.parent)
    if os.path.lexists(CONFIG.parent):
        safe_directory(CONFIG.parent)
        allowed = {CONFIG.name, RECEIPT.name}
        if any(entry.name not in allowed for entry in CONFIG.parent.iterdir()):
            raise RuntimePreparationError("Existing unmanaged containerd configuration entries")
    owned = os.path.lexists(RECEIPT)
    if owned and read_regular(RECEIPT, 4096, mode=0o600) != marker:
        raise RuntimePreparationError("Runtime preparation record differs from the reviewed input")
    missing = []
    for path, (raw, mode) in files.items():
        if not os.path.lexists(path):
            missing.append(path)
        elif not owned or read_regular(path, MAX_BINARY, mode=mode) != raw:
            raise RuntimePreparationError(f"Unmanaged or modified runtime file: {path.name}")
    state = service_state()
    loaded = state["LoadState"] == "loaded"
    if loaded and (
        not owned or UNIT in missing or state.get("FragmentPath") != str(UNIT)
    ):
        raise RuntimePreparationError("A different containerd service is already installed")
    if (not owned or missing) and any(os.path.lexists(path) for path in (DATA, SOCKET.parent)):
        raise RuntimePreparationError("Existing containerd state; refusing runtime installation")
    if os.path.lexists(DATA):
        safe_directory(DATA)
    if os.path.lexists(SOCKET.parent):
        safe_directory(SOCKET.parent)
    if state["ActiveState"] != "active" and os.path.lexists(SOCKET):
        raise RuntimePreparationError("The CRI socket exists outside the expected active service")
    if state["ActiveState"] == "active" and (
        missing or state.get("NeedDaemonReload") != "no" or not loaded
    ):
        raise RuntimePreparationError("Running containerd cannot be changed by host preparation")
    return owned, missing, state


def verify_running_service(state):
    pid = state.get("MainPID", "")
    if (
        state["ActiveState"] != "active"
        or state.get("FragmentPath") != str(UNIT)
        or state.get("NeedDaemonReload") != "no"
        or not re.fullmatch(r"[1-9][0-9]{0,9}", pid)
    ):
        raise RuntimePreparationError("The expected containerd service is not running")
    proc = Path("/proc") / pid
    expected = [str(BIN / "containerd"), "--config", str(CONFIG)]
    if (
        not (proc / "exe").samefile(BIN / "containerd")
        or (proc / "cmdline").read_bytes() != b"\0".join(os.fsencode(a) for a in expected) + b"\0"
    ):
        raise RuntimePreparationError("Running containerd differs from the approved unit")


def install(stage, pins, platform, architecture, *, runtime_dir="/run"):
    if os.geteuid() != 0 or os.getegid() != 0:
        raise RuntimePreparationError("Runtime preparation requires root")
    with _host_lock(runtime_dir):
        _require_absent_cluster_state(STATE_PATHS)
        for path in PACKAGE_DIRECTORIES:
            with _empty_package_directory(path):
                pass
        check_host_requirements(platform)
        config, binaries = review(stage, pins, platform, architecture, host=True)
        files = {
            **{BIN / name: (raw, 0o755) for name, raw in binaries.items()},
            CONFIG: (config, 0o600),
            UNIT: (SERVICE, 0o644),
        }
        identities = {
            str(path): hashlib.sha256(raw).hexdigest() for path, (raw, _) in files.items()
        }
        marker = json.dumps(identities, sort_keys=True).encode("ascii") + b"\n"
        owned, missing, state = inspect_installation(files, marker)
        verify_executables(config, binaries, pins)
        labels = selinux_labels([CONFIG.parent, RECEIPT, *files]) if platform == "rocky-10" else {}
        running = state["ActiveState"] == "active"
        enabled = state.get("UnitFileState") == "enabled"
        if not owned:
            CONFIG.parent.mkdir(mode=0o755, exist_ok=True)
            publish(RECEIPT, marker, 0o600)
        for path in missing:
            publish(path, *files[path])
        if labels:
            verify_labels(labels, repair=not running)
        if not running:
            systemctl("daemon-reload")
            state = service_state()
            if state.get("FragmentPath") != str(UNIT) or state.get("NeedDaemonReload") != "no":
                raise RuntimePreparationError("Systemd did not load the approved containerd unit")
            systemctl("start", "containerd.service", timeout=100)
        verify_running_service(service_state())
        if not enabled:
            systemctl("enable", "containerd.service")
        state = service_state()
        if state.get("UnitFileState") != "enabled":
            raise RuntimePreparationError("Approved containerd service did not become enabled")
        return bool(missing or not running or not enabled)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["review", "install"])
    parser.add_argument("stage", type=Path)
    parser.add_argument("platform", choices=["rocky-10", "ubuntu-26.04"])
    parser.add_argument("architecture", choices=sorted(ELF_MACHINE))
    args = parser.parse_args()
    try:
        pins = json.load(sys.stdin)
        if args.operation == "review":
            review(args.stage, pins, args.platform, args.architecture)
            print("Kubernetes runtime bundle verified")
        else:
            changed = install(args.stage, pins, args.platform, args.architecture)
            print("Kubernetes runtime prepared" if changed else "Runtime already prepared")
    except (
        BootstrapError, OSError, ValueError, RuntimePreparationError, subprocess.TimeoutExpired
    ) as exc:
        print(f"Runtime preparation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
