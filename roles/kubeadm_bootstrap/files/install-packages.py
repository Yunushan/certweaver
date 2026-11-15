#!/usr/bin/env python3
"""Install only the reviewed Kubernetes package files on a fresh node."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

from bootstrap import (
    PACKAGE_DIRECTORIES,
    STATE_PATHS,
    BootstrapError,
    _host_lock,
    _protect_package_directories,
    _require_absent_cluster_state,
)

BINARIES = {
    "kubeadm": "/usr/bin/kubeadm",
    "kubelet": "/usr/bin/kubelet",
    "kubectl": "/usr/bin/kubectl",
    "crictl": "/usr/bin/crictl",
}
PACKAGES = {"kubeadm", "kubelet", "kubectl", "cri-tools", "kubernetes-cni"}
ARCHES = {"ubuntu-26.04": {"amd64", "arm64"}, "rocky-10": {"x86_64", "aarch64"}}


def _run(*args, allow_missing=False):
    result = subprocess.run(
        args,
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/root"},
        stdin=subprocess.DEVNULL,
    )
    if (
        allow_missing
        and result.returncode == 1
        and ("is not installed" in result.stdout or "no packages found matching" in result.stderr)
    ):
        return None
    if result.returncode:
        raise BootstrapError(
            f"{Path(args[0]).name} failed during package verification or transaction"
        )
    return result.stdout.strip()


def _sha256(path, *, package=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        details = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != os.geteuid()
            or details.st_gid != os.getegid()
            or details.st_nlink != 1
            or details.st_mode & 0o022
            or (package and not 0 < details.st_size <= 512 * 1024 * 1024)
            or (not package and not details.st_mode & 0o100)
        ):
            raise BootstrapError(
                "Package file or installed executable has unsafe ownership or mode"
            )
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _validate(manifest):
    os_name = manifest["os"]
    arch = manifest["packageArchitecture"]
    packages = manifest["packages"]
    binaries = manifest["binarySHA256"]
    if (
        arch not in ARCHES.get(os_name, set())
        or set(packages) != PACKAGES
        or set(binaries) != set(BINARIES)
        or any(not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in binaries.values())
    ):
        raise BootstrapError("Package or binary identities are incomplete")
    for package in packages.values():
        if not re.fullmatch(
            r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~_-]{0,79}", package["version"]
        ) or not re.fullmatch(r"[0-9a-f]{64}", package["sha256"]):
            raise BootstrapError("Package identity is invalid")
    return os_name == "rocky-10", arch, packages, binaries


def _identity(text, *, rpm):
    name, version, arch = text.split()
    if rpm:
        version = version.removeprefix("0:")
    return name, version, arch


def _installed(name, *, rpm):
    if rpm:
        output = _run(
            "/usr/bin/rpm",
            "-q",
            "--queryformat",
            "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n",
            name,
            allow_missing=True,
        )
    else:
        output = _run(
            "/usr/bin/dpkg-query",
            "--show",
            "--showformat=${binary:Package} ${Version} ${Architecture}\n${Status}",
            name,
            allow_missing=True,
        )
        if output is not None:
            output, status = output.split("\n")
            if status not in {"install ok installed", "hold ok installed"}:
                raise BootstrapError("An existing Kubernetes package requires operator recovery")
    if output is None:
        return None
    return _identity(output, rpm=rpm)


def _archives(directory, packages, arch, *, rpm):
    files = {}
    for name, record in packages.items():
        path = directory / f"{name}.{'rpm' if rpm else 'deb'}"
        if _sha256(path, package=True) != record["sha256"]:
            raise BootstrapError(f"Staged archive changed for {name}")
        if rpm:
            info = _run(
                "/usr/bin/rpm",
                "-qp",
                "--queryformat",
                "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n",
                str(path),
            )
        else:
            info = _run(
                "/usr/bin/dpkg-deb",
                "--show",
                "--showformat=${Package} ${Version} ${Architecture}",
                str(path),
            )
        if _identity(info, rpm=rpm) != (name, record["version"], arch):
            raise BootstrapError(f"Native archive identity differs for {name}")
        files[name] = str(path)
    return files


def _ubuntu_install(files, pending):
    if _run("/usr/bin/dpkg", "--audit"):
        raise BootstrapError("The Debian package database requires operator recovery")
    simulation = _run(
        "/usr/bin/apt-get",
        "--simulate",
        "--no-download",
        "--no-remove",
        "--no-install-recommends",
        "-o",
        "Dir::Etc::sourcelist=/dev/null",
        "-o",
        "Dir::Etc::sourceparts=-",
        "install",
        *files,
    )
    unpack = []
    for line in simulation.splitlines():
        if line.startswith("Inst "):
            fields = line.split()
            if len(fields) < 3 or not fields[2].startswith("("):
                raise BootstrapError("The apt simulation would change an installed package")
            unpack.append(fields[1])
        elif line.startswith(("Remv ", "Purg ")):
            raise BootstrapError("The apt simulation would remove an installed package")
        elif line.startswith("Conf ") and line.split(maxsplit=2)[1] not in pending:
            raise BootstrapError("The apt simulation would configure an unreviewed package")
    if sorted(unpack) != sorted(pending):
        raise BootstrapError("The apt simulation differs from the approved missing package set")
    _run("/usr/bin/dpkg", "--refuse-downgrade", "--install", *files)


def _rocky_install(files):
    # Require package-class signatures under the host's configured RPM trust policy.
    checked = _run("/usr/bin/rpmkeys", "--checksig", *files)
    lines = checked.splitlines()
    if len(lines) != len(files) or any(
        line != f"{path}: digests signatures OK" for path, line in zip(files, lines, strict=True)
    ):
        raise BootstrapError("A reviewed RPM lacks a verified package signature")
    _run("/usr/bin/rpm", "--test", "--install", *files)
    _run("/usr/bin/rpm", "--install", *files)


def install(
    manifest,
    directory,
    *,
    runtime_dir="/run",
    state_paths=STATE_PATHS,
    package_directories=PACKAGE_DIRECTORIES,
):
    rpm, arch, packages, binaries = _validate(manifest)
    if not directory.is_absolute() or directory.resolve(strict=True) != directory:
        raise BootstrapError("Package staging directory must be an absolute canonical path")
    with _host_lock(runtime_dir):
        _require_absent_cluster_state(state_paths)
        _protect_package_directories(package_directories, inspect_only=True)
        details = directory.stat()
        if (
            not stat.S_ISDIR(details.st_mode)
            or details.st_uid != os.geteuid()
            or details.st_mode & 0o077
        ):
            raise BootstrapError("Package staging directory must be owned by root and private")
        files = _archives(directory, packages, arch, rpm=rpm)
        pending = []
        for name, record in packages.items():
            existing = _installed(name, rpm=rpm)
            if existing is None:
                pending.append(name)
            elif existing != (name, record["version"], arch):
                raise BootstrapError(
                    f"Installed package differs from the approved identity for {name}"
                )
        for executable, path in BINARIES.items():
            owner = "cri-tools" if executable == "crictl" else executable
            if owner in pending and os.path.lexists(path):
                raise BootstrapError(f"Refusing to replace an unmanaged executable: {executable}")
        if pending:
            missing = [files[name] for name in pending]
            if rpm:
                _rocky_install(missing)
            else:
                _ubuntu_install(missing, pending)
        for name, record in packages.items():
            if _installed(name, rpm=rpm) != (name, record["version"], arch):
                raise BootstrapError(
                    f"Transaction did not install the approved identity for {name}"
                )
        for name, path in BINARIES.items():
            if _sha256(path) != binaries[name]:
                raise BootstrapError(
                    f"Installed executable differs from the approved digest for {name}"
                )
        restricted = _protect_package_directories(package_directories)
        return bool(pending) or restricted


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        print("Package preparation requires root and a private staging path", file=sys.stderr)
        return 2
    try:
        manifest = sys.stdin.buffer.read(65537)
        if len(manifest) > 65536:
            raise BootstrapError("Package manifest exceeds the supported size")
        changed = install(json.loads(manifest), Path(sys.argv[1]))
    except BootstrapError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        print("Could not verify or install the approved Kubernetes packages", file=sys.stderr)
        return 2
    print("Kubernetes packages prepared" if changed else "Kubernetes packages already verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
