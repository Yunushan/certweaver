"""Exercise transaction guards without running system package managers."""

import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux host helper required")


@pytest.fixture
def install_helper(monkeypatch):
    directory = project_root() / "roles/kubeadm_bootstrap/files"
    monkeypatch.syspath_prepend(str(directory))
    spec = importlib.util.spec_from_file_location(
        "install_packages", directory / "install-packages.py"
    )
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


@pytest.mark.parametrize(
    ("rpm", "scenario"),
    [
        (False, "fresh"),
        (True, "fresh"),
        (False, "rerun"),
        (True, "rerun"),
        (False, "tampered"),
        (False, "wrong-binary"),
        (False, "unreviewed-apt"),
        (False, "apt-removes"),
        (False, "wrong-package"),
        (True, "wrong-package"),
        (True, "unsigned-rpm"),
        (True, "existing-cluster"),
        (True, "native-mismatch"),
        (False, "unmanaged-binary"),
    ],
)
def test_exact_package_transaction(install_helper, monkeypatch, tmp_path, rpm, scenario):
    helper = install_helper
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700)
    etcd = tmp_path / "etcd"
    kube = tmp_path / "kubelet-state"
    if scenario == "existing-cluster":
        etcd.mkdir()
    kube.mkdir()
    kube.chmod(0o775)

    names = sorted(helper.PACKAGES)
    arch = "x86_64" if rpm else "amd64"
    version = "1.36.5-1.1"
    packages = {}
    for name in names:
        package = staging / f"{name}.{'rpm' if rpm else 'deb'}"
        payload = f"fixture:{name}".encode()
        package.write_bytes(payload)
        packages[name] = {"sha256": hashlib.sha256(payload).hexdigest(), "version": version}
    if scenario == "tampered":
        next(staging.glob("kubeadm.*")).write_bytes(b"replaced")
    paths = {}
    digests = {}
    for name in helper.BINARIES:
        path = tmp_path / name
        if scenario == "rerun" or (scenario == "unmanaged-binary" and name == "kubelet"):
            path.write_bytes(b"synthetic executable")
            path.chmod(0o755)
        paths[name] = str(path)
        digests[name] = hashlib.sha256(b"synthetic executable").hexdigest()
    if scenario == "wrong-binary":
        digests["kubelet"] = "0" * 64
    monkeypatch.setattr(helper, "BINARIES", paths)
    manifest = {
        "os": "rocky-10" if rpm else "ubuntu-26.04",
        "packageArchitecture": arch,
        "packages": packages,
        "binarySHA256": digests,
    }
    installed = dict.fromkeys(names, version) if scenario == "rerun" else {}
    if scenario == "wrong-package":
        installed["kubelet"] = "1.35.0-1.1"
    actions = []

    def fake_run(program, *args, allow_missing=False):
        command = Path(program).name
        if allow_missing:
            name = args[-1]
            if name not in installed:
                return None
            identity = f"{name} {'0:' if rpm else ''}{installed[name]} {arch}"
            return identity if rpm else identity + "\ninstall ok installed"
        if command == "dpkg-deb" or command == "rpm" and "-qp" in args:
            name = Path(args[-1]).stem
            native_arch = "i386" if scenario == "native-mismatch" else arch
            return f"{name} {'0:' if rpm else ''}{version} {native_arch}"
        if command == "apt-get":
            actions.append("simulate")
            approved = [f"Inst {name} ({version} local-deb [{arch}])" for name in names]
            if scenario == "unreviewed-apt":
                approved.append("Inst extra (2 local [amd64])")
            if scenario == "apt-removes":
                approved.append("Remv existing [1.0]")
            return "\n".join(approved)
        if command == "dpkg" and args == ("--audit",):
            return ""
        if command == "rpmkeys":
            actions.append("signature")
            suffix = "digests OK" if scenario == "unsigned-rpm" else "digests signatures OK"
            return "\n".join(f"{path}: {suffix}" for path in args[1:])
        if command == "rpm" and "--test" in args:
            actions.append("simulate")
            return ""
        if command in {"rpm", "dpkg"} and "--install" in args:
            actions.append("install")
            installed.update(
                {Path(path).stem: version for path in args[args.index("--install") + 1 :]}
            )
            for path in paths.values():
                Path(path).write_bytes(b"synthetic executable")
                Path(path).chmod(0o755)
            return ""
        pytest.fail(f"Unexpected local package command {command} {args}")

    monkeypatch.setattr(helper, "_run", fake_run)
    settings = {
        "runtime_dir": str(tmp_path),
        "state_paths": (str(etcd),),
        "package_directories": (str(kube),),
    }
    if scenario in {"fresh", "rerun"}:
        assert helper.install(manifest, staging, **settings)
        wanted = (["signature"] if rpm else []) + ["simulate", "install"]
        assert actions == (wanted if scenario == "fresh" else [])
        assert kube.stat().st_mode & 0o777 == 0o755
        assert not helper.install(manifest, staging, **settings)
    else:
        with pytest.raises(helper.BootstrapError):
            helper.install(manifest, staging, **settings)
        assert ("install" in actions) == (scenario == "wrong-binary")
        assert kube.stat().st_mode & 0o777 == 0o775
