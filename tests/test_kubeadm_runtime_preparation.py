"""Runtime preparation checks with no service or cluster deployment."""

import hashlib
import importlib.util
import os
import sys
import tomllib
from contextlib import nullcontext
from pathlib import Path

import pytest

FILES = Path(__file__).resolve().parents[1] / "roles/kubeadm_bootstrap/files"
SANDBOX_IMAGE = "registry.k8s.io/pause:3.10.2@sha256:" + "a" * 64
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux runtime preparation")


@pytest.fixture
def runtime(monkeypatch):
    monkeypatch.syspath_prepend(str(FILES))
    spec = importlib.util.spec_from_file_location("prepare_runtime", FILES / "prepare-runtime.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pins_for(stage, names):
    return {
        "containerdVersion": "2.4.2",
        "runcVersion": "1.5.2",
        "sandboxImage": SANDBOX_IMAGE,
        "binarySHA256": {name: hashlib.sha256((stage / name).read_bytes()).hexdigest()
                         for name in names},
    }


@pytest.fixture
def bundle(runtime, tmp_path):
    stage = tmp_path / "stage"
    stage.mkdir(mode=0o700)
    elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + b"\x3e\x00"
    for name in runtime.BIN_NAMES:
        path = stage / name
        path.write_bytes(elf + name.encode("ascii"))
        path.chmod(0o700)
    return stage, pins_for(stage, runtime.BIN_NAMES)


@pytest.mark.parametrize("platform,selinux", [("rocky-10", True), ("ubuntu-26.04", False)])
def test_review_produces_exact_security_settings(runtime, bundle, platform, selinux):
    stage, pins = bundle
    raw, binaries = runtime.review(stage, pins, platform, "x86_64")
    config = tomllib.loads(raw.decode("ascii"))
    plugin = config["plugins"][runtime.RUNTIME_PLUGIN]
    assert plugin["enable_selinux"] is selinux
    assert not plugin["disable_apparmor"]
    assert plugin["containerd"]["runtimes"]["runc"]["options"]["SystemdCgroup"]
    assert config["grpc"]["address"] == "/run/containerd/containerd.sock"
    assert config["grpc"]["uid"] == config["grpc"]["gid"] == 0
    assert config["plugins"][runtime.IMAGE_PLUGIN]["pinned_images"]["sandbox"] == SANDBOX_IMAGE
    assert config["plugins"][runtime.GRPC_PLUGIN]["disable_tcp_service"]
    assert len(binaries) == 3


@pytest.mark.parametrize("name,value", [
    ("containerdVersion", "2.3.5"), ("containerdVersion", "2.4.2-rc.1"),
    ("sandboxImage", "registry.k8s.io/pause:3.10.2"),
    ("sandboxImage", "quay/pause@sha256:" + "a" * 64),
    ("sandboxImage", SANDBOX_IMAGE + '\noption = "bad"'),
    ("runcVersion", 1.5), ("binarySHA256", {}),
])
def test_review_refuses_incomplete_or_unsafe_pins(runtime, bundle, name, value):
    stage, pins = bundle
    pins[name] = value
    with pytest.raises(runtime.RuntimePreparationError):
        runtime.review(stage, pins, "ubuntu-26.04", "x86_64")


def test_review_refuses_mutated_wrong_architecture_and_symlink(runtime, bundle, tmp_path):
    stage, pins = bundle
    with pytest.raises(runtime.RuntimePreparationError, match="Wrong ELF architecture"):
        runtime.review(stage, pins, "rocky-10", "aarch64")
    target = stage / "runc"
    target.write_bytes(target.read_bytes() + b"changed")
    with pytest.raises(runtime.RuntimePreparationError, match="checksum mismatch"):
        runtime.review(stage, pins, "rocky-10", "x86_64")
    replacement = tmp_path / "replacement"
    target.rename(replacement)
    target.symlink_to(replacement)
    with pytest.raises(OSError):
        runtime.review(stage, pins, "rocky-10", "x86_64")


@pytest.fixture
def host(runtime, bundle, tmp_path, monkeypatch):
    stage, pins = bundle
    for key, tail in {
        "BIN": "bin", "CONFIG": "etc/containerd/config.toml", "UNIT": "units/containerd.service",
        "RECEIPT": "etc/containerd/record.json", "DATA": "data", "SOCKET": "run/containerd.sock",
    }.items():
        monkeypatch.setattr(runtime, key, tmp_path / tail)
    for relative in ("run", "units", "bin", "etc", "locks"):
        (tmp_path / relative).mkdir(mode=0o700)
    # Disk mutations are limited to tmp_path. Root ownership and systemd are mocked.
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 0)
    monkeypatch.setattr(runtime.os, "getegid", lambda: 0)
    monkeypatch.setattr(runtime.os, "uname", lambda: type("Host", (), {"machine": "x86_64"})())
    monkeypatch.setattr(runtime, "PACKAGE_DIRECTORIES", ())
    monkeypatch.setattr(runtime, "STATE_PATHS", (str(tmp_path / "etcd"),))
    monkeypatch.setattr(runtime, "check_host_requirements", lambda _: None)
    monkeypatch.setattr(runtime, "safe_directory", lambda *args, **kwargs: None)
    monkeypatch.setattr(runtime, "verify_executables", lambda *args: None)
    monkeypatch.setattr(runtime, "verify_running_service", lambda state: None)
    monkeypatch.setattr(runtime, "_host_lock", lambda _: nullcontext())
    real_read = runtime.read_regular
    monkeypatch.setattr(runtime, "read_regular", lambda path, limit, **_: real_read(path, limit))
    monkeypatch.setattr(runtime, "SOCKET", tmp_path / "runtime-state/containerd.sock")
    state = {
        "LoadState": "not-found", "ActiveState": "inactive", "FragmentPath": "",
        "NeedDaemonReload": "no", "DropInPaths": "", "UnitFileState": "",
    }
    operations = []

    def systemctl(operation, *_args, **_kwargs):
        operations.append(operation)
        if operation == "daemon-reload":
            state.update(LoadState="loaded", FragmentPath=str(runtime.UNIT))
        elif operation == "start":
            state["ActiveState"] = "active"
        elif operation == "enable":
            state["UnitFileState"] = "enabled"

    monkeypatch.setattr(runtime, "service_state", lambda: state.copy())
    monkeypatch.setattr(runtime, "systemctl", systemctl)
    def prepare():
        return runtime.install(
            stage, pins, "ubuntu-26.04", "x86_64", runtime_dir=tmp_path / "locks"
        )

    return prepare, state, operations


def test_install_and_identical_retry(runtime, host):
    prepare, _, operations = host
    assert prepare()
    assert operations == ["daemon-reload", "start", "enable"]
    assert runtime.CONFIG.is_file() and runtime.UNIT.is_file() and runtime.RECEIPT.is_file()
    assert not prepare()
    assert operations == ["daemon-reload", "start", "enable"]


def test_unowned_bytes_refused_before_writing(runtime, host):
    prepare, _, operations = host
    path = runtime.BIN / "containerd"
    path.write_bytes(b"foreign")
    with pytest.raises(runtime.RuntimePreparationError, match="Unmanaged or modified"):
        prepare()
    assert path.read_bytes() == b"foreign"
    assert not runtime.RECEIPT.exists()
    assert not operations


def test_default_import_directory_refused_before_writing(runtime, host):
    prepare, _, operations = host
    (runtime.CONFIG.parent / "conf.d").mkdir(parents=True)
    with pytest.raises(runtime.RuntimePreparationError, match="unmanaged containerd configuration"):
        prepare()
    assert not runtime.RECEIPT.exists()
    assert not operations


def test_partial_file_publication_can_retry_before_start(runtime, host, monkeypatch):
    prepare, _, operations = host
    original = runtime.publish

    def interrupted(path, *args):
        if path == runtime.CONFIG:
            raise OSError("simulated interruption")
        original(path, *args)

    with monkeypatch.context() as patch:
        patch.setattr(runtime, "publish", interrupted)
        with pytest.raises(OSError, match="simulated interruption"):
            prepare()
    assert runtime.RECEIPT.exists() and not operations
    assert prepare()
    assert operations == ["daemon-reload", "start", "enable"]


def test_running_service_is_not_restarted_after_drift(runtime, host):
    prepare, state, operations = host
    assert prepare()
    state["NeedDaemonReload"] = "yes"
    operations.clear()
    with pytest.raises(runtime.RuntimePreparationError, match="Running containerd cannot"):
        prepare()
    assert not operations


def test_upstream_exec_and_effective_config_offline(runtime, tmp_path, monkeypatch):
    fixture = os.environ.get("CERTWEAVER_TEST_RUNTIME_BUNDLE")
    if not fixture:
        pytest.skip("optional verified upstream containerd and runc fixture missing")
    stage = Path(fixture)
    keys = runtime.BIN_NAMES
    monkeypatch.setattr(runtime, "BIN", tmp_path)
    for platform in ("ubuntu-26.04", "rocky-10"):
        pins = pins_for(stage, keys)
        config, binaries = runtime.review(stage, pins, platform, os.uname().machine)
        runtime.verify_executables(config, binaries, pins)
