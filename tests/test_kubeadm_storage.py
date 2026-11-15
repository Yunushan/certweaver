"""Exercise the read-only storage check without touching host filesystems."""

import os
import runpy
from types import SimpleNamespace

import pytest

from certweaver.registry import project_root


def storage_check():
    script = project_root() / "roles/kubeadm_bootstrap/files/check-storage.py"
    return runpy.run_path(str(script))["check_storage"]


@pytest.fixture
def filesystem(monkeypatch):
    snapshot = SimpleNamespace(f_flag=0, f_bavail=100, f_files=100, f_favail=100)
    observed = []

    def statvfs(path):
        observed.append(path)
        return snapshot

    monkeypatch.setattr(os, "ST_RDONLY", 1, raising=False)
    monkeypatch.setattr(os, "statvfs", statvfs, raising=False)
    return snapshot, observed


def test_check_storage_uses_existing_parent_for_new_directory(tmp_path, filesystem):
    _, observed = filesystem
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    future = tmp_path / "kubelet" / "pods"
    storage_check()([runtime, future, runtime])
    assert observed == [runtime, tmp_path]
    assert not future.parent.exists()


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("f_flag", 1, "read-only filesystem"),
        ("f_bavail", 0, "no available filesystem blocks"),
        ("f_favail", 0, "no available filesystem inodes"),
    ],
)
def test_check_storage_rejects_blocked_filesystems(tmp_path, filesystem, field, value, error):
    snapshot, _ = filesystem
    setattr(snapshot, field, value)
    with pytest.raises(ValueError, match=error):
        storage_check()([tmp_path / "kubelet"])


def test_check_storage_accepts_filesystem_without_inode_counts(tmp_path, filesystem):
    snapshot, observed = filesystem
    snapshot.f_files = snapshot.f_favail = 0
    storage_check()([tmp_path])
    assert observed == [tmp_path]


def test_check_storage_rejects_file_in_directory_path(tmp_path, filesystem):
    obstacle = tmp_path / "cni"
    obstacle.touch()
    with pytest.raises((ValueError, NotADirectoryError), match="directory"):
        storage_check()([obstacle])


@pytest.mark.skipif(os.name != "posix", reason="Requires symlink creation privileges")
def test_check_storage_rejects_dangling_directory_link(tmp_path, filesystem):
    obstacle = tmp_path / "cni"
    obstacle.symlink_to(tmp_path / "missing", target_is_directory=True)
    with pytest.raises(ValueError, match="unresolved symbolic link"):
        storage_check()([obstacle / "net.d"])
