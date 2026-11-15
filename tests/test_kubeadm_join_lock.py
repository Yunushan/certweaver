"""Exercise lock ownership and concurrency using isolated local paths."""

from __future__ import annotations

import runpy
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux lock semantics required")
TOKEN = b"a" * 64
OTHER = b"b" * 64


@pytest.fixture
def module():
    return runpy.run_path(str(project_root() / "roles/kubeadm_join_lock/files/join-lock.py"))


def test_lock_requires_owner_and_preserves_other_owners(module, tmp_path):
    path = str(tmp_path / "lock")
    module["acquire"](TOKEN, path=path)
    with pytest.raises(module["LockError"], match="already exists"):
        module["acquire"](OTHER, path=path)
    with pytest.raises(module["LockError"], match="another owner"):
        module["release"](OTHER, path=path)
    assert (tmp_path / "lock" / "owner").read_bytes() == TOKEN
    module["release"](TOKEN, path=path)
    assert not (tmp_path / "lock").exists()


def test_simultaneous_controllers_have_one_winner(module, tmp_path):
    path = str(tmp_path / "lock")
    barrier = Barrier(2)

    def contender(token):
        barrier.wait()
        try:
            module["acquire"](token, path=path)
            return token
        except module["LockError"]:
            return None

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(contender, (TOKEN, OTHER)))
    assert sum(result is not None for result in results) == 1
    module["release"](next(result for result in results if result), path=path)


def test_separate_controller_processes_have_one_winner(module, tmp_path):
    helper = str(project_root() / "roles/kubeadm_join_lock/files/join-lock.py")
    path = str(tmp_path / "process-lock")
    script = (
        "import runpy, sys\n"
        "m = runpy.run_path(sys.argv[1])\n"
        "try: m['acquire'](sys.stdin.buffer.read(), path=sys.argv[2])\n"
        "except m['LockError']: sys.exit(2)\n"
    )
    processes = [
        subprocess.Popen([sys.executable, "-c", script, helper, path], stdin=subprocess.PIPE)
        for _ in range(2)
    ]
    for process, token in zip(processes, (TOKEN, OTHER), strict=True):
        process.stdin.write(token)
        process.stdin.close()
    for process in processes:
        process.wait(timeout=15)
    assert sorted(process.returncode for process in processes) == [0, 2]
    owner = TOKEN if processes[0].returncode == 0 else OTHER
    module["release"](owner, path=path)


def test_unexpected_files_and_symlinks_are_not_deleted(module, tmp_path):
    path = tmp_path / "lock"
    module["acquire"](TOKEN, path=str(path))
    (path / "unexpected").write_text("preserve", encoding="utf-8")
    with pytest.raises(module["LockError"], match="unexpected"):
        module["release"](TOKEN, path=str(path))
    assert (path / "owner").read_bytes() == TOKEN
    assert (path / "unexpected").read_text() == "preserve"
    target = tmp_path / "other"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(module["LockError"]):
        module["release"](TOKEN, path=str(link))
    assert target.is_dir()


def test_invalid_token_never_creates_lock(module, tmp_path):
    path = tmp_path / "lock"
    with pytest.raises(module["LockError"], match="Invalid"):
        module["acquire"](b"bad", path=str(path))
    assert not path.exists()
