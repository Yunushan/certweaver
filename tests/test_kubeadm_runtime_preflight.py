"""Test runtime preflight with real Ansible and isolated socket fixtures."""

import importlib.util
import os
import shutil
import socket
import subprocess
import sys

import pytest
import yaml

from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"),
    reason="Linux Ansible required",
)


def test_cri_parent_filter_requires_canonical_path():
    path = project_root() / "roles/kubeadm_runtime_preflight/filter_plugins/runtime_path.py"
    spec = importlib.util.spec_from_file_location("runtime_path", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.cri_parent_paths("unix:///run/containerd/containerd.sock") == [
        "/", "/run", "/run/containerd"
    ]
    for invalid in ("unix:///run//socket", "unix:///run/./socket", "unix:///run/../socket",
                    "unix:///", "tcp://example.com/socket"):
        with pytest.raises(Exception, match="CRI endpoint"):
            module.cri_parent_paths(invalid)


@pytest.mark.parametrize(
    "scenario",
    ["clean", "check", "missing-socket", "regular-file", "symlink", "forwarding", "cgroup", "uri",
     "writable-parent", "symlink-parent", "writable-socket"],
)
def test_runtime_preflight_fails_closed_without_mutation(tmp_path, scenario):
    root = project_root()
    path = tmp_path / "runtime.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    if scenario not in {"missing-socket", "regular-file", "uri"}:
        target = tmp_path / "target.sock" if scenario == "symlink" else path
        server.bind(str(target))
        if scenario == "symlink":
            path.symlink_to(target)
    if scenario == "regular-file":
        path.write_text("not a socket")
    if scenario == "writable-socket":
        path.chmod(0o777)
    inspected_parent = tmp_path / "socket-parent"
    inspected_parent.mkdir(mode=0o755)
    if scenario == "writable-parent":
        inspected_parent.chmod(0o775)
    if scenario == "symlink-parent":
        link = tmp_path / "parent-link"
        link.symlink_to(inspected_parent, target_is_directory=True)
        inspected_parent = link
    fake = tmp_path / "probe.py"
    fake.write_text(
        "import os, sys\n"
        "kind = sys.argv[1]\n"
        "scenario = os.environ['SCENARIO']\n"
        "print(('0' if scenario == 'forwarding' else '1') if kind == 'forward' "
        "else ('tmpfs' if scenario == 'cgroup' else 'cgroup2fs'))\n"
    )
    tasks = yaml.safe_load((root / "roles/kubeadm_runtime_preflight/tasks/main.yml").read_text())
    for task in tasks:
        name = task["name"]
        if name == "Inspect each runtime socket parent without following symlinks":
            task["loop"] = [str(inspected_parent)]
        if name in {"Require a root-owned CRI socket",
                    "Require root-owned non-writable runtime socket parents"}:
            task["ansible.builtin.assert"]["that"] = [
                item.replace(".stat.uid == 0", f".stat.uid == {os.getuid()}")
                for item in task["ansible.builtin.assert"]["that"]
            ]
        if name in {"Inspect IPv4 forwarding", "Inspect the unified cgroup mount"}:
            kind = "forward" if name == "Inspect IPv4 forwarding" else "cgroup"
            task["ansible.builtin.command"]["argv"] = [sys.executable, str(fake), kind]
    taskfile = tmp_path / "tasks.yml"
    taskfile.write_text(yaml.safe_dump(tasks, sort_keys=False))
    play = tmp_path / "play.yml"
    uri = "unix:///tmp/../unsafe" if scenario == "uri" else "unix://" + str(path)
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"ansible_python_interpreter": sys.executable,
                 "certweaver_kubeadm_cri_socket": uri},
        "tasks": [{"ansible.builtin.import_tasks": str(taskfile)}],
    }]))
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n")
    env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(tmp_path / "ansible"),
               SCENARIO=scenario)
    command = ["ansible-playbook", "-i", "localhost,", str(play)]
    if scenario == "check":
        command.append("--check")
    try:
        result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=120)
    finally:
        server.close()
    output = result.stdout + result.stderr
    if scenario in {"clean", "check"}:
        assert result.returncode == 0, output
        assert "changed=0" in output
    else:
        expected = {
            "missing-socket": "socket is missing or unsafe",
            "regular-file": "socket is missing or unsafe",
            "symlink": "socket is missing or unsafe",
            "forwarding": "IPv4 forwarding is disabled",
            "cgroup": "requires a unified cgroup v2 mount",
            "uri": "safe approved local CRI socket URI",
            "writable-parent": "runtime socket parent is missing, writable",
            "symlink-parent": "runtime socket parent is missing, writable",
            "writable-socket": "socket is missing or unsafe",
        }
        assert result.returncode != 0, output
        assert expected[scenario] in output
