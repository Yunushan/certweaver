"""Exercise Ansible install ordering using temporary files and synthetic validators."""

import os
import runpy
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"),
    reason="Linux Ansible required",
)


@pytest.mark.parametrize("scenario", ["success", "haproxy-invalid", "keepalived-invalid"])
def test_install_validates_both_configs_before_starting_services(tmp_path, scenario):
    root = project_root()
    tasks = yaml.safe_load((root / "roles/kubeadm_lb_install/tasks/main.yml").read_text())
    validator = tmp_path / "validator"
    validator.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "kind = sys.argv[1]\n"
        "with open(os.environ['EVENT_LOG'], 'a') as out: out.write(kind + '\\n')\n"
        "if os.environ['SCENARIO'] == kind + '-invalid': sys.exit(1)\n"
    )
    validator.chmod(0o755)
    parent = tmp_path / "certweaver"
    units = tmp_path / "units"
    units.mkdir()
    nested = [child for task in tasks for part in ("block", "always")
              for child in task.get(part, [])]
    for task in [*tasks, *nested]:
        name = task["name"]
        if name == "Recheck load-balancer prerequisites immediately before changes":
            task.pop("ansible.builtin.include_role")
            task["ansible.builtin.set_fact"] = {
                "certweaver_kubeadm_lb_parent": {"stat": {"exists": False}},
                "certweaver_kubeadm_lb_rendered": {
                    "haproxy": "synthetic haproxy\n", "keepalived": "synthetic keepalived\n"
                },
            }
        for module in ("ansible.builtin.file", "ansible.builtin.copy"):
            if module not in task:
                continue
            params = task[module]
            params.pop("owner", None)
            params.pop("group", None)
            for key in ("path", "dest"):
                if key in params:
                    params[key] = params[key].replace("/etc/certweaver", str(parent))
                    params[key] = params[key].replace("/etc/systemd/system", str(units))
            if "validate" in params:
                kind = "haproxy" if "haproxy" in name.lower() else "keepalived"
                params["validate"] = f"{validator} {kind} %s"
            if "src" in params:
                source = params["src"]
                params["src"] = str(root / "roles/kubeadm_lb_install/files") + "/" + source
        if "ansible.builtin.tempfile" in task:
            task["ansible.builtin.tempfile"]["path"] = str(tmp_path)
        if "ansible.builtin.systemd_service" in task:
            task.pop("ansible.builtin.systemd_service")
            task["ansible.builtin.command"] = {"argv": [str(validator), name]}
            task["changed_when"] = False
    tasks_path = tmp_path / "tasks.yml"
    tasks_path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    play = tmp_path / "play.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"ansible_python_interpreter": sys.executable},
        "tasks": [{"ansible.builtin.import_tasks": str(tasks_path)}],
    }]))
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n")
    log = tmp_path / "events"
    env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(tmp_path / "ansible"),
               EVENT_LOG=str(log), SCENARIO=scenario)
    result = subprocess.run(["ansible-playbook", "-i", "localhost,", str(play)],
                            capture_output=True, text=True, env=env, timeout=120)
    output = result.stdout + result.stderr
    events = log.read_text().splitlines() if log.exists() else []
    if scenario == "success":
        assert result.returncode == 0, output
        keepalived_unit = (units / "certweaver-kubeadm-keepalived.service").read_text()
        assert "ProtectSystem=strict" in keepalived_unit
        assert "RuntimeDirectory=certweaver-kubeadm-keepalived\n" in keepalived_unit
        assert "RuntimeDirectoryMode=0700" in keepalived_unit
        for option, name in (("pid", "keepalived"), ("vrrp_pid", "vrrp")):
            assert f"--{option}=%t/certweaver-kubeadm-keepalived/{name}.pid" in keepalived_unit
        assert events == [
            "haproxy", "keepalived", "Reload service definitions",
            "Start the dedicated HAProxy service", "Start the dedicated Keepalived service",
        ]
    else:
        assert result.returncode != 0, output
        expected = ["haproxy"] if scenario == "haproxy-invalid" else ["haproxy", "keepalived"]
        assert events == expected
        assert not list(units.iterdir())
    assert not list(tmp_path.glob("certweaver-keepalived-validator-*"))


@pytest.mark.parametrize("scenario", ["valid", "skipped", "disabled", "warning", "failed",
                                      "executable", "symlink", "empty"])
def test_strict_keepalived_validator_rejects_skips_and_warnings(tmp_path, scenario):
    module = runpy.run_path(str(
        project_root() / "roles/kubeadm_lb_install/files/validate-keepalived.py"
    ))
    config = tmp_path / "keepalived.conf"
    config.write_text("" if scenario == "empty" else "synthetic config\n")
    config.chmod(0o755 if scenario == "executable" else 0o600)
    if scenario == "symlink":
        link = tmp_path / "link"
        link.symlink_to(config)
        config = link
    fake = tmp_path / "keepalived"
    message = {"skipped": "Configuration file is not a regular non-executable file - skipping",
               "disabled": "Disabling track script check_certweaver_haproxy",
               "warning": "WARNING - interface does not exist"}.get(scenario, "")
    fake.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "assert sys.argv[1] == '--config-test' and sys.argv[2] == '--use-file'\n"
        f"sys.stderr.write({message!r})\n"
        f"sys.exit({1 if scenario == 'failed' else 0})\n"
    )
    fake.chmod(0o755)
    assert module["validate"](str(config), str(fake)) is (scenario == "valid")
