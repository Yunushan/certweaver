from __future__ import annotations

import hashlib
import json
import runpy
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.registry import project_root

health = runpy.run_path(str(project_root() / "scripts/check-cluster-health.py"))


def test_managed_cluster_health_callers_are_mandatory():
    health["guard"](project_root())


@pytest.mark.parametrize(
    "change",
    [
        "rke2-removed",
        "k3s-skipped",
        "ignore-failure",
        "wrong-role",
        "preflight-removed",
        "preflight-one-node",
        "preflight-target-version",
        "not-serial",
        "continue-upgrade",
        "continue-bootstrap",
        "rke2-runtime-removed",
        "k3s-runtime-skipped",
        "runtime-phase-selected",
        "runtime-condition-bypassed",
        "runtime-errors-ignored",
        "deploy-preflight-removed",
        "deploy-bootstrap-only",
        "deploy-preflight-skipped",
        "deploy-preflight-selected",
        "rolling-parallel",
        "rolling-wrong-group",
        "rolling-server-first",
        "rolling-prepare-separate",
        "rolling-pre-version-removed",
        "rolling-pre-version-optional",
        "rolling-pre-health-removed",
        "rolling-pre-health-optional",
        "rolling-pre-health-selected",
        "rolling-ignore-unreachable",
        "rolling-force-handlers",
        "rolling-k3s-parallel",
        "rke2-peer-guard-removed",
        "deploy-rke2-vip-bypass",
        "deploy-rke2-vip-after-addons",
        "flush-removed",
        "notify-after-flush",
    ],
)
def test_health_guard_rejects_fail_open_deployment_changes(tmp_path, change):
    root = project_root()
    for directory in ["roles/rke2_server/tasks", "roles/k3s_server/tasks", "playbooks"]:
        shutil.copytree(root / directory, tmp_path / directory)
    health["guard"](tmp_path)
    path = tmp_path / "roles/rke2_server/tasks/main.yml"
    if change in {"k3s-skipped", "k3s-runtime-skipped"}:
        path = tmp_path / "roles/k3s_server/tasks/main.yml"
    if change.startswith("preflight-") or change in {"not-serial", "continue-upgrade"}:
        path = tmp_path / "playbooks/upgrade.yml"
    if change == "continue-bootstrap":
        path = tmp_path / "playbooks/rke2-ha.yml"
    if change.startswith("deploy-"):
        path = tmp_path / "playbooks/rke2-ha.yml"
    if change.startswith("rolling-"):
        path = (
            tmp_path
            / "playbooks"
            / ("k3s-ha.yml" if change == "rolling-k3s-parallel" else "rke2-ha.yml")
        )
    document = yaml.safe_load(path.read_text())
    if change == "rke2-removed":
        document.pop()
    elif change == "k3s-skipped":
        document[-1]["when"] = False
    elif change == "ignore-failure":
        document[-1]["ignore_errors"] = True
    elif change == "wrong-role":
        document[-1]["ansible.builtin.include_role"]["name"] = "common"
    elif change == "preflight-removed":
        document.pop(1)
    elif change == "preflight-one-node":
        document[1]["hosts"] = "cluster_bootstrap"
    elif change == "preflight-target-version":
        document[1]["roles"][0]["vars"]["certweaver_cluster_health_phase"] = "post-reconcile"
    elif change == "not-serial":
        document[2]["serial"] = 3
    elif change == "rke2-runtime-removed":
        document.pop(1)
    elif change == "k3s-runtime-skipped":
        document[1]["when"] = False
    elif change == "runtime-phase-selected":
        document[1]["vars"]["certweaver_cluster_health_phase"] = "post-reconcile"
    elif change == "runtime-condition-bypassed":
        document[1]["when"] = False
    elif change == "runtime-errors-ignored":
        document[1]["ignore_errors"] = True
    elif change == "rke2-peer-guard-removed":
        document[:] = [
            task for task in document
            if task.get("ansible.builtin.include_tasks") != "join-token.yml"
        ]
    elif change == "deploy-rke2-vip-bypass":
        document[4]["tasks"][0]["when"] = False
    elif change == "deploy-rke2-vip-after-addons":
        document[4], document[5] = document[5], document[4]
    elif change == "deploy-preflight-removed":
        document.pop(1)
    elif change == "deploy-bootstrap-only":
        document[1]["hosts"] = "cluster_bootstrap"
    elif change == "deploy-preflight-skipped":
        document[1]["roles"][0]["when"] = False
    elif change == "deploy-preflight-selected":
        document[1]["roles"][0]["vars"]["certweaver_cluster_health_phase"] = "post-reconcile"
    elif change in {"rolling-parallel", "rolling-k3s-parallel"}:
        document[3]["serial"] = 2
    elif change == "rolling-wrong-group":
        document[2]["hosts"] = "cluster_servers"
    elif change == "rolling-server-first":
        document[2]["roles"].insert(0, document[2]["roles"].pop())
    elif change == "rolling-prepare-separate":
        document.insert(
            2, {"hosts": "cluster_servers", "any_errors_fatal": True, "roles": [{"role": "common"}]}
        )
    elif change == "rolling-pre-version-removed":
        document[2]["pre_tasks"].pop(0)
    elif change == "rolling-pre-version-optional":
        document[2]["pre_tasks"][0]["when"] = False
    elif change == "rolling-pre-health-removed":
        document[2]["pre_tasks"].pop()
    elif change == "rolling-pre-health-optional":
        document[2]["pre_tasks"][1]["when"] = False
    elif change == "rolling-pre-health-selected":
        document[2]["pre_tasks"][1]["vars"]["certweaver_cluster_health_phase"] = "post-reconcile"
    elif change == "rolling-ignore-unreachable":
        document[2]["ignore_unreachable"] = True
    elif change == "rolling-force-handlers":
        document[2]["force_handlers"] = True
    elif change == "flush-removed":
        document[:] = [t for t in document if t.get("ansible.builtin.meta") != "flush_handlers"]
    elif change == "notify-after-flush":
        document[-2]["notify"] = "Restart RKE2"
    else:
        document[0].pop("any_errors_fatal")
    path.write_text(yaml.safe_dump(document))
    with pytest.raises(ValueError):
        health["guard"](tmp_path)


@pytest.mark.parametrize("change", ["good", "digest", "source", "platform", "symlink"])
def test_fixture_client_is_verified_before_execution(tmp_path, change):
    (tmp_path / "ci").mkdir()
    content = b"synthetic client is never executed in this unit test"
    source = tmp_path / "source"
    source.write_bytes(content)
    record = {
        "version": "v1.36.5",
        "platform": "linux-amd64",
        "url": "https://dl.k8s.io/release/v1.36.5/bin/linux/amd64/kubectl",
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    if change == "digest":
        record["sha256"] = "0" * 64
    elif change == "source":
        record["url"] = "https://example.invalid/kubectl"
    elif change == "platform":
        record["platform"] = "linux-arm64"
    elif change == "symlink":
        source = tmp_path / "link"
        try:
            source.symlink_to(tmp_path / "source")
        except OSError:
            pytest.skip("Creating symlinks requires permission on this host")
    (tmp_path / "ci/cluster-health-client.lock.json").write_text(json.dumps(record))
    target = tmp_path / "target"
    if change == "good":
        health["acquire_client"](tmp_path, target, source)
        assert target.read_bytes() == content
    else:
        with pytest.raises(ValueError):
            health["acquire_client"](tmp_path, target, source)
        assert not target.exists()


def test_health_profiles_use_distribution_client_and_protected_kubeconfig():
    defaults = yaml.safe_load(
        (project_root() / "roles/cluster_health/defaults/main.yml").read_text()
    )
    assert defaults["certweaver_cluster_health_profiles"] == {
        "rke2-ha": {
            "argv": ["/var/lib/rancher/rke2/bin/kubectl"],
            "kubeconfig": "/etc/rancher/rke2/rke2.yaml",
        },
        "k3s-ha": {
            "argv": ["/usr/local/bin/k3s", "kubectl"],
            "kubeconfig": "/etc/rancher/k3s/k3s.yaml",
        },
    }
    assert defaults["certweaver_cluster_health_phase"] == "post-reconcile"


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Linux Ansible required")
@pytest.mark.parametrize(
    "case", [
        "healthy", "check-mode", "partial-fleet", "duplicate", "absent", "wrong-interface",
        "wrong-prefix", "registration", "unready", "unsafe-tls", "vip-foreign", "peer-foreign",
        "backend-unready", "backend-foreign", "backend-unreachable",
        "functional-up", "functional-tcp", "functional-down",
    ],
)
def test_rke2_vip_gates_addons_in_the_actual_play_order(tmp_path, case):
    root = project_root()
    role = yaml.safe_load(
        (root / "roles/cluster_health/tasks/rke2-vip.yml").read_text(encoding="utf-8")
    )
    backup_address, uid_a, uid_b = (
        "192.0.2.20", "00000000-0000-0000-0000-000000000001",
        "00000000-0000-0000-0000-000000000002",
    )
    playbook = yaml.safe_load((root / "playbooks/rke2-ha.yml").read_text(encoding="utf-8"))
    gate, addons = playbook[-2:]
    gate["become"] = False
    addons["become"] = False
    addons["gather_facts"] = False
    addons.pop("roles")
    addons["tasks"] = [{
        "name": "Observe add-on boundary",
        "ansible.builtin.debug": {"msg": "RKE2_ADDONS_ADVANCED"},
        "tags": ["addons"],
    }]
    # Run the real role and its assertions with a fixture for the IP and TCP observations.
    tasks = role[1]["block"]
    tasks[0]["ansible.builtin.command"]["argv"] = [
        sys.executable, "-c", "import sys; print(sys.argv[1])", "{{ ipv4 | to_json }}",
    ]
    tasks[3].pop("ansible.builtin.wait_for")
    tasks[3]["ansible.builtin.command"] = {
        "argv": [
            sys.executable, "-c", "import sys; sys.exit(sys.argv[1] == 'True')",
            "{{ registration_down }}",
        ],
    }
    tasks[3]["changed_when"] = False
    tasks[6].update(retries=1, delay=0)
    for probe in tasks[-2]["block"][:2]:
        probe.update(retries=1, delay=0)
    if case.startswith("functional-"):
        pool = yaml.safe_load(
            (root / "roles/cluster_health/tasks/rke2-proxy-pool.yml").read_text(encoding="utf-8")
        )
        proxy_capture = pool[0]
        proxy_capture.update(retries=1, delay=0)
        proxy_capture["ansible.builtin.command"]["argv"] = [
            sys.executable, "-c", "import sys; print(sys.argv[1])", "{{ proxy | to_json }}",
        ]
    role_path = tmp_path / "roles/cluster_health/tasks"
    role_path.mkdir(parents=True)
    (role_path / "rke2-vip.yml").write_text(yaml.safe_dump(role), encoding="utf-8")
    if case.startswith("functional-"):
        (role_path / "rke2-proxy-pool.yml").write_text(yaml.safe_dump(pool), encoding="utf-8")
    fixture = tmp_path / "kubectl-fixture.py"
    fixture.write_text(
        "import json, sys\n"
        "config, *args = sys.argv[1:]\n"
        "host = config.split('=')[1]\n"
        "case, good, other = " + repr((case, uid_a, uid_b)) + "\n"
        "assert args[0] == '--request-timeout=2s'\n"
        "assert host in ('bootstrap', 'other', 'third')\n"
        "backends = [f'--server=https://192.0.2.{i}:6443' for i in (11, 12, 13)]\n"
        "if args[1] == 'config':\n"
        "    cluster = {'tls-server-name': 'unapproved'} if case == 'unsafe-tls' else {}\n"
        "    print(json.dumps({'clusters': [{'cluster': cluster}]}))\n"
        "elif args[-1] == '--raw=/readyz':\n"
        "    vip = args[1] == '--server=https://192.0.2.20:8443'\n"
        "    target = args[1] == '--server=https://192.0.2.12:6443'\n"
        "    assert vip or (host == 'bootstrap' and args[1] in backends)\n"
        "    if target and case == 'backend-unreachable':\n"
        "        sys.exit(1)\n"
        "    print('bad' if (vip and case == 'unready' or\n"
        "                    target and case == 'backend-unready') else 'ok')\n"
        "else:\n"
        "    assert args[2:] == ['get', '--raw=/api/v1/namespaces/kube-system']\n"
        "    local = args[1] == '--server=https://127.0.0.1:6443'\n"
        "    vip = args[1] == '--server=https://192.0.2.20:8443'\n"
        "    target = args[1] == '--server=https://192.0.2.12:6443'\n"
        "    assert local or vip or (host == 'bootstrap' and args[1] in backends)\n"
        "    uid = other if ((case == 'vip-foreign' and vip) or\n"
        "                    (case == 'peer-foreign' and host == 'other') or\n"
        "                    (case == 'backend-foreign' and target)) else good\n"
        "    print(json.dumps({'apiVersion': 'v1', 'kind': 'Namespace',\n"
        "          'metadata': {'name': 'kube-system', 'uid': uid}}))\n",
        encoding="utf-8",
    )
    hosts = {}
    for index, name in enumerate(("bootstrap", "other", "third"), 11):
        owns = (name == "bootstrap" and case != "absent") or (
            name == "other" and case == "duplicate"
        )
        hosts[name] = {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
            "ansible_host": f"192.0.2.{index}",
            "ipv4": [{
                "ifname": "eth1" if case == "wrong-interface" else "eth0",
                "addr_info": [{
                    "local": backup_address, "prefixlen": 25 if case == "wrong-prefix" else 24,
                }] if owns else [],
            }],
            "registration_down": name == "other" and case == "registration",
        }
    if case.startswith("functional-"):
        for observer in hosts:
            hosts[observer]["proxy"] = {
                "observer": observer,
                "backends": [{
                    "backend": node,
                    "routingStatus": (
                        "DOWN" if case == "functional-down" and node == "other" else "UP"
                    ),
                    "lastCheckStatus": "L4OK" if case == "functional-tcp" else "L7OK",
                } for node in hosts],
            }
    inv = {
        "all": {
            "vars": {
                "certweaver_mode": "rke2-ha",
                "certweaver_load_balancer_enabled": True,
                "certweaver_vip": backup_address,
                "certweaver_vip_prefix_length": 24,
                "certweaver_api_front_port": 8443,
                "certweaver_registration_front_port": 9346,
                "certweaver_node_interface": "eth0",
                "certweaver_cluster_health_request_timeout": "2s",
                "certweaver_cluster_health_profiles": {
                    "rke2-ha": {
                        "argv": [sys.executable, str(fixture)],
                        "kubeconfig": "{{ inventory_hostname }}",
                    },
                },
            },
            "children": {
                "cluster_servers": {"hosts": hosts},
                "cluster_bootstrap": {"hosts": {"bootstrap": {}}},
            },
        },
    }
    if case.startswith("functional-"):
        inv["all"]["vars"]["certweaver_haproxy_api_readiness"] = {"serverName": "kubernetes"}
    inventory = tmp_path / "inventory.yml"
    inventory.write_text(yaml.safe_dump(inv), encoding="utf-8")
    play = tmp_path / "fixture.yml"
    play.write_text(yaml.safe_dump([gate, addons]), encoding="utf-8")
    options = ["--check"] if case == "check-mode" else ["--tags", "addons"]
    if case == "partial-fleet":
        options.extend(["--limit", "bootstrap"])
    result = subprocess.run(
        ["ansible-playbook", "-i", str(inventory), str(play), *options],
        cwd=tmp_path, capture_output=True, text=True, check=False, timeout=90,
    )
    log = result.stdout + result.stderr
    success = case in {"healthy", "check-mode", "functional-up"}
    assert (result.returncode == 0) == success, log
    assert ("RKE2_ADDONS_ADVANCED" in log) == success, log
    if case == "check-mode":
        assert "changed=0" in log
    elif case == "healthy":
        assert "Bind both API paths to one observed cluster" in log
        assert log.count('"tlsVerifiedApiReady": true') == 3
        assert log.count('"tlsVerifiedBackendReady": true') == 3
        for index in (11, 12, 13):
            assert f'"backendEndpoint": "https://192.0.2.{index}:6443"' in log
        assert log.count('"vipOwnerOnThisServer": true') == 1
        assert log.count(f'"localSystemNamespaceUid": "{uid_a}"') == 3
        assert log.count(f'"vipSystemNamespaceUid": "{uid_a}"') == 3
    elif case == "functional-up":
        assert log.count('"lastCheckStatus": "L7OK"') == 9
    elif case.startswith("functional-"):
        assert "Read the complete API backend pool from this proxy" in log
        assert "Report the functional API backend observations" not in log
    elif case.startswith("backend-"):
        assert "tlsVerifiedBackendReady" not in log
        assert "Verify TLS and readiness on every exact RKE2 backend" in log
        if case == "backend-foreign":
            assert "Confirm every RKE2 backend belongs to the verified cluster" in log
    elif case == "partial-fleet":
        assert "requires the reviewed endpoints and every server" in log
    elif case in {"duplicate", "absent", "wrong-interface", "wrong-prefix"}:
        assert "exactly one owner on an approved interface and prefix" in log
    elif case in {"vip-foreign", "peer-foreign"}:
        assert "must identify the same cluster on all servers" in log



@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Linux Ansible required")
@pytest.mark.parametrize("case", [
    "bootstrap", "short-input", "secure-input", "wrong-password", "wrong-pin",
    "agent", "short-output", "missing", "public", "symlink", "check",
])
def test_rke2_join_renders_only_the_bootstrap_servers_secure_token(tmp_path, case):
    import os
    import secrets

    root = project_root()
    role = root / "roles/rke2_server"
    password = secrets.token_hex(24)
    ca = hashlib.sha256(b"fixture CA").hexdigest()
    secure = f"K10{ca}::server:{password}"
    expected = secure if case in {"secure-input", "wrong-pin"} else password
    on_host = {
        "wrong-password": f"K10{ca}::server:{secrets.token_hex(24)}",
        "wrong-pin": f"K10{'2' * 64}::server:{password}",
        "agent": f"K10{ca}::agent:{password}",
        "short-output": password,
    }.get(case, secure)
    local_secret, remote_secret = tmp_path / "local", tmp_path / "remote"
    local_secret.write_text(expected + "\n")
    if case != "missing":
        target = tmp_path / "target" if case == "symlink" else remote_secret
        target.write_text(on_host + "\n")
        target.chmod(0o644 if case == "public" else 0o600)
        if case == "symlink":
            remote_secret.symlink_to(target)
    original = yaml.safe_load((role / "tasks/main.yml").read_text())
    names = [
        "Require protected RKE2 credential logging",
        "Read the configured RKE2 bootstrap or secure token once",
        "Verify RKE2 token file",
        "Require CA-pinned credentials for RKE2 peers",
        "Render RKE2 server configuration",
        "Clear working RKE2 token variables after rendering",
    ]
    tasks = [next(task for task in original if task["name"] == name) for name in names]
    destination = tmp_path / "config.yml"
    render = tasks[4]
    render["ansible.builtin.template"].update(
        src=str(role / "templates/config.yaml.j2"), dest=str(destination),
    )
    for key in ("owner", "group"):
        render["ansible.builtin.template"].pop(key)
    render.pop("notify")
    joins = yaml.safe_load((role / "tasks/join-token.yml").read_text())
    joins[1]["ansible.builtin.stat"]["path"] = str(remote_secret)
    joins[2]["ansible.builtin.assert"]["that"][1] = (
        f"certweaver_rke2_secure_stat.stat.uid == {os.geteuid()}"
    )
    joins[3]["ansible.builtin.slurp"]["src"] = str(remote_secret)
    (tmp_path / "join-token.yml").write_text(yaml.safe_dump(joins))
    tasks.append({"ansible.builtin.assert": {"that": [
        "certweaver_rke2_configured_token == ''", "certweaver_rke2_secure_token == {}",
    ]}})
    play = {
        "name": "Exercise RKE2 token validation and configuration rendering",
        "hosts": "bootstrap" if case == "bootstrap" else "peer",
        "gather_facts": False,
        "become": False,
        "tasks": tasks,
        "vars": {
            **yaml.safe_load((role / "defaults/main.yml").read_text()),
            "ansible_python_interpreter": sys.executable,
            "certweaver_rke2_token_file": str(local_secret),
            "ansible_host": "192.0.2.25",
            "certweaver_vip": "192.0.2.40",
            "certweaver_vip_dns": "",
            "certweaver_registration_front_port": 9346,
        },
    }
    playbook, inventory, config = (tmp_path / file for file in ("play.yml", "inv.yml", "a.cfg"))
    playbook.write_text(yaml.safe_dump([play]))
    inventory.write_text(yaml.safe_dump({"all": {"children": {
        "cluster_bootstrap": {"hosts": {"bootstrap": {"ansible_connection": "local"}}},
        "cluster_joiners": {"hosts": {"peer": {"ansible_connection": "local"}}},
    }}}))
    config.write_text("[defaults]\n")
    result = subprocess.run(
        ["ansible-playbook", "-i", str(inventory), str(playbook), "--diff", "-v",
         *(["--check"] if case == "check" else [])],
        env={**os.environ, "ANSIBLE_CONFIG": str(config)},
        cwd=tmp_path, capture_output=True, text=True, check=False, timeout=75,
    )
    log = result.stdout + result.stderr
    assert all(credential not in log for credential in (password, secure, on_host))
    rendered = case in {"bootstrap", "short-input", "secure-input"}
    assert (result.returncode == 0) == (rendered or case == "check"), log
    if rendered:
        assert destination.stat().st_mode & 0o777 == 0o600
        config_yaml = yaml.safe_load(destination.read_text())
        assert config_yaml["token"] == (password if case == "bootstrap" else secure)
        assert config_yaml["node-ip"] == config_yaml["advertise-address"] == "192.0.2.25"
        assert set(config_yaml["tls-san"]) == {"192.0.2.25", "192.0.2.40"}
        assert config_yaml.get("server") == (
            None if case == "bootstrap" else "https://192.0.2.40:9346"
        )
    else:
        assert not destination.exists()
