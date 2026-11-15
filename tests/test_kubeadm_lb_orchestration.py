"""Exercise load-balancer orchestration with local synthetic roles only."""

import json
import os
import shutil
import subprocess
import sys

import pytest
import yaml

from certweaver.kubeadm import preflight_inventory
from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(
    sys.platform != 'linux' or not shutil.which('ansible-playbook'), reason='Linux Ansible required'
)


@pytest.mark.parametrize(
    'scenario', ['success', 'preflight-fails', 'install-fails', 'check', 'unauthorized']
)
def test_managed_lb_orchestration(tmp_path, scenario):
    root = project_root()
    profile = yaml.safe_load((root / 'examples/kubeadm/managed-ha.example.yml').read_text())
    inventory = preflight_inventory(profile)
    inventory['all']['vars'].update({
        'ansible_connection': 'local', 'ansible_python_interpreter': sys.executable,
        'certweaver_kubeadm_lb_authorized': scenario != 'unauthorized',
    })
    inventory_path = tmp_path / 'inventory.yml'
    inventory_path.write_text(yaml.safe_dump(inventory, sort_keys=False))
    play = yaml.safe_load((root / 'playbooks/kubeadm-managed-lb.yml').read_text())
    for item in play:
        item.update({'become': False, 'gather_facts': False})
    play_path = tmp_path / 'play.yml'
    play_path.write_text(yaml.safe_dump(play, sort_keys=False))
    logger = tmp_path / 'logger.py'
    logger.write_text(
        'import json, os, sys\n'
        "with open(os.environ['EVENT_LOG'], 'a') as out:\n"
        "    out.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if os.environ.get('FAIL_EVENT') == ':'.join(sys.argv[1:]): sys.exit(1)\n"
    )
    role_dir = tmp_path / 'roles'
    for name, filename, event in [
        ('kubeadm_lb_preflight', 'main.yml', 'preflight'),
        ('kubeadm_lb_install', 'main.yml', 'install'),
        ('kubeadm_join_lock', 'acquire.yml', 'acquire'),
        ('kubeadm_join_lock', 'release.yml', 'release'),
    ]:
        tasks = role_dir / name / 'tasks'
        tasks.mkdir(parents=True, exist_ok=True)
        (tasks / filename).write_text(yaml.safe_dump([{
            'ansible.builtin.command': {
                'argv': [sys.executable, str(logger), event, '{{ inventory_hostname }}']
            },
            'changed_when': False, 'check_mode': False,
        }]))
    log = tmp_path / 'events.jsonl'
    env = dict(os.environ, ANSIBLE_ROLES_PATH=str(role_dir), EVENT_LOG=str(log),
               ANSIBLE_LOCAL_TEMP=str(tmp_path / 'ansible-tmp'))
    if scenario == 'preflight-fails':
        env['FAIL_EVENT'] = 'preflight:kubeadm-02'
    if scenario == 'install-fails':
        env['FAIL_EVENT'] = 'install:kubeadm-02'
    command = ['ansible-playbook', '-i', str(inventory_path), str(play_path)]
    if scenario == 'check':
        command.append('--check')
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120)
    events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    if scenario in ('success', 'check'):
        assert result.returncode == 0, result.stdout + result.stderr
    else:
        assert result.returncode != 0
    if scenario == 'unauthorized':
        assert not events
    elif scenario == 'preflight-fails':
        assert all(event[0] == 'preflight' for event in events)
    elif scenario == 'check':
        assert len(events) == 3 and all(event[0] == 'preflight' for event in events)
    else:
        assert {tuple(event) for event in events[:3]} == {
            ('preflight', 'kubeadm-01'), ('preflight', 'kubeadm-02'), ('preflight', 'kubeadm-03')}
        assert events[3:6] == [['acquire', 'kubeadm-01'], ['install', 'kubeadm-01'],
                               ['release', 'kubeadm-01']]
        if scenario == 'install-fails':
            assert events[-1] == ['release', 'kubeadm-02']
            assert ['install', 'kubeadm-03'] not in events
