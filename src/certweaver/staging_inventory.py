"""Replay the reviewed static inventory with the controller's Ansible parser."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from .enterprise import MAX_DOCUMENT_BYTES, _reject_constant, _unique_object, canonical_digest
from .errors import ConfigurationError
from .render import playbook_for_mode


def verify_effective_inventory(raw: bytes, expected: dict) -> tuple[str, str]:
    """Compare actual Ansible host/group resolution without contacting any targets."""
    try:
        core_version = version("ansible-core")
    except PackageNotFoundError:
        raise ConfigurationError(
            "Production launch inventory checking requires Ansible in the controller environment"
        ) from None

    try:
        with tempfile.TemporaryDirectory(prefix="certweaver-inventory-") as directory:
            work = Path(directory)
            inventory = work / "inventory.yml"
            config = work / "ansible.cfg"
            inventory.write_bytes(raw)
            config.write_text(
                "[defaults]\nvars_plugins_enabled =\n[inventory]\nenable_plugins = yaml\n",
                encoding="utf-8",
            )
            # The private directory contains only the reviewed snapshot and fixed config.
            # Isolated Python ignores caller paths and per-user site packages.
            with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
                result = subprocess.run(
                    [sys.executable, "-I", "-m", "ansible.cli.inventory",
                     "-i", str(inventory), "--playbook-dir", str(work), "--list"],
                    cwd=work, env={
                        "PATH": os.defpath, "HOME": str(work),
                        "ANSIBLE_HOME": str(work / ".ansible"),
                        "ANSIBLE_CONFIG": str(config), "LC_ALL": "C.UTF-8",
                    },
                    stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                    check=False, timeout=60,
                )
                if result.returncode or errors.tell():
                    raise ValueError("Inventory parser failed or warned")
                output.seek(0)
                data = output.read(MAX_DOCUMENT_BYTES + 1)
            if len(data) > MAX_DOCUMENT_BYTES:
                raise ValueError("Effective inventory exceeds its size bound")
            observed = json.loads(
                data, object_pairs_hook=_unique_object, parse_constant=_reject_constant,
            )
    except (OSError, ValueError, TypeError, RecursionError, subprocess.TimeoutExpired):
        raise ConfigurationError(
            "Ansible could not resolve the reviewed static inventory"
        ) from None

    expected_view = _expected_view(expected)
    try:
        observed_digest = canonical_digest(observed)
    except (ValueError, TypeError, RecursionError):
        raise ConfigurationError("Ansible returned an invalid effective inventory") from None
    if observed_digest != canonical_digest(expected_view):
        raise ConfigurationError("Effective Ansible inventory differs from the reviewed inventory")
    return canonical_digest({
        "schema": "certweaver.effective-inventory.v1",
        "ansibleCoreVersion": core_version,
        "inventory": observed,
    }), core_version


def _expected_view(inventory: dict) -> dict:
    """Calculate the expected Ansible output for the renderer's two-level groups."""
    root = inventory["all"]
    groups = root["children"]
    hosts: dict[str, dict] = {}
    effective = {
        "all": {"children": ["ungrouped", *groups]},
        "_meta": {"hostvars": hosts, "profile": "inventory_legacy"},
    }
    for name, group in groups.items():
        members = group["hosts"]
        if members:
            effective[name] = {"hosts": list(members)}
        for host, variables in members.items():
            hosts.setdefault(host, dict(root["vars"])).update(variables)
    return effective


RKE2_READINESS_ENTRYPOINT = "playbooks/rke2-api-readiness.yml"


def describe_playbook_targets(
    mode: str, playbook: list, inventory: dict, *, rke2_readiness: bool = False,
) -> dict:
    """Resolve top-level literal play targets for the repository deployment entrypoints."""
    if not isinstance(playbook, list) or not playbook:
        raise ConfigurationError("The committed deployment playbook is missing or empty")
    groups = inventory["all"]["children"]
    fleet = dict.fromkeys(host for group in groups.values() for host in group["hosts"])
    plays = []
    covered = set()
    for play in playbook:
        if not isinstance(play, dict) or not isinstance(play.get("name"), str):
            raise ConfigurationError("Each committed play needs an explicit name and target")
        pattern = play.get("hosts")
        if not isinstance(pattern, str):
            raise ConfigurationError("Each committed play needs literal inventory group targets")
        targets = pattern.split(":")
        if any(group not in groups or not groups[group]["hosts"] for group in targets):
            raise ConfigurationError("A committed play targets an unknown or empty inventory group")
        selected = {host for group in targets for host in groups[group]["hosts"]}
        covered.update(selected)
        plays.append({
            "name": play["name"], "groups": targets,
            "hosts": sorted(selected),
            "orderOverride": play.get("order"),
            "becomeOverride": play.get("become"),
            "serial": play.get("serial"),
        })
    if covered != set(fleet):
        raise ConfigurationError("The committed playbook does not cover the reviewed inventory")
    if rke2_readiness:
        if (
            mode != "rke2-ha" or len(plays) != 2
            or any(play["groups"] != ["cluster_servers"] for play in plays)
            or plays[0]["serial"] is not None or type(plays[1]["serial"]) is not int
            or plays[1]["serial"] != 1
            or any(
                play.get("any_errors_fatal") is not True or play.get("become") is not True
                or play.get("strategy") != "ansible.builtin.linear"
                or set(play) != {
                    "name", "hosts", "become", "gather_facts", "strategy",
                    "any_errors_fatal", "tasks",
                } | ({"serial"} if index else set())
                for index, play in enumerate(playbook)
            )
        ):
            raise ConfigurationError("Committed readiness activation targeting differs")
    elif mode in {"rke2-ha", "k3s-ha"}:
        expected_phases = [
            ["cluster_servers"], ["cluster_servers"], ["cluster_bootstrap"],
            ["cluster_joiners"], ["cluster_servers"],
        ]
        if mode == "rke2-ha" and len(plays) == 6:
            gate = playbook[4]
            tasks = gate.get("tasks")
            if (
                gate.get("serial") is not None or not isinstance(tasks, list) or len(tasks) != 1
                or not isinstance(tasks[0], dict)
                or tasks[0].get("ansible.builtin.include_role") != {
                    "name": "cluster_health", "tasks_from": "rke2-vip.yml",
                    "apply": {"tags": ["always"]},
                }
            ):
                raise ConfigurationError("Committed RKE2 managed VIP verification differs")
            expected_phases.insert(4, ["cluster_servers"])
        if [play["groups"] for play in plays] != expected_phases:
            raise ConfigurationError("Committed HA bootstrap or join targeting differs")
        bootstrap, join = plays[2:4]
        if len(bootstrap["hosts"]) != 1 or any(
            type(play["serial"]) is not int or play["serial"] != 1 for play in (bootstrap, join)
        ):
            raise ConfigurationError("Committed HA bootstrap and joins must run serially")
    return {
        "schema": "certweaver.playbook-targets.v1",
        "entrypoint": (
            RKE2_READINESS_ENTRYPOINT if rke2_readiness else f"playbooks/{playbook_for_mode(mode)}"
        ),
        "plays": plays,
    }
