#!/usr/bin/env python3
"""Replay GitHub release environment settings from retained REST responses."""

from __future__ import annotations

import argparse
import json
import re
import runpy
from pathlib import Path

shared = runpy.run_path(str(Path(__file__).with_name("check-github-branch-evidence.py")))
InvalidEvidence = shared["InvalidEvidence"]
_require = shared["_require"]
_read = shared["_read"]


def _reviewers(rows, *, observed):
    _require(isinstance(rows, list) and 1 <= len(rows) <= 6, "invalid required reviewer list")
    reviewers = set()
    for row in rows:
        kind = row["type"]
        identity = row["reviewer"]["id"] if observed else row["id"]
        item = kind, identity
        _require(
            kind in ("User", "Team") and type(identity) is int and identity > 0
            and item not in reviewers,
            "reviewers require unique, positive GitHub user or team IDs",
        )
        reviewers.add(item)
    return reviewers


def _environment(sample, url, name, expected):
    observed_url = sample["url"]
    _require(
        sample["name"] == name and isinstance(observed_url, str)
        and observed_url.lower() == url.lower() and type(sample["id"]) is int
        and sample["id"] > 0 and isinstance(sample["updated_at"], str)
        and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", sample["updated_at"])
        and sample["deployment_branch_policy"]["protected_branches"] is False
        and sample["deployment_branch_policy"]["custom_branch_policies"] is True,
        f"{name} environment identity or custom ref policy differs",
    )
    rules = sample["protection_rules"]
    _require(isinstance(rules, list), f"{name} protection rules must be a list")
    by_type = {rule["type"]: rule for rule in rules}
    expected_types = {"branch_policy", "required_reviewers"}
    if expected["waitMinutes"]:
        expected_types.add("wait_timer")
    _require(len(rules) == len(by_type) and by_type.keys() == expected_types,
             f"{name} protection rule types differ from policy")
    required = by_type["required_reviewers"]
    _require(
        required["prevent_self_review"] is True
        and _reviewers(required["reviewers"], observed=True)
        == _reviewers(expected["reviewers"], observed=False),
        f"{name} reviewers or self-review protection differ",
    )
    timer = by_type.get("wait_timer", {}).get("wait_timer", 0)
    _require(type(timer) is int and timer == expected["waitMinutes"], f"{name} wait timer differs")
    if "can_admins_bypass" in sample:
        _require(sample["can_admins_bypass"] is False, f"{name} allows admin bypass")


def _ref_rule(listing, name, expected_type, expected_ref):
    rows = listing["branch_policies"]
    _require(
        type(listing["total_count"]) is int and listing["total_count"] == 1
        and isinstance(rows, list) and len(rows) == 1,
        f"{name} must have exactly one listed ref rule",
    )
    rule = rows[0]
    _require(rule["name"] == expected_ref and type(rule["id"]) is int and rule["id"] > 0,
             f"{name} ref rule differs from the reviewed name")
    if "type" in rule:
        _require(rule["type"] == expected_type, f"{name} ref type differs")
    return rule


def replay(directory, policy_path):
    policy, digest = _read(policy_path)
    _require(
        set(policy) == {"schema", "repository", "releaseTag", "environments"}
        and policy["schema"] == "certweaver.github-release-environments.v1"
        and isinstance(policy["repository"], str)
        and shared["REPOSITORY"].fullmatch(policy["repository"])
        and not {".", ".."} & set(policy["repository"].split("/"))
        and isinstance(policy["releaseTag"], str)
        and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", policy["releaseTag"]),
        "policy requires the exact repository and version release tag",
    )
    refs = {"staging-provenance": ("branch", "main"), "release": ("tag", policy["releaseTag"])}
    environments = policy["environments"]
    _require(isinstance(environments, dict) and environments.keys() == refs.keys(),
             "policy must describe both release environments")
    hashes, reviews = {}, {}
    for name, (ref_type, ref) in refs.items():
        expected = environments[name]
        _require(
            isinstance(expected, dict) and set(expected) == {"reviewers", "waitMinutes"}
            and type(expected["waitMinutes"]) is int and 0 <= expected["waitMinutes"] <= 43200,
            f"invalid {name} reviewer or wait policy",
        )
        url = f"https://api.github.com/repos/{policy['repository']}/environments/{name}"
        samples = {}
        for kind in ("environment-before", "refs-before", "refs-after", "environment-after"):
            filename = f"{name}/{kind}.json"
            samples[kind], hashes[filename] = _read(directory / filename)
        before, after = samples["environment-before"], samples["environment-after"]
        for sample in (before, after):
            _environment(sample, url, name, expected)
        first = _ref_rule(samples["refs-before"], name, ref_type, ref)
        last = _ref_rule(samples["refs-after"], name, ref_type, ref)
        _require(before == after and first == last, f"{name} settings changed between samples")
        reviews[name] = {
            "expectedRef": f"refs/{'heads' if ref_type == 'branch' else 'tags'}/{ref}",
            "environmentId": before["id"],
            "refRuleId": first["id"],
            "refTypeVerified": "type" in first,
            "adminBypassStatus": "DISABLED" if "can_admins_bypass" in before else "UNOBSERVED",
        }
    return {
        "status": "MATCHES_OBSERVABLE_REST_FIELDS",
        "repository": policy["repository"],
        "policySha256": digest,
        "originalSha256": hashes,
        "environments": reviews,
        "requiresHostedEvidenceReview": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshots", type=Path)
    parser.add_argument("--policy", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = replay(args.snapshots, args.policy)
    except InvalidEvidence as exc:
        print(f"ERROR: {exc}")
        return 2
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("ERROR: incomplete or malformed environment evidence")
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
