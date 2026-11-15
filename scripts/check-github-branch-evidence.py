#!/usr/bin/env python3
"""Replay snapshots of GitHub classic branch protection, with no provider writes."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import quote


class InvalidEvidence(ValueError):
    """The supplied observation could not prove the reviewed branch settings."""


FILES = ("branch-before.json", "protection.json", "commit.json", "branch-after.json")
LIMIT = 8 * 1024 * 1024
CHECK_ID = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def _require(condition, message):
    if not condition:
        raise InvalidEvidence(message)


def _unique(pairs):
    record = dict(pairs)
    _require(len(record) == len(pairs), "duplicate JSON key")
    return record


def _read(path, *, expected_type=dict):
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    _require(0 < len(raw) <= LIMIT, "missing or oversized JSON input")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    _require(isinstance(value, expected_type), f"{path.name} has an unexpected JSON type")
    return value, hashlib.sha256(raw).hexdigest()


def _checks(entries):
    _require(isinstance(entries, list) and entries, "required checks must be listed")
    result = {}
    for entry in entries:
        context, app_id = entry["context"], entry["app_id"]
        _require(
            isinstance(context, str) and context and context == context.strip()
            and context not in result and type(app_id) is int and app_id > 0,
            "required checks need unique contexts and specific GitHub App IDs",
        )
        result[context] = app_id
    return result


def _branch_target(policy):
    _require(set(policy) == {"schema", "repository", "branch", "commit", "checks", "reviews"}
             and policy["schema"] == "certweaver.github-branch-policy.v1", "invalid branch policy")
    repository = policy["repository"]
    branch = policy["branch"]
    commit = policy["commit"]
    _require(
        isinstance(repository, str) and REPOSITORY.fullmatch(repository)
        and all(part not in {".", ".."} for part in repository.split("/"))
        and isinstance(branch, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}", branch)
        and isinstance(commit, str) and CHECK_ID.fullmatch(commit),
        "policy requires an exact repository, simple branch and immutable commit",
    )
    return repository, branch, commit, _checks(policy["checks"])


def replay_check_runs(snapshot_path, policy_path):
    """Compare a complete latest check-run response with the reviewed provider pairs."""
    policy, policy_hash = _read(policy_path)
    repository, branch, commit, approved_checks = _branch_target(policy)
    snapshot, snapshot_hash = _read(snapshot_path)
    runs = snapshot["check_runs"]
    count = snapshot["total_count"]
    _require(isinstance(runs, list) and type(count) is int and count == len(runs) < 100,
             "check-run snapshot must fit in one complete page")
    base = f"https://api.github.com/repos/{repository.lower()}/check-runs/"
    matches = {context: [] for context in approved_checks}
    observed_ids = set()
    for run in runs:
        identity, name = run["id"], run["name"]
        _require(
            type(identity) is int and identity > 0 and identity not in observed_ids
            and isinstance(name, str) and name
            and run["head_sha"] == commit and str(run["url"]).lower() == base + str(identity),
            "check run has a duplicate ID or differs from the reviewed repository and commit",
        )
        observed_ids.add(identity)
        app = run.get("app")
        if (name in matches and isinstance(app, dict) and type(app.get("id")) is int
                and app["id"] == approved_checks[name]):
            matches[name].append({
                "id": identity, "status": run["status"], "conclusion": run["conclusion"],
            })
    results = {}
    for context, records in matches.items():
        if not records:
            state = "MISSING"
        elif all(
            row["status"] == "completed" and row["conclusion"] == "success" for row in records
        ):
            state = "SUCCESS"
        else:
            state = "PENDING_OR_NON_SUCCESS"
        results[context] = {"appId": approved_checks[context], "state": state, "runs": records}
    return {
        "schema": "certweaver.github-check-run-replay.v1",
        "repository": repository, "branch": branch, "commit": commit,
        "policySha256": policy_hash, "checkRunsSha256": snapshot_hash, "checks": results,
        "status": (
            "OBSERVED_REQUIRED_CHECK_RUNS_SUCCESS"
            if all(record["state"] == "SUCCESS" for record in results.values())
            else "REQUIRED_CHECK_RUN_EVIDENCE_INCOMPLETE"
        ),
    }


def replay(directory, policy_path):
    policy, policy_hash = _read(policy_path)
    repository, branch, commit, approved_checks = _branch_target(policy)
    reviews = policy["reviews"]
    review_keys = {
        "dismiss_stale_reviews", "require_code_owner_reviews", "require_last_push_approval",
        "required_approving_review_count",
    }
    _require(isinstance(reviews, dict) and reviews.keys() == review_keys
             and all(type(reviews[key]) is bool for key in review_keys - {
                 "required_approving_review_count",
             })
             and type(reviews["required_approving_review_count"]) is int
             and 0 <= reviews["required_approving_review_count"] <= 6,
             "invalid approved pull request review policy")

    by_file = {name: _read(directory / name) for name in FILES}
    before, rule, signed, after = (by_file[name][0] for name in FILES)
    base_url = f"https://api.github.com/repos/{repository.lower()}"
    protection_url = f"{base_url}/branches/{quote(branch, safe='')}/protection"
    commit_url = f"{base_url}/commits/{commit}"
    for sample in (before, after):
        _require(
            sample["name"] == branch and sample["protected"] is True
            and sample["commit"]["sha"] == commit
            and str(sample["commit"]["url"]).lower() == commit_url,
            "both protected branch samples must identify the reviewed commit",
        )
    _require(str(rule["url"]).lower() == protection_url.lower()
             and str(signed["url"]).lower() == commit_url,
             "provider evidence has the wrong repository, branch or commit URL")
    verification = signed["commit"]["verification"]
    _require(signed["sha"] == commit and verification["verified"] is True
             and verification["reason"] == "valid", "release commit signature is not verified")

    checks = rule["required_status_checks"]
    _require(checks["strict"] is True and _checks(checks["checks"]) == approved_checks,
             "strict checks or their GitHub App providers differ from the reviewed policy")
    if "contexts" in checks:
        contexts = checks["contexts"]
        _require(isinstance(contexts, list) and sorted(contexts) == sorted(approved_checks),
                 "legacy required status contexts differ from the reviewed policy")
    for name, expected in (
        ("enforce_admins", True), ("required_signatures", True), ("required_linear_history", True),
        ("required_conversation_resolution", True), ("allow_force_pushes", False),
        ("allow_deletions", False),
    ):
        _require(rule[name]["enabled"] is expected, f"required protection differs: {name}")

    pr = rule["required_pull_request_reviews"]
    _require(all(type(pr[key]) is type(value) and pr[key] == value
                 for key, value in reviews.items()), "pull request review settings differ")
    bypass = pr.get("bypass_pull_request_allowances", {})
    _require(isinstance(bypass, dict) and set(bypass) <= {"users", "teams", "apps"}
             and all(value == [] for value in bypass.values()),
             "pull request bypass allowances detected")
    return {
        "schema": "certweaver.github-branch-replay.v1", "repository": repository, "branch": branch,
        "commit": commit, "policySha256": policy_hash,
        "originalSha256": {name: by_file[name][1] for name in FILES},
        "requiredCheckProviders": approved_checks, "pullRequestReviewPolicy": reviews,
        "status": "MATCHES_CLASSIC_BRANCH_POLICY",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshots", type=Path, help="Directory or single check-run response")
    parser.add_argument("--policy", type=Path, required=True, help="Reviewed branch policy")
    parser.add_argument(
        "--check-runs", action="store_true", help="Replay exact-head check runs only"
    )
    args = parser.parse_args()
    try:
        result = (
            replay_check_runs(args.snapshots, args.policy) if args.check_runs
            else replay(args.snapshots, args.policy)
        )
    except InvalidEvidence as exc:
        print(f"ERROR: {exc}")
        return 2
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("ERROR: incomplete or malformed branch evidence")
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if result["status"] == "REQUIRED_CHECK_RUN_EVIDENCE_INCOMPLETE" else 0


if __name__ == "__main__":
    raise SystemExit(main())
