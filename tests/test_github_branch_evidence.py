"""Replay classic GitHub repository protection records without provider access."""

import hashlib
import json
import runpy

import pytest

from certweaver.registry import project_root

SCRIPT = project_root() / "scripts/check-github-branch-evidence.py"
COMMIT = "a" * 40
BASE = "https://api.github.com/repos/example/repository"


@pytest.mark.parametrize(("fault", "message"), [
    (None, ""),
    ("head-moved", "both protected branch samples"),
    ("wrong-repo", "wrong repository"),
    ("wrong-branch-url", "both protected branch samples"),
    ("unsigned", "signature is not verified"),
    ("wrong-provider", "App providers differ"),
    ("any-provider", "specific GitHub App IDs"),
    ("loose-checks", "strict checks"),
    ("duplicate-provider", "unique contexts"),
    ("force-push", "allow_force_pushes"),
    ("no-admin", "enforce_admins"),
    ("last-push", "review settings differ"),
    ("owner-bypass", "bypass allowances"),
    ("absent-pr-rule", "incomplete or malformed"),
])
def test_branch_snapshot_replay(tmp_path, fault, message, monkeypatch, capsys):
    helpers = runpy.run_path(str(SCRIPT))
    policy = {
        "schema": "certweaver.github-branch-policy.v1",
        "repository": "Example/Repository", "branch": "main", "commit": COMMIT,
        "checks": [{"context": "CI / test", "app_id": 15368}],
        "reviews": {
            "dismiss_stale_reviews": True, "require_code_owner_reviews": False,
            "require_last_push_approval": False, "required_approving_review_count": 0,
        },
    }
    commit_url = f"{BASE}/commits/{COMMIT}"
    branch = {
        "name": "main", "protected": True, "commit": {"sha": COMMIT, "url": commit_url},
    }
    after = {**branch, "commit": {**branch["commit"]}}
    signed = {
        "url": commit_url, "sha": COMMIT,
        "commit": {"verification": {"verified": True, "reason": "valid"}},
    }
    rule = {
        "url": f"{BASE}/branches/main/protection",
        "required_status_checks": {
            "strict": True, "checks": [dict(policy["checks"][0])], "contexts": ["CI / test"],
        },
        "required_pull_request_reviews": {**policy["reviews"]},
        **{name: {"enabled": True} for name in (
            "enforce_admins", "required_signatures", "required_linear_history",
            "required_conversation_resolution",
        )},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
    }
    checks = rule["required_status_checks"]
    if fault == "head-moved":
        after["commit"]["sha"] = "b" * 40
    elif fault == "wrong-repo":
        rule["url"] = f"{BASE}-other/branches/main/protection"
    elif fault == "wrong-branch-url":
        branch["commit"]["url"] = f"{BASE}-other/commits/{COMMIT}"
    elif fault == "unsigned":
        signed["commit"]["verification"]["verified"] = False
    elif fault in {"wrong-provider", "any-provider"}:
        checks["checks"][0]["app_id"] = 1 if fault == "wrong-provider" else -1
    elif fault == "loose-checks":
        checks["strict"] = False
    elif fault == "duplicate-provider":
        checks["checks"].append(dict(checks["checks"][0]))
    elif fault == "force-push":
        rule["allow_force_pushes"]["enabled"] = True
    elif fault == "no-admin":
        rule["enforce_admins"]["enabled"] = False
    elif fault == "last-push":
        rule["required_pull_request_reviews"]["require_last_push_approval"] = True
    elif fault == "owner-bypass":
        rule["required_pull_request_reviews"]["bypass_pull_request_allowances"] = {"users": ["u"]}
    elif fault == "absent-pr-rule":
        del rule["required_pull_request_reviews"]
    originals = {
        "branch-before.json": branch, "branch-after.json": after,
        "commit.json": signed, "protection.json": rule,
    }
    for name, value in {**originals, "policy.json": policy}.items():
        (tmp_path / name).write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setattr("sys.argv", [str(SCRIPT), str(tmp_path), "--policy",
                                     str(tmp_path / "policy.json")])
    assert helpers["main"]() == (0 if fault is None else 2)
    output = capsys.readouterr().out
    if fault is None:
        report = json.loads(output)
        assert report["status"] == "MATCHES_CLASSIC_BRANCH_POLICY"
        assert report["requiredCheckProviders"] == {"CI / test": 15368}
        assert report["commit"] == COMMIT
        assert report["originalSha256"] == {
            name: hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
            for name in originals
        }
    else:
        assert message in output


@pytest.mark.parametrize(("case", "expected"), [
    ("success", "SUCCESS"),
    ("failed", "PENDING_OR_NON_SUCCESS"),
    ("ambiguous", "PENDING_OR_NON_SUCCESS"),
    ("skipped", "PENDING_OR_NON_SUCCESS"),
    ("wrong-app", "MISSING"),
    ("wrong-repo", None),
    ("wrong-head", None),
    ("incomplete-page", None),
    ("duplicate-id", None),
])
def test_exact_commit_check_run_replay(tmp_path, case, expected, monkeypatch, capsys):
    helpers = runpy.run_path(str(SCRIPT))
    policy = {
        "schema": "certweaver.github-branch-policy.v1",
        "repository": "Example/Repository", "branch": "main", "commit": COMMIT,
        "checks": [{"context": "CI / test", "app_id": 15368}], "reviews": {},
    }
    run = {
        "id": 1, "head_sha": COMMIT, "url": f"{BASE}/check-runs/1", "name": "CI / test",
        "status": "completed", "conclusion": "success", "app": {"id": 15368},
    }
    runs = [run]
    if case == "failed":
        run["conclusion"] = "failure"
    elif case == "ambiguous":
        runs.append({**run, "id": 2, "url": f"{BASE}/check-runs/2", "status": "in_progress"})
    elif case == "skipped":
        run["conclusion"] = "skipped"
    elif case == "wrong-app":
        run["app"]["id"] = 1
    elif case == "wrong-repo":
        run["url"] = f"{BASE}-other/check-runs/1"
    elif case == "wrong-head":
        run["head_sha"] = "b" * 40
    elif case == "duplicate-id":
        runs.append(run.copy())
    snapshot = {"check_runs": runs, "total_count": 101 if case == "incomplete-page" else len(runs)}
    policy_file, snapshot_file = tmp_path / "policy.json", tmp_path / "check-runs.json"
    policy_file.write_text(json.dumps(policy), encoding="utf-8")
    snapshot_file.write_text(json.dumps(snapshot), encoding="utf-8")
    monkeypatch.setattr("sys.argv", [
        str(SCRIPT), str(snapshot_file), "--policy", str(policy_file), "--check-runs",
    ])
    assert helpers["main"]() == (0 if case == "success" else 2)
    output = capsys.readouterr().out
    if expected is None:
        assert output.startswith("ERROR:")
    else:
        report = json.loads(output)
        assert report["checks"]["CI / test"]["state"] == expected
        assert report["checkRunsSha256"] == hashlib.sha256(snapshot_file.read_bytes()).hexdigest()
