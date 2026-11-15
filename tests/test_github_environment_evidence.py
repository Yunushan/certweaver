"""Replay documented GitHub response shapes without calling GitHub."""

import json
import runpy

import pytest

from certweaver.registry import project_root

REPOSITORY = "Yunushan/certweaver"


@pytest.mark.parametrize("fault", [
    None, "undocumented-fields-absent", "wrong-repo", "self-review", "wrong-reviewer",
    "extra-rule", "enabled-bypass", "wrong-ref-type", "extra-ref", "before-after-drift",
])
def test_replay_environment_policy(tmp_path, fault):
    script = project_root() / "scripts/check-github-environment-evidence.py"
    verifier = runpy.run_path(str(script))
    policy = {
        "schema": "certweaver.github-release-environments.v1",
        "repository": REPOSITORY,
        "releaseTag": "v1.2.3",
        "environments": {
            name: {"reviewers": [{"type": "User", "id": 12}], "waitMinutes": 0}
            for name in ("staging-provenance", "release")
        },
    }
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    for name, kind, ref in [
        ("staging-provenance", "branch", "main"),
        ("release", "tag", "v1.2.3"),
    ]:
        directory = tmp_path / name
        directory.mkdir()
        sample = {
            "name": name, "url": f"https://api.github.com/repos/{REPOSITORY}/environments/{name}",
            "id": 42, "updated_at": "2026-11-14T10:00:00Z",
            "deployment_branch_policy": {
                "protected_branches": False, "custom_branch_policies": True,
            },
            "protection_rules": [
                {"type": "branch_policy"},
                {"type": "required_reviewers", "prevent_self_review": True,
                 "reviewers": [{"type": "User", "reviewer": {"id": 12}}]},
            ],
            "can_admins_bypass": False,
        }
        rule = {"id": 11, "name": ref, "type": kind}
        listing = {"total_count": 1, "branch_policies": [rule]}
        if fault == "undocumented-fields-absent":
            del rule["type"]
            del sample["can_admins_bypass"]
        if name == "release":
            if fault == "wrong-repo":
                sample["url"] = sample["url"].replace(REPOSITORY, "other/certweaver")
            elif fault == "self-review":
                sample["protection_rules"][1]["prevent_self_review"] = False
            elif fault == "wrong-reviewer":
                sample["protection_rules"][1]["reviewers"][0]["reviewer"]["id"] = 13
            elif fault == "extra-rule":
                sample["protection_rules"].append({"type": "custom"})
            elif fault == "enabled-bypass":
                sample["can_admins_bypass"] = True
            elif fault == "wrong-ref-type":
                rule["type"] = "branch"
            elif fault == "extra-ref":
                listing["total_count"] = 2
        for moment in ("before", "after"):
            if moment == "after" and name == "release" and fault == "before-after-drift":
                rule["id"] = 27
            (directory / f"environment-{moment}.json").write_text(
                json.dumps(sample), encoding="utf-8",
            )
            (directory / f"refs-{moment}.json").write_text(json.dumps(listing), encoding="utf-8")
    if fault not in {None, "undocumented-fields-absent"}:
        with pytest.raises(verifier["InvalidEvidence"]):
            verifier["replay"](tmp_path, policy_path)
        return
    report = verifier["replay"](tmp_path, policy_path)
    assert report["status"] == "MATCHES_OBSERVABLE_REST_FIELDS"
    assert report["requiresHostedEvidenceReview"]
    assert len(report["originalSha256"]) == 8
    assert report["environments"]["release"]["expectedRef"] == "refs/tags/v1.2.3"
    for result in report["environments"].values():
        assert result["refTypeVerified"] == (fault is None)
        assert result["adminBypassStatus"] == ("DISABLED" if fault is None else "UNOBSERVED")
