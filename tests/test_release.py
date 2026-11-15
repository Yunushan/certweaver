from __future__ import annotations

import hashlib
import io
import json
import os
import runpy
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml

from certweaver.registry import project_root

release_tools = runpy.run_path(str(project_root() / "scripts/check-release.py"))
workflow_tools = runpy.run_path(str(project_root() / "scripts/check-release-workflows.py"))
COMMIT = "a" * 40
TAG = "v0.1.0"


@pytest.fixture(autouse=True)
def fixture_checkout(monkeypatch):
    # Artifact fixtures are logic inputs, not a claim about this dirty checkout.
    monkeypatch.setitem(release_tools["check_release"].__globals__, "_checkout", lambda *_: None)


@pytest.mark.parametrize(
    "head,status,code", [("b" * 40, "", 0), (COMMIT, " M file", 0), (COMMIT, "", 1)]
)
def test_dirty_wrong_or_unreadable_checkout_is_rejected(monkeypatch, head, status, code):
    def run(command, **kwargs):
        return subprocess.CompletedProcess(
            command, code, head if command[1] == "rev-parse" else status
        )

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(ValueError, match="clean checkout"):
        release_tools["_checkout"](project_root(), COMMIT)


def test_clean_expected_checkout_is_accepted(monkeypatch):
    def run(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, COMMIT if command[1] == "rev-parse" else "")

    monkeypatch.setattr(subprocess, "run", run)
    assert release_tools["_checkout"](project_root(), COMMIT) is None


def checksums(directory):
    names = sorted(p for p in directory.iterdir() if p.name != "SHA256SUMS")
    (directory / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in names),
        encoding="utf-8",
    )


def artifacts(tmp_path):
    output = tmp_path / "dist"
    output.mkdir()
    metadata = b"Metadata-Version: 2.4\nName: certweaver\nVersion: 0.1.0\n"
    with zipfile.ZipFile(output / "certweaver-0.1.0-py3-none-any.whl", "w") as archive:
        archive.writestr("certweaver-0.1.0.dist-info/METADATA", metadata)
    with tarfile.open(output / "certweaver-0.1.0.tar.gz", "w:gz") as archive:
        info = tarfile.TarInfo("certweaver-0.1.0/PKG-INFO")
        info.size = len(metadata)
        archive.addfile(info, io.BytesIO(metadata))
    with tarfile.open(
        output / "certweaver-v0.1.0.tar.gz", "w:gz", pax_headers={"comment": COMMIT}
    ) as archive:
        archive.addfile(tarfile.TarInfo("certweaver-v0.1.0/README.md"), io.BytesIO(b""))
    with zipfile.ZipFile(output / "certweaver-v0.1.0.zip", "w") as archive:
        archive.writestr("certweaver-v0.1.0/README.md", b"fixture")
        archive.comment = COMMIT.encode()
    (output / "certweaver-v0.1.0.sbom.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [{"name": "certweaver", "type": "library"}],
            }
        ),
        encoding="utf-8",
    )
    checksums(output)
    return output


def test_release_handoff_accepts_complete_consistent_fixture(tmp_path):
    assert (
        release_tools["check_release"](
            artifacts(tmp_path), tag=TAG, commit=COMMIT, root=project_root()
        )
        == []
    )


@pytest.mark.parametrize(
    "change",
    [
        "tag",
        "commit",
        "tamper",
        "extra",
        "missing",
        "empty",
        "duplicate-hash",
        "missing-hash",
        "escape-hash",
        "bad-hash",
        "package-version",
        "zip-commit",
        "tar-commit",
        "zip-prefix",
        "tar-prefix",
        "empty-sbom",
        "invalid-sbom",
        "metadata-duplicate",
        "corrupt-wheel",
    ],
)
def test_release_handoff_rejects_invalid_artifacts(tmp_path, change):
    directory = artifacts(tmp_path)
    tag, commit = TAG, COMMIT
    wheel = directory / "certweaver-0.1.0-py3-none-any.whl"
    manifest = directory / "SHA256SUMS"
    if change == "tag":
        tag = "v9.9.9"
    elif change == "commit":
        commit = "main"
    elif change == "tamper":
        wheel.write_bytes(b"changed after checksum")
    elif change == "extra":
        (directory / "operator.env").write_text("must not publish")
    elif change == "missing":
        wheel.unlink()
    elif change == "empty":
        wheel.write_bytes(b"")
    elif change == "duplicate-hash":
        manifest.write_text(manifest.read_text() * 2)
    elif change == "missing-hash":
        manifest.write_text("\n".join(manifest.read_text().splitlines()[1:]))
    elif change == "escape-hash":
        manifest.write_text("a" * 64 + "  ../outside\n")
    elif change == "bad-hash":
        manifest.write_text("not a checksum\n")
    elif change in {"package-version", "metadata-duplicate"}:
        metadata = b"Name: certweaver\nVersion: 0.1.0\n"
        metadata += b"Version: 0.1.0\n" if change == "metadata-duplicate" else b"Version: 9.9.9\n"
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr("certweaver-0.1.0.dist-info/METADATA", metadata)
        checksums(directory)
    elif change in {"zip-commit", "zip-prefix"}:
        with zipfile.ZipFile(directory / "certweaver-v0.1.0.zip", "w") as archive:
            archive.writestr(
                "wrong/README" if change == "zip-prefix" else "certweaver-v0.1.0/README", "fixture"
            )
            archive.comment = ("b" * 40 if change == "zip-commit" else COMMIT).encode()
        checksums(directory)
    elif change in {"tar-commit", "tar-prefix"}:
        with tarfile.open(
            directory / "certweaver-v0.1.0.tar.gz",
            "w:gz",
            pax_headers={"comment": "b" * 40 if change == "tar-commit" else COMMIT},
        ) as archive:
            archive.addfile(
                tarfile.TarInfo(
                    "certweaver-v0.1.0evil/README"
                    if change == "tar-prefix"
                    else "certweaver-v0.1.0/README"
                ),
                io.BytesIO(b""),
            )
        checksums(directory)
    elif change in {"empty-sbom", "invalid-sbom"}:
        (directory / "certweaver-v0.1.0.sbom.cdx.json").write_text(
            "{}" if change == "empty-sbom" else "bad"
        )
        checksums(directory)
    elif change == "corrupt-wheel":
        wheel.write_bytes(b"not a zip archive")
        checksums(directory)
    assert release_tools["check_release"](directory, tag=tag, commit=commit, root=project_root())


@pytest.mark.parametrize("change", ["missing", "late", "public", "conditional", "missing-tools"])
def test_runner_owned_workspace_cannot_follow_or_weaken_privileged_checks(change):
    ci = workflow_tools["load"](project_root() / ".github/workflows/ci.yml")
    security = workflow_tools["load"](project_root() / ".github/workflows/security.yml")
    codeql = workflow_tools["load"](project_root() / ".github/workflows/codeql.yml")
    steps = ci["jobs"]["test"]["steps"]
    preparation = next(
        s for s in steps if s.get("name") == "Prepare private verification workspace"
    )
    if change == "missing":
        steps.remove(preparation)
    elif change == "late":
        steps.remove(preparation)
        steps.append(preparation)
    elif change == "public":
        preparation["run"] = "install -d -m 0777 .certweaver .certweaver/tools"
    elif change == "conditional":
        preparation["if"] = "false"
    else:
        preparation["run"] = "install -d -m 0700 .certweaver"
    assert workflow_tools["github_required_checks_contract"](ci, security, codeql)


def test_release_workflows_obey_dependency_and_privilege_contracts():
    assert workflow_tools["check_workflows"](project_root()) == []


@pytest.mark.parametrize("change", [
    "raw-files", "continue-on-error", "upload-first", "skip-dispatch-custody",
])
def test_github_originals_handoff_rejects_plaintext_or_missing_encryption(tmp_path, change):
    root = project_root()
    shutil.copytree(root / ".github/workflows", tmp_path / ".github/workflows")
    shutil.copyfile(root / ".gitlab-ci.yml", tmp_path / ".gitlab-ci.yml")
    (tmp_path / "ci").mkdir()
    shutil.copyfile(
        root / "ci/gitlab-consumer-bootstrap.py", tmp_path / "ci/gitlab-consumer-bootstrap.py"
    )
    path = tmp_path / ".github/workflows/release.yml"
    workflow = workflow_tools["load"](path)
    steps = workflow["jobs"]["build"]["steps"]
    retained = next(step for step in steps if step.get("with", {}).get("name") ==
                    "qualification-originals-encrypted")
    if change == "raw-files":
        retained["with"]["path"] = ".certweaver/release-qualification/*.json"
    elif change == "continue-on-error":
        retained["continue-on-error"] = "true"
    elif change == "skip-dispatch-custody":
        retained["if"] = "vars.RELEASE_EVIDENCE_AGE_RECIPIENT != ''"
    else:
        steps.remove(retained)
        steps.insert(0, retained)
    path.write_text(yaml.safe_dump(workflow), encoding="utf-8")
    assert "GitHub original evidence must use the separate encrypted upload" in (
        workflow_tools["check_workflows"](tmp_path)
    )


@pytest.mark.skipif(
    os.name != "posix" or not shutil.which("bash") or not shutil.which("git"),
    reason="Linux workflow shell and Git required",
)
def test_source_archives_match_across_ci_jobs_and_runner_time_zones(tmp_path):
    root = project_root()
    github = workflow_tools["load"](root / ".github/workflows/release.yml")["jobs"]["build"]
    gitlab = workflow_tools["load"](root / ".gitlab-ci.yml")
    jobs = [
        [step.get("run", "") for step in github["steps"]],
        gitlab["package"]["script"],
        gitlab["sign-release"]["script"],
    ]
    git_env = {
        **os.environ,
        "GIT_AUTHOR_DATE": "2026-01-15T01:02:04+00:00",
        "GIT_COMMITTER_DATE": "2026-01-15T01:02:04+00:00",
    }
    for arguments in (
        ["init", "-q"],
        ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", "commit", "-qm", "Test source archives", "--allow-empty"],
    ):
        subprocess.run(["git", *arguments], cwd=tmp_path, env=git_env, check=True)
    output = tmp_path / "dist"
    output.mkdir()
    baseline = {}
    for zone in ("UTC0", "EST5"):
        for commands in jobs:
            archive_commands = [command for command in commands if "git archive" in command]
            assert len(archive_commands) == 2
            for command in archive_commands:
                subprocess.run(
                    ["bash", "--noprofile", "--norc", "-ec", command],
                    cwd=tmp_path,
                    env={**git_env, "RELEASE_TAG": TAG, "CI_COMMIT_TAG": TAG, "TZ": zone},
                    check=True,
                )
            for suffix in ("tar.gz", "zip"):
                artifact = output / f"certweaver-{TAG}.{suffix}"
                content = artifact.read_bytes()
                assert content == baseline.setdefault(suffix, content)
                artifact.unlink()


@pytest.mark.skipif(os.name != "posix" or not shutil.which("bash"), reason="Linux workflow shell")
@pytest.mark.parametrize(("event", "ref", "expected", "version", "passed"), [
    ("workflow_dispatch", "refs/heads/main", COMMIT, TAG, True),
    ("workflow_dispatch", "refs/heads/main", "b" * 40, TAG, False),
    ("workflow_dispatch", "refs/heads/main", COMMIT[:12], TAG, False),
    ("workflow_dispatch", "refs/heads/other", COMMIT, TAG, False),
    ("workflow_dispatch", "refs/tags/v0.1.0", COMMIT, TAG, False),
    ("workflow_dispatch", "refs/heads/main", COMMIT, "v0.1.0\nother=changed", False),
    ("push", "refs/tags/v0.1.0", "", "", True),
    ("push", "refs/heads/main", "", "", False),
    ("pull_request", "refs/heads/main", COMMIT, TAG, False),
])
def test_release_admission_is_bound_to_exact_dispatch_or_tag(
    tmp_path, event, ref, expected, version, passed,
):
    workflow = workflow_tools["load"](project_root() / ".github/workflows/release.yml")
    shell = workflow["jobs"]["admit"]["steps"][0]["run"]
    output = tmp_path / "step-output"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", shell],
        env={
            **os.environ, "GITHUB_EVENT_NAME": event, "GITHUB_REF": ref, "GITHUB_SHA": COMMIT,
            "GITHUB_REF_NAME": ref.split("/")[-1], "GITHUB_OUTPUT": str(output),
            "EXPECTED_COMMIT": expected, "CANDIDATE_VERSION": version,
            "CERTWEAVER_EVIDENCE_RECIPIENT": "age1" + "a" * 58,
        },
        check=False,
    )
    assert (result.returncode == 0) is passed
    assert output.exists() is passed
    if passed:
        assert output.read_text() == f"version={TAG}\n"


@pytest.mark.skipif(os.name != "posix" or not shutil.which("bash"), reason="Linux workflow shell")
@pytest.mark.parametrize(("event", "recipient", "passed"), [
    ("workflow_dispatch", "", False),
    ("workflow_dispatch", "age1invalid", False),
    ("workflow_dispatch", "age1" + "a" * 58 + "\nextra", False),
    ("push", "", True),
])
def test_staging_dispatch_requires_custody_without_blocking_tag_builds(
    tmp_path, event, recipient, passed,
):
    workflow = workflow_tools["load"](project_root() / ".github/workflows/release.yml")
    command = workflow["jobs"]["admit"]["steps"][0]["run"]
    output = tmp_path / "step-output"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", command],
        env={
            **os.environ, "GITHUB_EVENT_NAME": event, "GITHUB_SHA": COMMIT,
            "GITHUB_REF": "refs/tags/v0.1.0" if event == "push" else "refs/heads/main",
            "GITHUB_REF_NAME": TAG if event == "push" else "main", "GITHUB_OUTPUT": str(output),
            "EXPECTED_COMMIT": COMMIT, "CANDIDATE_VERSION": TAG,
            "CERTWEAVER_EVIDENCE_RECIPIENT": recipient,
        },
        capture_output=True, text=True, check=False,
    )
    assert (result.returncode == 0) is passed
    assert output.exists() is passed
    if not passed:
        assert "Set RELEASE_EVIDENCE_AGE_RECIPIENT" in result.stdout
        assert "extra" not in result.stdout


@pytest.mark.parametrize("change", [
    "push-publishes-dispatch", "staging-can-publish", "different-build", "mutable-checkout",
    "skip-freshness", "without-signer-digest", "raw-evidence-upload", "hidden-bundle-upload",
    "skip-admission-custody",
])
def test_staging_attestation_cannot_cross_release_boundaries(change):
    workflow = workflow_tools["load"](project_root() / ".github/workflows/release.yml")
    jobs = workflow["jobs"]
    staging = jobs["attest-staging"]
    steps = staging["steps"]
    if change == "push-publishes-dispatch":
        del jobs["publish"]["if"]
    elif change == "staging-can-publish":
        staging["permissions"]["contents"] = "write"
    elif change == "different-build":
        steps[2]["with"]["artifact-ids"] = "${{ inputs.expected_commit }}"
    elif change == "mutable-checkout":
        steps[0]["with"]["ref"] = "main"
    elif change == "skip-freshness":
        steps[4]["if"] = "false"
    elif change == "without-signer-digest":
        steps[6]["run"] = steps[6]["run"].replace('--signer-digest "$GITHUB_SHA" ', "")
    elif change == "hidden-bundle-upload":
        steps[7]["with"]["path"] = ".certweaver/release-handoff/staging-provenance.jsonl"
    elif change == "skip-admission-custody":
        step = jobs["admit"]["steps"][0]
        step["run"] = "\n".join(
            line for line in step["run"].splitlines()
            if 'CERTWEAVER_EVIDENCE_RECIPIENT' not in line
        )
    else:
        steps[7]["with"]["path"] = ".certweaver/release-handoff/release-evidence/*"
    assert workflow_tools["github_staging_provenance_contract"](workflow)


@pytest.mark.skipif(os.name != "posix" or not shutil.which("bash"), reason="Linux workflow shell")
@pytest.mark.parametrize("scenario", ["verified", "rejected", "empty-bundle"])
def test_staging_bundle_reaches_runner_temp_only_after_verification(tmp_path, scenario):
    staging = workflow_tools["load"](project_root() / ".github/workflows/release.yml")[
        "jobs"
    ]["attest-staging"]
    _, verify, upload = staging["steps"][-3:]
    handoff = tmp_path / ".certweaver" / "release-handoff"
    (handoff / "dist").mkdir(parents=True)
    (handoff / "release-evidence").mkdir()
    for name in (
        "dist/candidate.whl", "dist/candidate.tar.gz", "release-evidence/qualification.json",
    ):
        (handoff / name).write_text("fixture")
    bundle = tmp_path / "bundle.jsonl"
    bundle.write_bytes(b"" if scenario == "empty-bundle" else b"synthetic bundle\n")
    runner_temp = tmp_path / "runner temp"
    runner_temp.mkdir()
    gh = tmp_path / "gh"
    gh.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$3" >> "$VERIFIED"\n'
        '[ "$3" != "$REJECTED" ]\n',
    )
    gh.chmod(0o700)
    calls = tmp_path / "verified.txt"
    child = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", verify["run"]],
        env={
            **os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
            "RUNNER_TEMP": str(runner_temp), "BUNDLE_PATH": str(bundle),
            "GITHUB_REPOSITORY": "fixture/certweaver", "GITHUB_SHA": COMMIT,
            "GITHUB_REF": "refs/heads/main", "VERIFIED": str(calls),
            "REJECTED": "dist/candidate.whl" if scenario == "rejected" else "",
        },
        cwd=handoff,
        check=False,
    )
    output = Path(upload["with"]["path"].replace("${{ runner.temp }}", str(runner_temp)))
    assert output.parent == runner_temp
    assert (child.returncode == 0) is (scenario == "verified")
    assert output.exists() is (scenario == "verified")
    if output.exists():
        assert output.read_bytes() == bundle.read_bytes()
        assert output.stat().st_mode & 0o777 == 0o600
    observed = calls.read_text().splitlines()
    assert observed == (
        ["dist/candidate.tar.gz", "dist/candidate.whl"] if scenario == "rejected" else
        ["dist/candidate.tar.gz", "dist/candidate.whl", "release-evidence/qualification.json"]
    )


@pytest.mark.parametrize(
    "change",
    [
        "missing-identity",
        "merge-ref",
        "mutable-ref",
        "conditional-checkout",
        "step-override",
        "merge-build",
        "merge-reproduction",
        "wrong-fallback",
    ],
)
def test_pr_package_receipts_cannot_silently_use_a_different_commit(tmp_path, change):
    root = project_root()
    shutil.copytree(root / ".github", tmp_path / ".github")
    shutil.copyfile(root / ".gitlab-ci.yml", tmp_path / ".gitlab-ci.yml")
    (tmp_path / "ci").mkdir()
    shutil.copyfile(
        root / "ci/gitlab-consumer-bootstrap.py", tmp_path / "ci/gitlab-consumer-bootstrap.py"
    )
    assert workflow_tools["check_workflows"](tmp_path) == []
    path = tmp_path / ".github/workflows/ci.yml"
    document = workflow_tools["load"](path)
    job = document["jobs"]["installed-package"]
    checkout = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout@"))
    if change == "missing-identity":
        del job["env"]
    elif change in {"merge-ref", "mutable-ref"}:
        checkout["with"]["ref"] = "${{ github.sha }}" if change == "merge-ref" else "main"
    elif change == "conditional-checkout":
        checkout["if"] = "false"
    elif change == "step-override":
        job["steps"][-1]["env"] = {"PACKAGE_COMMIT": "main"}
    elif change == "wrong-fallback":
        job["env"]["PACKAGE_COMMIT"] = "${{ github.event.pull_request.base.sha || github.sha }}"
    else:
        script = (
            "build-package.py" if change == "merge-build" else "check-package-reproducibility.py"
        )
        step = next(s for s in job["steps"] if script in s.get("run", ""))
        step["run"] = step["run"].replace("$PACKAGE_COMMIT", "$GITHUB_SHA")
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    assert workflow_tools["check_workflows"](tmp_path)


@pytest.mark.parametrize(
    "change",
    [
        "missing",
        "name",
        "test-dependency",
        "package-dependency",
        "always",
        "allowed-failure",
        "step-allowed-failure",
        "successful-exit",
        "weakened-condition",
        "matrix",
        "token",
        "shell",
        "security-name",
        "codeql-name",
    ],
)
def test_required_check_contexts_and_aggregate_cannot_be_bypassed(tmp_path, change):
    root = project_root()
    shutil.copytree(root / ".github/workflows", tmp_path / ".github/workflows")
    shutil.copyfile(root / ".gitlab-ci.yml", tmp_path / ".gitlab-ci.yml")
    (tmp_path / "ci").mkdir()
    shutil.copyfile(
        root / "ci/gitlab-consumer-bootstrap.py", tmp_path / "ci/gitlab-consumer-bootstrap.py"
    )
    assert workflow_tools["check_workflows"](tmp_path) == []
    path = tmp_path / ".github/workflows/ci.yml"
    document = workflow_tools["load"](path)
    gate = document["jobs"]["required-ci"]
    if change == "missing":
        del document["jobs"]["required-ci"]
    elif change == "name":
        gate["name"] = "different name"
    elif change.endswith("-dependency"):
        gate["needs"].remove("test" if change == "test-dependency" else "installed-package")
    elif change == "always":
        del gate["if"]
    elif change == "allowed-failure":
        gate["continue-on-error"] = True
    elif change == "step-allowed-failure":
        gate["steps"][0]["continue-on-error"] = True
    elif change == "successful-exit":
        gate["steps"][0]["run"] = "exit 0"
    elif change == "weakened-condition":
        gate["steps"][0]["if"] = gate["steps"][0]["if"].replace(" || ", " && ")
    elif change == "matrix":
        gate["strategy"] = {"matrix": {"variant": ["a", "b"]}}
    elif change == "token":
        gate["permissions"] = {"contents": "write"}
    elif change == "shell":
        document["defaults"] = {"run": {"shell": "bash {0} || true"}}
    else:
        path = tmp_path / (
            ".github/workflows/security.yml"
            if change == "security-name"
            else ".github/workflows/codeql.yml"
        )
        document = workflow_tools["load"](path)
        document["jobs"]["scan" if change == "security-name" else "analyze"]["name"] = (
            "different name"
        )
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    assert workflow_tools["check_workflows"](tmp_path)


@pytest.mark.parametrize(
    "change",
    [
        "missing-security",
        "missing-quality",
        "missing-codeql",
        "publish-no-build",
        "build-write",
        "global-write",
        "always-publish",
        "allow-build-failure",
        "early-sbom-upload",
        "artifact-name",
        "ignore-digest",
        "skip-handoff",
        "skip-provenance",
        "wrong-source",
        "qualification-conditional",
        "qualification-allowed-failure",
        "qualification-removed",
        "qualification-source",
        "upload-before-qualification",
        "gitlab-qualification-removed",
        "gitlab-public-artifacts",
        "missing-codeql-scan",
        "gitlab-allow-failure",
        "gitlab-skip-security",
        "evidence-not-retained",
        "evidence-verification-removed",
        "evidence-wrong-source",
        "evidence-not-attested",
        "evidence-provenance-skipped",
        "evidence-published",
        "publisher-missing-consumer-bundle",
        "publisher-can-ignore-missing-assets",
        "publisher-wrong-target",
        "publisher-alternate-tag",
        "gitlab-evidence-not-retained",
        "gitlab-evidence-not-verified",
        "handoff-overwrites-checkout",
        "handoff-untrusted-script",
        "evidence-untrusted-script",
        "evidence-wrong-directory",
        "publisher-extra-write",
        "publisher-remote-bundle",
        "publisher-api-lookup",
        "publisher-verifies-different-bundle",
        "publisher-wrong-signer-digest",
        "publisher-wrong-source-ref",
        "publisher-self-hosted",
        "publisher-ignores-verification-failure",
        "unlocked-ci-deps",
        "isolated-build-resolution",
        "unlocked-release-deps",
        "conditional-lock-install",
        "gitlab-unlocked-dev",
        "gitlab-unlocked-build",
        "reproduction-removed",
        "reproduction-skipped",
        "reproduction-nonblocking",
        "reproduction-wrong-source",
        "gitlab-reproduction-removed",
        "adapter-download-removed",
        "adapter-download-conditional",
        "adapter-inventory-removed",
        "gitlab-adapter-download-removed",
        "container-gate-removed",
        "container-gate-conditional",
        "gitlab-container-gate-removed",
        "controller-gate-removed",
        "controller-gate-conditional",
        "gitlab-controller-gate-removed",
        "git-gate-removed",
        "git-gate-conditional",
        "gitlab-git-gate-removed",
        "chart-gate-removed",
        "chart-gate-conditional",
        "gitlab-chart-gate-removed",
        "helm-installer-removed",
        "health-gate-removed",
        "health-gate-conditional",
        "gitlab-health-gate-removed",
        "version-gate-removed",
        "version-gate-conditional",
        "gitlab-version-gate-removed",
        "export-gate-removed",
        "export-gate-conditional",
        "gitlab-export-gate-removed",
    ],
)
def test_broken_workflow_cannot_pass_release_contract(tmp_path, change):
    root = project_root()
    shutil.copytree(root / ".github/workflows", tmp_path / ".github/workflows")
    shutil.copyfile(root / ".gitlab-ci.yml", tmp_path / ".gitlab-ci.yml")
    (tmp_path / "ci").mkdir()
    shutil.copyfile(
        root / "ci/gitlab-consumer-bootstrap.py", tmp_path / "ci/gitlab-consumer-bootstrap.py"
    )
    assert workflow_tools["check_workflows"](tmp_path) == []
    path = tmp_path / ".github/workflows/release.yml"
    document = workflow_tools["load"](path)
    jobs = document["jobs"]
    build, publish = jobs["build"], jobs["publish"]
    if change.startswith("missing-") and change != "missing-codeql-scan":
        build["needs"].remove(change.removeprefix("missing-"))
    elif change == "publish-no-build":
        publish["needs"] = []
    elif change == "build-write":
        build["permissions"]["contents"] = "write"
    elif change == "publisher-extra-write":
        publish["permissions"]["deployments"] = "write"
    elif change == "publisher-self-hosted":
        publish["runs-on"] = "self-hosted"
    elif change == "global-write":
        document["permissions"]["contents"] = "write"
    elif change == "always-publish":
        publish["if"] = "always()"
    elif change == "allow-build-failure":
        build["continue-on-error"] = "true"
    if change == "early-sbom-upload":
        build["steps"].append(
            {
                "uses": "anchore/sbom-action@e22c389904149dbc22b58101806040fa8d37a610",
                "with": {"upload-release-assets": "true"},
            }
        )
    if change == "evidence-not-retained":
        next(s for s in build["steps"] if s.get("id") == "upload")["with"]["path"] = "dist/*"
    if change == "unlocked-release-deps":
        next(s for s in build["steps"] if "install-python-deps.py" in s.get("run", ""))["run"] = (
            "pip install . build"
        )
    reproduction = next(
        s for s in build["steps"] if "check-package-reproducibility.py" in s.get("run", "")
    )
    if change == "reproduction-removed":
        build["steps"].remove(reproduction)
    elif change == "reproduction-skipped":
        reproduction["if"] = "false"
    elif change == "reproduction-nonblocking":
        reproduction["continue-on-error"] = "true"
    elif change == "reproduction-wrong-source":
        reproduction["run"] = reproduction["run"].replace("$GITHUB_SHA", "main")
    if change == "evidence-verification-removed":
        publish["steps"] = [
            s for s in publish["steps"] if "scripts/release-evidence.py" not in s.get("run", "")
        ]
    qualification = next(
        step for step in build["steps"] if "qualify-release.py dist" in step.get("run", "")
    )
    if change == "qualification-conditional":
        qualification["if"] = "false"
    elif change == "qualification-allowed-failure":
        qualification["continue-on-error"] = "true"
    elif change == "qualification-removed":
        build["steps"].remove(qualification)
    elif change == "qualification-source":
        qualification["run"] = qualification["run"].replace("$GITHUB_SHA", "main")
    elif change == "upload-before-qualification":
        build["steps"].remove(qualification)
        build["steps"].append(qualification)
    for step in publish["steps"]:
        if (
            "scripts/release-evidence.py" in step.get("run", "")
            and change == "evidence-wrong-source"
        ):
            step["run"] = step["run"].replace("$GITHUB_SHA", "main")
        if (
            step.get("uses", "").startswith("actions/attest-build-provenance@")
            and change == "evidence-not-attested"
        ):
            step["with"]["subject-path"] = "dist/*"
        if (
            "gh attestation verify" in step.get("run", "")
            and change == "evidence-provenance-skipped"
        ):
            step["run"] = step["run"].replace(" release-evidence/qualification.json;", ";")
        if step.get("uses", "").startswith("softprops/action-gh-release@"):
            if change == "evidence-published":
                step["with"]["files"] += "release-evidence/*\n"
            elif change == "publisher-missing-consumer-bundle":
                step["with"]["files"] = ".certweaver/release-handoff/dist/*"
            elif change == "publisher-can-ignore-missing-assets":
                step["with"]["fail_on_unmatched_files"] = "false"
            elif change == "publisher-wrong-target":
                step["with"]["target_commitish"] = "main"
            elif change == "publisher-alternate-tag":
                step["with"]["tag_name"] = "v100.0.0"
        if step.get("uses", "").startswith("actions/download-artifact@"):
            if change == "handoff-overwrites-checkout":
                step["with"]["path"] = "."
            if change == "artifact-name":
                step["with"].pop("artifact-ids")
            if change == "ignore-digest":
                step["with"]["digest-mismatch"] = "warn"
        if "scripts/check-release.py" in step.get("run", ""):
            if change == "handoff-untrusted-script":
                step["run"] = step["run"].replace(
                    '"$GITHUB_WORKSPACE/scripts/check-release.py"', "scripts/check-release.py"
                )
            if change == "skip-handoff":
                step["if"] = "false"
            if change == "wrong-source":
                step["run"] = step["run"].replace("$GITHUB_SHA", "main")
        if "scripts/release-evidence.py" in step.get("run", ""):
            if change == "evidence-untrusted-script":
                step["run"] = step["run"].replace(
                    '"$GITHUB_WORKSPACE/scripts/release-evidence.py"', "scripts/release-evidence.py"
                )
            elif change == "evidence-wrong-directory":
                step["working-directory"] = "."
        if "gh attestation verify" in step.get("run", "") and change == "skip-provenance":
            step["run"] = "echo skipped"
        if "gh attestation verify" in step.get("run", ""):
            if change == "publisher-remote-bundle":
                step["env"]["BUNDLE_PATH"] = "downloaded.jsonl"
            elif change == "publisher-api-lookup":
                step["run"] = step["run"].replace(' --bundle "$release_bundle"', "")
            elif change == "publisher-verifies-different-bundle":
                step["run"] = step["run"].replace(
                    '--bundle "$release_bundle"', '--bundle "$BUNDLE_PATH"',
                )
            elif change == "publisher-wrong-signer-digest":
                step["run"] = step["run"].replace(
                    '--signer-digest "$GITHUB_SHA"', "--signer-digest main",
                )
            elif change == "publisher-wrong-source-ref":
                step["run"] = step["run"].replace('--source-ref "$GITHUB_REF"', "--source-ref main")
            elif change == "publisher-ignores-verification-failure":
                step["run"] = step["run"].replace(
                    "--deny-self-hosted-runners", "--deny-self-hosted-runners || true",
                )
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    if (
        change.startswith(
            (
                "container-",
                "controller-gate-",
                "git-gate-",
                "chart-gate-",
                "health-gate-",
                "version-gate-",
                "export-gate-",
            )
        )
        or change == "helm-installer-removed"
    ):
        path = tmp_path / ".github/workflows/ci.yml"
        ci = workflow_tools["load"](path)
        steps = ci["jobs"]["test"]["steps"]
        script = (
            "check-controller-preflight.py"
            if change.startswith("controller-gate-")
            else "check-kubeconfig-export.py"
            if change.startswith("export-gate-")
            else "check-cluster-versions.py"
            if change.startswith("version-gate-")
            else "check-cluster-health.py"
            if change.startswith("health-gate-")
            else "check-git-acquisition.py"
            if change.startswith("git-gate-")
            else "check-chart-acquisition.py"
            if change.startswith("chart-gate-")
            else "install-ci-tool.py helm"
            if change == "helm-installer-removed"
            else "check-container-configuration.py"
        )
        if change.endswith("-conditional"):
            next(s for s in steps if script in s.get("run", ""))["if"] = "false"
        else:
            ci["jobs"]["test"]["steps"] = [s for s in steps if script not in s.get("run", "")]
        path.write_text(yaml.safe_dump(ci), encoding="utf-8")
    if change.startswith("adapter-"):
        path = tmp_path / ".github/workflows/ci.yml"
        ci = workflow_tools["load"](path)
        script = (
            "check-adapter-acquisition.py"
            if change == "adapter-inventory-removed"
            else "check-adapter-download.py"
        )
        steps = ci["jobs"]["test"]["steps"]
        if change == "adapter-download-conditional":
            next(s for s in steps if script in s.get("run", ""))["if"] = "false"
        else:
            ci["jobs"]["test"]["steps"] = [s for s in steps if script not in s.get("run", "")]
        path.write_text(yaml.safe_dump(ci), encoding="utf-8")
    if change in {"unlocked-ci-deps", "isolated-build-resolution", "conditional-lock-install"}:
        path = tmp_path / ".github/workflows/ci.yml"
        ci = workflow_tools["load"](path)
        if change == "isolated-build-resolution":
            next(
                s
                for s in ci["jobs"]["installed-package"]["steps"]
                if s.get("run", "").startswith("python scripts/build-package.py ")
            )["run"] = "python -m build"
        else:
            step = next(
                s
                for s in ci["jobs"]["test"]["steps"]
                if "install-python-deps.py" in s.get("run", "")
            )
            if change == "unlocked-ci-deps":
                step["run"] = "pip install -e '.[dev]'"
            else:
                step["if"] = "false"
        path.write_text(yaml.safe_dump(ci), encoding="utf-8")
    if change == "missing-codeql-scan":
        path = tmp_path / ".github/workflows/codeql.yml"
        codeql = workflow_tools["load"](path)
        codeql["jobs"]["analyze"]["steps"] = [
            s
            for s in codeql["jobs"]["analyze"]["steps"]
            if not s.get("uses", "").startswith("github/codeql-action/analyze@")
        ]
        path.write_text(yaml.safe_dump(codeql), encoding="utf-8")
    if change.startswith("gitlab-"):
        path = tmp_path / ".gitlab-ci.yml"
        gitlab = workflow_tools["load"](path)
        if change == "gitlab-allow-failure":
            gitlab["secret-scan"]["allow_failure"] = "true"
        elif change == "gitlab-qualification-removed":
            gitlab["package"]["script"] = [
                c for c in gitlab["package"]["script"] if "qualify-release.py" not in c
            ]
        elif change == "gitlab-public-artifacts":
            gitlab["package"]["artifacts"]["access"] = "all"
        elif change == "gitlab-evidence-not-retained":
            gitlab["package"]["artifacts"]["paths"] = ["dist/"]
        elif change == "gitlab-evidence-not-verified":
            gitlab["package"]["script"] = [
                s for s in gitlab["package"]["script"] if "release-evidence.py" not in s
            ]
        elif change == "gitlab-unlocked-dev":
            gitlab["default"]["before_script"][0] = "pip install -e '.[dev]'"
        elif change == "gitlab-unlocked-build":
            gitlab["package"]["before_script"][-1] = "pip install . build"
        elif change == "gitlab-reproduction-removed":
            gitlab["package"]["script"] = [
                s
                for s in gitlab["package"]["script"]
                if "check-package-reproducibility.py" not in s
            ]
        elif change == "gitlab-adapter-download-removed":
            gitlab["lint-test"]["script"] = [
                s for s in gitlab["lint-test"]["script"] if "check-adapter-download.py" not in s
            ]
        elif change == "gitlab-container-gate-removed":
            gitlab["lint-test"]["script"] = [
                s
                for s in gitlab["lint-test"]["script"]
                if "check-container-configuration.py" not in s
            ]
        elif change == "gitlab-controller-gate-removed":
            gitlab["lint-test"]["script"] = [
                s for s in gitlab["lint-test"]["script"] if "check-controller-preflight.py" not in s
            ]
        elif change == "gitlab-git-gate-removed":
            gitlab["lint-test"]["script"] = [
                s for s in gitlab["lint-test"]["script"] if "check-git-acquisition.py" not in s
            ]
        elif change == "gitlab-chart-gate-removed":
            gitlab["lint-test"]["script"] = [
                s for s in gitlab["lint-test"]["script"] if "check-chart-acquisition.py" not in s
            ]
        elif change == "gitlab-health-gate-removed":
            gitlab["lint-test"]["script"] = [
                s for s in gitlab["lint-test"]["script"] if "check-cluster-health.py" not in s
            ]
        elif change == "gitlab-export-gate-removed":
            gitlab["lint-test"]["script"] = [
                s for s in gitlab["lint-test"]["script"] if "check-kubeconfig-export.py" not in s
            ]
        elif change == "gitlab-version-gate-removed":
            gitlab["lint-test"]["script"] = [
                s for s in gitlab["lint-test"]["script"] if "check-cluster-versions.py" not in s
            ]
        else:
            gitlab["package"]["needs"] = ["lint-test"]
        path.write_text(yaml.safe_dump(gitlab), encoding="utf-8")
    assert workflow_tools["check_workflows"](tmp_path)
