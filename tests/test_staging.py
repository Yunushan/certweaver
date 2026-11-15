"""Synthetic intake fixtures test data inspection, never deployment or real approval."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
import yaml

from certweaver import cli, staging, staging_deployment
from certweaver.config import load_config, required_deployment_secret_files
from certweaver.enterprise import (
    Approval,
    canonical_digest,
    evaluate_enterprise,
    run_authorization_digest,
)
from certweaver.errors import ConfigurationError
from certweaver.registry import project_root
from certweaver.render import inventory_from_config, write_inventory
from certweaver.staging_inventory import verify_effective_inventory
from certweaver.staging_source import SOURCE_GROUPS, source_fingerprints
from certweaver.staging_source import _manifest as read_staging_blob_batch
from certweaver.staging_source import _tree_members as staging_tree_members


def save(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.mark.parametrize("name", ["attempt.json", "receipt.json"])
def test_staging_records_publish_complete_json_once(tmp_path, monkeypatch, name):
    path = tmp_path / name
    observed = []
    link = os.link

    def publish(source, destination):
        assert source.parent.parent == tmp_path
        assert destination == path
        observed.append((path.exists(), json.loads(source.read_bytes())))
        link(source, destination)

    synced = []
    monkeypatch.setattr(staging_deployment.os, "link", publish)
    monkeypatch.setattr(staging_deployment, "_sync_directory", synced.append)
    staging_deployment._write_receipt(path, {"status": "recorded"})
    with pytest.raises(FileExistsError):
        staging_deployment._write_receipt(path, {"status": "replacement"})
    assert observed == [(False, {"status": "recorded"}), (True, {"status": "replacement"})]
    assert json.loads(path.read_bytes()) == {"status": "recorded"}
    assert synced == [tmp_path]
    assert list(tmp_path.iterdir()) == [path]


def test_staging_receipt_write_error_leaves_no_visible_record(tmp_path, monkeypatch):
    path = tmp_path / "receipt.json"

    def interrupted(pending, raw):
        pending.write_bytes(raw[:7])
        assert not path.exists()
        raise OSError("fixture write failed")

    monkeypatch.setattr(staging_deployment, "_write_snapshot", interrupted)
    with pytest.raises(OSError, match="fixture write failed"):
        staging_deployment._write_receipt(path, {"status": "fixture"})
    assert not list(tmp_path.iterdir())


@pytest.fixture
def effective_inventory_fixture(monkeypatch):
    monkeypatch.setattr(
        staging, "verify_effective_inventory",
        lambda raw, expected: (canonical_digest(expected), "fixture-ansible"),
    )


@pytest.mark.skipif(
    os.name != "posix" or importlib.util.find_spec("ansible") is None,
    reason="requires the controller Ansible package",
)
@pytest.mark.parametrize("example", [
    "rke2-ha", "k3s-ha", "existing-kubernetes", "existing-kubernetes-single",
    "standalone", "raw", "docker", "windows",
])
def test_real_ansible_resolves_reviewed_inventory_in_isolation(tmp_path, monkeypatch, example):
    config = load_config(project_root() / "examples" / "configs" / f"{example}.yml")
    expected = inventory_from_config(config)
    inventory = write_inventory(config, tmp_path / "inventory.yml")
    malicious = tmp_path / "replacement.yml"
    malicious.write_text("all: {hosts: {unapproved: {ansible_host: 203.0.113.12}}}\n")
    monkeypatch.setenv("ANSIBLE_INVENTORY", str(malicious))
    monkeypatch.setenv("ANSIBLE_INVENTORY_ENABLED", "script")
    overlay = tmp_path / "group_vars"
    overlay.mkdir()
    (overlay / "all.yml").write_bytes(b"ansible_connection: local\n")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    digest, version = verify_effective_inventory(inventory.read_bytes(), expected)
    assert len(digest) == 64 and version
    with pytest.raises(ConfigurationError, match="differs from the reviewed inventory"):
        verify_effective_inventory(malicious.read_bytes(), expected)


@pytest.mark.skipif(
    os.name != "posix" or importlib.util.find_spec("ansible") is None,
    reason="requires the controller Ansible package",
)
def test_real_parser_refuses_target_changes_and_unparseable_inventory(tmp_path):
    config = load_config(project_root() / "examples/configs/rke2-ha.yml")
    expected = inventory_from_config(config)
    inventory = write_inventory(config, tmp_path / "inventory.yml").read_bytes()
    first_host = next(iter(expected["all"]["children"]["cluster_servers"]["hosts"].values()))
    expected_address = first_host["ansible_host"].encode()
    variants = [
        (inventory.replace(expected_address, b"203.0.113.12"), "differs"),
        (b"plugin: inventory_that_must_not_run\n", "could not resolve"),
    ]
    for supplied, message in variants:
        with pytest.raises(ConfigurationError, match=message):
            verify_effective_inventory(supplied, expected)


@pytest.fixture
def packet(tmp_path):
    root = staging.initialize_staging(tmp_path / "packet")
    assessment = json.loads((root / "assessment.json").read_text())
    inputs = json.loads((root / "staging-inputs.json").read_text())
    config = tmp_path / "config.yml"
    config.write_bytes((project_root() / "config/certweaver.example.yml").read_bytes())
    loaded = load_config(config)
    inventory = tmp_path / "inventory.yml"
    rendered = inventory_from_config(loaded)
    write_inventory(loaded, inventory)
    subject = assessment["subject"]
    for field, value in subject.items():
        if value is None:
            subject[field] = "fixture-identifier"
        elif isinstance(value, list):
            subject[field] = ["controlled:fixture"]
    subject.update(
        assuranceClaim="EXISTING_SERVICE_OPERATION",
        deploymentProfileId=loaded["metadata"]["name"],
        gitCommit="a" * 40,
        workingTreePatchSha256=None,
        configSha256=hashlib.sha256(config.read_bytes()).hexdigest(),
        selectedAdapters=loaded["spec"]["adapters"]["enabled"],
        declaredExclusions=[],
        releaseArtifacts=[
            {
                "artifactId": "fixture-wheel",
                "kind": "wheel",
                "sha256": "b" * 64,
                "location": "controlled:artifact",
                "provenanceRef": "controlled:provenance",
            }
        ],
    )
    for field in [
        "environmentFingerprint",
        "deploymentResourcesSha256",
        "pipelineDefinitionSha256",
        "packagingDefinitionSha256",
    ]:
        subject[field] = "c" * 64
    for value in assessment["approvedObjectives"].values():
        value.update(
            target="1",
            unitAndWindow="fixture units per 1 hour",
            measurementRef="controlled:method",
            ownerApprovalRef="controlled:objective",
        )
    for value in assessment["conditionalGateDecisions"].values():
        value.update(
            active=False,
            rationale="Synthetic input-lint fixture only",
            reviewApprovalRef="controlled:applicability",
        )
    for value in assessment["controls"].values():
        value.update(
            accountableOwnerRef="actor:owner",
            implementationAuthorRef="actor:maker",
            verifierRef="actor:verifier",
        )
    for group, fields in staging.REFERENCE_GROUPS.items():
        inputs[group] = dict.fromkeys(fields, "controlled:fixture")
    inputs["deployment"].update(
        mode=loaded["spec"]["mode"], renderedInventorySha256=canonical_digest(rendered)
    )
    start = datetime.now(UTC) + timedelta(days=1)
    inputs["execution"].update(
        windowStart=start.isoformat(), windowEnd=(start + timedelta(hours=1)).isoformat()
    )
    for role, value in inputs["authorities"].items():
        value.update(actorRef="actor:" + role, deputyRef="deputy:" + role)
    for value in inputs["controlPlans"].values():
        value.update(independentReviewerRef="actor:reviewer", procedureRef="controlled:procedure")
    save(root / "assessment.json", assessment)
    save(root / "staging-inputs.json", inputs)
    return root, assessment, inputs, config, inventory


def inspect(packet, **options):
    root, assessment, inputs, config, inventory = packet
    save(root / "assessment.json", assessment)
    save(root / "staging-inputs.json", inputs)
    return staging.check_staging(root, config_path=config, inventory_path=inventory, **options)


def test_initialize_contains_the_entire_frozen_contract_and_refuses_overwrite(tmp_path):
    root = staging.initialize_staging(tmp_path / "new")
    assert len(list(root.iterdir())) == 6
    plan = json.loads((root / "control-plan.json").read_text())
    approvals = json.loads((root / "approval-checklist.json").read_text())
    assert len(plan["controls"]) == 100
    assert len(plan["releaseGates"]) == 12
    assert len(approvals["scopePurposesBeforeObservation"]) == 33
    assert approvals["executionPurposeBeforeObservation"] == "staging:execution"
    assert len(approvals["reviewPurposesAfterObservation"]) == 418
    assert len(approvals["finalAssurancePurposes"]) == 118
    assert "control:EVD-04:level:4" in approvals["reviewPurposesAfterObservation"]
    if os.name == "posix":
        assert root.stat().st_mode & 0o777 == 0o700
        assert all(path.stat().st_mode & 0o777 == 0o600 for path in root.iterdir())
    original = (root / "assessment.json").read_bytes()
    with pytest.raises(FileExistsError):
        staging.initialize_staging(root)
    assert (root / "assessment.json").read_bytes() == original


def test_blank_package_reports_missing_inputs_without_awarding_authority(tmp_path):
    report = staging.check_staging(staging.initialize_staging(tmp_path / "blank"))
    assert report["status"] == "INPUTS_INCOMPLETE"
    assert report["controlCount"] == 100 and report["objectiveCount"] == 24
    assert report["conditionalDecisionCount"] == 8
    assert not report["executionAuthorized"] and report["enterprisePointsAwarded"] == 0
    assert any(
        i["path"] == "/assessment/approvedObjectives/apiAvailability/target"
        for i in report["issues"]
    )
    assert any(i["path"] == "/inputs/controlPlans/EVD-04/procedureRef" for i in report["issues"])


def test_complete_synthetic_input_never_supplies_execution_or_production_authority(
    packet, monkeypatch
):
    def forbidden(*args, **kwargs):
        pytest.fail("Offline inspection attempted external execution")

    monkeypatch.setattr("urllib.request.urlopen", forbidden)
    monkeypatch.setattr("subprocess.run", forbidden)
    report = inspect(packet)
    assert report["issues"] == []
    assert report["inputsComplete"]
    assert report["status"] == "INPUTS_COMPLETE_AUTHORIZATION_UNVERIFIED"
    assert report["executionAuthorized"] is False
    assert report["productionDecision"] == "NOT_APPROVED"
    score = evaluate_enterprise(packet[0] / "assessment.json")
    assert score.verified_points == 0 and not score.complete


@pytest.mark.parametrize(
    "change",
    [
        "missing-control",
        "extra-control",
        "unknown-field",
        "bad-type",
        "missing-objective",
        "wrong-catalogue",
        "missing-assignment",
    ],
)
def test_incomplete_and_changed_structure_is_rejected(packet, change):
    _, assessment, inputs, _, _ = packet
    if change == "missing-control":
        del assessment["controls"]["PKI-01"]
    elif change == "extra-control":
        assessment["controls"]["FAKE-01"] = assessment["controls"]["PKI-01"]
    elif change == "unknown-field":
        inputs["execution"]["trustAll"] = True
    elif change == "bad-type":
        inputs["access"]["secretSystemRef"] = {"PRIVATE-MARKER": "do not echo"}
    elif change == "missing-objective":
        del assessment["approvedObjectives"]["recoveryTimeObjective"]
    elif change == "wrong-catalogue":
        inputs["catalogueSha256"] = "d" * 64
    else:
        del inputs["controlPlans"]["GOV-01"]
    report = inspect(packet)
    assert not report["inputsComplete"]
    assert "PRIVATE-MARKER" not in json.dumps(report)


@pytest.mark.parametrize(
    "change",
    [
        "unset",
        "placeholder",
        "no-number",
        "same-reviewer",
        "same-deputy",
        "undecided",
        "changed-criterion",
        "working-patch",
        "bad-window",
        "no-zone",
        "past-window",
        "missing-provenance",
    ],
)
def test_inconsistent_planning_inputs_are_blocked(packet, change):
    _, assessment, inputs, _, _ = packet
    if change == "unset":
        inputs["access"]["transportAccessRef"] = None
    elif change == "placeholder":
        inputs["access"]["secretSystemRef"] = "TODO"
    elif change == "no-number":
        assessment["approvedObjectives"]["apiAvailability"]["target"] = "excellent"
    elif change == "same-reviewer":
        inputs["controlPlans"]["GOV-01"]["independentReviewerRef"] = "actor:maker"
    elif change == "same-deputy":
        record = inputs["authorities"]["securityOwner"]
        record["deputyRef"] = record["actorRef"]
    elif change == "undecided":
        assessment["conditionalGateDecisions"]["SEC-11"]["active"] = None
    elif change == "changed-criterion":
        assessment["controls"]["DR-01"]["criteriaResults"]["AC-01"]["criterion"] = "Skip restore"
    elif change == "working-patch":
        assessment["subject"]["workingTreePatchSha256"] = "c" * 64
    elif change == "bad-window":
        inputs["execution"]["windowEnd"] = inputs["execution"]["windowStart"]
    elif change == "no-zone":
        inputs["execution"]["windowEnd"] = "2050-01-01T12:00:00"
    elif change == "past-window":
        inputs["execution"].update(
            windowStart="2000-01-01T00:00:00Z", windowEnd="2000-01-02T00:00:00Z"
        )
    else:
        assessment["subject"]["releaseArtifacts"][0]["provenanceRef"] = None
    assert not inspect(packet)["inputsComplete"]


@pytest.mark.parametrize(
    "change",
    [
        "config",
        "inventory",
        "mode",
        "profile",
        "adapter",
        "missing-config",
        "invalid-config",
        "invalid-inventory",
        "config-too-large",
    ],
)
def test_explicit_local_targets_and_subject_are_bound(packet, change, monkeypatch):
    _, assessment, inputs, config, inventory = packet
    if change == "config":
        assessment["subject"]["configSha256"] = "f" * 64
    elif change == "inventory":
        value = yaml.safe_load(inventory.read_text())
        value["all"]["vars"]["unexpected"] = "changed"
        inventory.write_text(yaml.safe_dump(value))
    elif change == "mode":
        inputs["deployment"]["mode"] = "standalone"
    elif change == "profile":
        assessment["subject"]["deploymentProfileId"] = "different-profile"
    elif change == "adapter":
        assessment["subject"]["selectedAdapters"] = ["step-ca"]
    elif change == "missing-config":
        config.unlink()
    elif change == "invalid-config":
        config.write_text("spec: {mode: invalid}")
    elif change == "invalid-inventory":
        inventory.write_text("[invalid")
    else:
        original = staging._check_config

        def bounded(*args, **kwargs):
            monkeypatch.setattr(staging, "MAX_DOCUMENT_BYTES", 10)
            return original(*args, **kwargs)

        monkeypatch.setattr(staging, "_check_config", bounded)
    assert not inspect(packet)["inputsComplete"]


def select_step_ca_image(packet, pin, *, mirrored=True):
    _, assessment, inputs, config, inventory = packet
    data = load_config(config)
    data.pop("__source_path__")
    adapters = data["spec"]["adapters"]
    adapters["enabled"].append("step-ca")
    adapters["versions"].update(step_ca_chart="1.30.1", step_ca_image=pin)
    adapters["checksums"]["step_ca_chart"] = (
        "sha256:1a211cfa59eab3bea4712a7b344e8c8e8714ee784655b6ba36d9689870044c03"
    )
    options = adapters["options"]["step-ca"]
    options["existingCA"] = True
    if mirrored:
        options["imageRepository"] = "registry.example.invalid/approved/step-ca"
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    assessment["subject"].update(
        selectedAdapters=adapters["enabled"],
        configSha256=hashlib.sha256(config.read_bytes()).hexdigest(),
    )
    data = load_config(config)
    inputs["deployment"]["renderedInventorySha256"] = canonical_digest(inventory_from_config(data))
    write_inventory(data, inventory)


@pytest.mark.parametrize(("pin", "mirrored", "affected"), [
    ("a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270", False, True),
    ("a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270", True, True),
    ("e9e8fa3262bf37b130962ffddbf6a64ac188f0bbb80959cf3ddc04c6bf294c3d", False, True),
    ("cd40a75c146503873298645201c675a4fc24c28e1265042073b6834df1cd5b07", True, True),
    ("b" * 64, True, False),
])
def test_staging_rejects_known_vulnerable_step_ca_image_bytes(packet, pin, mirrored, affected):
    select_step_ca_image(packet, f"sha256:{pin}", mirrored=mirrored)
    report = inspect(packet)
    findings = [issue for issue in report["issues"] if "CVE-2026-116587" in issue["reason"]]
    assert bool(findings) is affected
    assert report["inputsComplete"] is not affected, report["issues"]
    assert not report["executionAuthorized"]


def test_staging_launch_requires_step_ca_oci_metadata(packet, effective_inventory_fixture):
    select_step_ca_image(packet, "sha256:" + "b" * 64)
    packet[1]["subject"]["assuranceClaim"] = "PRODUCTION_LAUNCH"
    report = inspect(packet)
    assert any("--step-ca-oci-blobs" in issue["reason"] for issue in report["issues"])
    assert not report["inputsComplete"]
    assert not report["executionAuthorized"]


@pytest.mark.parametrize(("case", "reason"), [
    ("index", None),
    ("direct", None),
    ("shared-base", None),
    ("wrapped", "CVE-2026-116587"),
    ("repacked", "CVE-2026-116587"),
    ("recompressed-with-extra-layers", "CVE-2026-116587"),
    ("retained-layer", "CVE-2026-116587"),
    ("missing-child", "cannot read OCI blob"),
    ("tampered-config", "OCI blob digest or size mismatch"),
    ("wrong-size", "OCI blob digest or size mismatch"),
    ("wrong-platform", "OCI image configuration platform mismatch"),
    ("missing-platform", "Malformed Step CA OCI metadata"),
    ("duplicate-platform", "ambiguous Linux platform manifests"),
])
def test_staging_step_ca_oci_image_selection(packet, tmp_path, capsys, case, reason):
    directory = tmp_path / "oci"
    directory.mkdir()
    manifest_type = "application/vnd.oci.image.manifest.v1+json"

    def blob(value, kind):
        raw = json.dumps(value).encode()
        digest = hashlib.sha256(raw).hexdigest()
        (directory / digest).write_bytes(raw)
        return {"digest": f"sha256:{digest}", "size": len(raw), "mediaType": kind}

    def manifest(arch, diff_ids, *, layer_digests=None):
        config = blob({
            "os": "linux", "architecture": arch, "config": {"Labels": {"rebuilt": "true"}},
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
        }, "application/vnd.oci.image.config.v1+json")
        descriptor = blob({
            "mediaType": manifest_type, "schemaVersion": 2, "config": config,
            "layers": [{"digest": digest} for digest in (
                layer_digests if layer_digests is not None
                else ["sha256:" + f"{number:064x}" for number in range(len(diff_ids))]
            )],
        }, manifest_type)
        return {**descriptor, "platform": {"os": "linux", "architecture": arch}}, config

    diff_ids = ["sha256:" + "1" * 64]
    layer_digests = None
    if case == "repacked":
        # Original Step CA 0.30.2 linux/amd64 uncompressed layers, with a new config and manifest.
        diff_ids = ["sha256:" + digest for digest in (
            "989e799e634906e94dc9a5ee2ee26fc92ad260522990f26e707861a5f52bf64e",
            "105759fd365094ec21e43b4b4e45b4278aa7e097b287a83ce7ec23bb2c3b65f2",
            "ad05aaa3eda5ef99e8c443be755ecd0daa23794e80dfad30a69da222ee87bdb6",
            "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
            "d9da11ad4fe99e26a717837fe8b5c4c1e173c585a328f20a9601170f66c80e98",
            "a04a640b340c92d1ee4b1d8b8d0589743327a70cfabcbd85f17518e9d945f472",
            "37c95edaada3ce0031fd7088286848022a1c9e728293a8781c131da301a2e866",
        )]
    elif case == "recompressed-with-extra-layers":
        diff_ids += [
            "sha256:d9da11ad4fe99e26a717837fe8b5c4c1e173c585a328f20a9601170f66c80e98",
            "sha256:" + "a" * 64,
        ]
    elif case == "retained-layer":
        layer_digests = ["sha256:f19dea81e0af6255cb52700a24ca2dec7ff42c12c20486f1bd6e7fac5c735db3"]
    elif case == "shared-base":
        diff_ids = [
            "sha256:989e799e634906e94dc9a5ee2ee26fc92ad260522990f26e707861a5f52bf64e",
            "sha256:37c95edaada3ce0031fd7088286848022a1c9e728293a8781c131da301a2e866",
        ]
    amd, amd_config = manifest("amd64", diff_ids, layer_digests=layer_digests)
    arm, _ = manifest("arm64", ["sha256:" + "2" * 64])
    descriptors = [amd, arm, {
        "mediaType": manifest_type, "digest": "sha256:" + "f" * 64, "size": 20,
        "platform": {"os": "unknown", "architecture": "unknown"},
    }]
    if case == "wrapped":
        arm["digest"] = (
            "sha256:cd40a75c146503873298645201c675a4fc24c28e1265042073b6834df1cd5b07"
        )
    elif case == "missing-child":
        (directory / arm["digest"].split(":")[1]).unlink()
    elif case == "tampered-config":
        (directory / amd_config["digest"].split(":")[1]).write_bytes(b"{}")
    elif case == "wrong-size":
        amd["size"] += 1
    elif case == "wrong-platform":
        descriptors = [amd]
        amd["platform"]["architecture"] = "arm64"
    elif case == "missing-platform":
        amd.pop("platform")
    elif case == "duplicate-platform":
        descriptors.append(amd.copy())

    index_type = "application/vnd.oci.image.index.v1+json"
    selected = amd if case == "direct" else blob({
        "mediaType": index_type, "schemaVersion": 2, "manifests": descriptors,
    }, index_type)
    select_step_ca_image(packet, selected["digest"])
    if case == "index":
        root, assessment, inputs, config, inventory = packet
        save(root / "assessment.json", assessment)
        save(root / "staging-inputs.json", inputs)
        args = cli.build_parser().parse_args([
            "staging-check", str(root), "--config", str(config), "--inventory", str(inventory),
            "--step-ca-oci-blobs", str(directory), "--json",
        ])
        assert args.func(args) == 0
        report = json.loads(capsys.readouterr().out)
    else:
        report = inspect(packet, step_ca_oci_blobs=directory)
    assert not report["executionAuthorized"]
    if reason:
        assert any(reason in issue["reason"] for issue in report["issues"]), report["issues"]
        assert not report["inputsComplete"]
        assert "stepCaImageSelection" not in report
    else:
        assert report["inputsComplete"], report["issues"]
        assert report["stepCaImageSelection"]["imageDigest"] == selected["digest"]
        assert set(report["stepCaImageSelection"]["platforms"]) == (
            {"amd64"} if case == "direct" else {"amd64", "arm64"}
        )


@pytest.mark.parametrize("change", [
    "duplicate-config", "duplicate-inventory", "anchor", "merge", "tag", "non-string-key",
    "yaml-date", "template", "group-overlay", "host-overlay", "group-order", "host-order",
])
def test_staging_refuses_ambiguous_or_overridden_inventory_before_authority(packet, change):
    root, assessment, _, config, inventory = packet
    path = "/localInventory"
    if change == "duplicate-config":
        original = config.read_text(encoding="utf-8")
        config.write_text("spec: {mode: standalone}\n" + original, encoding="utf-8")
        assessment["subject"]["configSha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
        path = "/localConfig"
    elif change in {"group-overlay", "host-overlay"}:
        overlay = inventory.parent / ("group_vars" if change == "group-overlay" else "host_vars")
        overlay.mkdir()
        (overlay / "all.yml").write_text("ansible_host: 192.0.2.42\n", encoding="utf-8")
    elif change in {"group-order", "host-order"}:
        data = yaml.safe_load(inventory.read_bytes())
        groups = data["all"]["children"]
        if change == "group-order":
            data["all"]["children"] = dict(reversed(list(groups.items())))
        else:
            hosts = groups["cluster_servers"]["hosts"]
            groups["cluster_servers"]["hosts"] = dict(reversed(list(hosts.items())))
        inventory.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    else:
        raw = inventory.read_text(encoding="utf-8")
        value = {
            "duplicate-inventory": "  vars: {ansible_host: 192.0.2.42}\n",
            "anchor": "  extra: &fixture {}\n",
            "merge": "  <<: {vars: {ansible_host: 192.0.2.42}}\n",
            "tag": "  extra: !!str hidden\n",
            "non-string-key": "  true: hidden\n",
            "yaml-date": "  extra: 2026-11-01\n",
            "template": '  extra: "{{ lookup(\'env\', \'FIXTURE\') }}"\n',
        }[change]
        inventory.write_text(raw.replace("all:\n", "all:\n" + value, 1), encoding="utf-8")

    class FailIfCalled:
        def approval(self, *args, **kwargs):
            pytest.fail("ambiguous staging inputs must never reach the authority")

    save(root / "assessment.json", assessment)
    report = staging.check_staging(
        root, config_path=config, inventory_path=inventory, backend=FailIfCalled(),
    )
    assert not report["inputsComplete"]
    assert "executionAuthorizationSha256" not in report
    assert any(issue["path"] == path for issue in report["issues"])
    assert "192.0.2.42" not in json.dumps(report)


def test_staging_rejects_inventory_symlink(packet):
    path = packet[4]
    target = path.with_name("actual.yaml")
    path.rename(target)
    try:
        path.symlink_to(target)
    except OSError:
        pytest.skip("inventory symlink unavailable on this platform")
    assert not inspect(packet)["inputsComplete"]


@pytest.mark.parametrize("name", ["rke2-[01:03]", "localhost", "all", "cluster_servers"])
def test_staging_refuses_ansible_pattern_and_reserved_host_aliases(packet, name):
    _, assessment, inputs, config, inventory = packet
    loaded = load_config(config)
    loaded.pop("__source_path__")
    loaded["spec"]["platform"]["nodes"][0]["name"] = name
    config.write_text(yaml.safe_dump(loaded, sort_keys=False), encoding="utf-8")
    assessment["subject"]["configSha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
    rendered = inventory_from_config(load_config(config))
    inputs["deployment"]["renderedInventorySha256"] = canonical_digest(rendered)
    write_inventory(load_config(config), inventory)
    report = inspect(packet)
    assert not report["inputsComplete"]
    assert any("literal, nonreserved" in issue["reason"] for issue in report["issues"])


@pytest.mark.parametrize("body", ['{"x":1,"x":2}', '{"x":NaN}', "[]", "{broken"])
def test_malformed_json_is_rejected_without_payload_disclosure(tmp_path, body):
    path = tmp_path / "private.json"
    path.write_text(body)
    with pytest.raises(ConfigurationError, match="Cannot read staging package JSON"):
        staging._read(path)


def test_input_binding_changes_with_target_but_not_approval_locator(packet):
    first = inspect(packet)
    packet[2]["execution"]["authorizationRef"] = "controlled:new-locator"
    second = inspect(packet)
    assert first["inputPackageSha256"] == second["inputPackageSha256"]
    packet[2]["topology"]["backupTargetRef"] = "controlled:different-target"
    assert second["inputPackageSha256"] != inspect(packet)["inputPackageSha256"]


class StagingAuthorityFixture:
    def __init__(self, report, inputs, moment):
        self.expected = report
        self.inputs = inputs
        self.moment = moment
        self.calls = []
        self.mutation = None

    def approval(self, reference, *, purpose, payload_sha256, now):
        self.calls.append(purpose)
        assert now == self.moment
        execution = purpose == staging.EXECUTION_PURPOSE
        key = "executionAuthorizationSha256" if execution else "scopeSha256"
        if payload_sha256 != self.expected[key] or purpose == self.mutation:
            return None
        actor = "actor:changeAuthority" if execution else "actor:serviceOwner"
        if self.mutation == "unauthorized-actor":
            actor = "actor:operator"
        approved = self.moment - timedelta(minutes=10 if execution else 20)
        expires = datetime.fromisoformat(self.inputs["execution"]["windowEnd"])
        if self.mutation == "short-expiry":
            expires -= timedelta(minutes=1)
        if self.mutation == "after-start" and execution:
            approved = self.moment - timedelta(minutes=1)
        if self.mutation == "late-prerequisite" and not execution:
            approved = self.moment - timedelta(minutes=5)
        return Approval(actor, approved, expires)


@pytest.mark.parametrize("scenario", [
    "verified", "future-window", "changed-window", "changed-plan", "changed-inventory-bytes",
    "unavailable", "unauthorized-actor", "short-expiry", "after-start", "late-prerequisite",
    "scope", "objective:apiAvailability", "applicability:PKI-10", "incomplete",
])
def test_current_staging_authority_checks_exact_packet_without_issuing_decisions(packet, scenario):
    root, _, inputs, config, inventory = packet
    moment = datetime.now(UTC).replace(microsecond=0)
    if scenario != "future-window":
        inputs["execution"]["windowStart"] = (moment - timedelta(minutes=5)).isoformat()
        inputs["execution"]["windowEnd"] = (moment + timedelta(hours=1)).isoformat()
    offline = inspect(packet)
    assert offline["inputsComplete"]
    authority = StagingAuthorityFixture(offline, inputs, moment)
    authority.mutation = scenario
    if scenario == "changed-window":
        inputs["execution"]["windowEnd"] = (moment + timedelta(hours=2)).isoformat()
    elif scenario == "changed-plan":
        inputs["execution"]["faultLoadPlanRef"] = "controlled:changed-test-plan"
    elif scenario == "changed-inventory-bytes":
        with inventory.open("a", encoding="utf-8") as stream:
            stream.write("\n# inventory reissued\n")
    elif scenario == "incomplete":
        inputs["execution"]["stopConditionsRef"] = None
    elif scenario == "unavailable":
        def unavailable(*args, **kwargs):
            raise ConnectionError("test fixture outage")

        authority.approval = unavailable
    save(root / "staging-inputs.json", inputs)
    report = staging.check_staging(
        root, config_path=config, inventory_path=inventory, backend=authority, now=moment
    )
    if scenario in {"verified", "future-window"}:
        assert report["authorizationVerified"] is True
        assert report["executionWindowOpen"] is (scenario == "verified")
        assert set(authority.calls) == {
            staging.EXECUTION_PURPOSE,
            *staging.approval_checklist(packet[1])["scopePurposesBeforeObservation"],
        }
    else:
        assert report["authorizationVerified"] is False
        if scenario == "incomplete":
            assert not authority.calls
    assert report["executionAuthorized"] is False
    assert report["productionDecision"] == "NOT_APPROVED"
    assert report["enterprisePointsAwarded"] == 0


def test_emitted_schema_cannot_weaken_installed_validation(packet):
    save(packet[0] / "staging-inputs.schema.json", {})
    packet[2]["trustAll"] = True
    assert not inspect(packet)["inputsComplete"]


@pytest.mark.parametrize("scenario", [
    "offline", "missing-reference", "verified", "future", "expired", "wrong-subject",
    "unknown-procedure", "invalid-operator", "outside-package-window",
    "expired-decision", "self-approval",
    "wrong-authority", "too-late", "too-early", "changed-outcome", "package-denied",
    "valid-capture-pin", "malformed-capture-pin", "duplicate-capture-pin",
    "valid-pki-capture", "unauthorized-pki-capture",
])
def test_run_plan_uses_evaluator_digest_and_checks_live_approval(packet, scenario, monkeypatch):
    root, _, inputs, config, inventory = packet
    moment = datetime.now(UTC).replace(microsecond=0)
    start = moment - timedelta(minutes=20)
    end = moment + timedelta(hours=1)
    inputs["execution"].update(windowStart=start.isoformat(), windowEnd=end.isoformat())
    baseline = inspect(packet)
    plan = {
        "runId": "internal-https-cutover",
        "procedureRef": "controlled:procedure",
        "operatorRef": "actor:operator",
        "expectedOutcome": "Observe receipt of the replacement certificate",
        "subjectBindingSha256": baseline["scopeSha256"],
        "windowStart": (moment - timedelta(minutes=5)).isoformat(),
        "windowEnd": (moment + timedelta(minutes=5)).isoformat(),
    }
    pki_capture = None
    if scenario in {"valid-pki-capture", "unauthorized-pki-capture"}:
        from certweaver.pki_binding import capture_policy

        pki_capture = capture_policy({
            "subjectSha256": baseline["scopeSha256"], "configSha256": baseline["localConfigSha256"],
            "runId": plan["runId"],
        }, "a" * 64, "https://api.example.test:6443", "b" * 64)
        plan["expectedOutcome"] += f"\npkiImageCaptureSha256={canonical_digest(pki_capture)}"
        plan["expectedOutcome"] += (
            f"\nstagingExecutionSha256={baseline['executionAuthorizationSha256']}"
        )
    elif scenario == "future":
        plan.update(windowStart=(moment + timedelta(minutes=2)).isoformat())
    elif scenario == "expired":
        plan.update(windowEnd=(moment - timedelta(minutes=1)).isoformat())
    elif scenario == "wrong-subject":
        plan["subjectBindingSha256"] = "d" * 64
    elif scenario == "unknown-procedure":
        plan["procedureRef"] = "controlled:another-runbook"
    elif scenario == "invalid-operator":
        plan["operatorRef"] = "actor:operator "
    elif scenario == "outside-package-window":
        plan["windowEnd"] = (end + timedelta(seconds=1)).isoformat()
    elif scenario == "valid-capture-pin":
        plan["expectedOutcome"] += "\nhttpsCaptureSha256=" + "a" * 64 + "\nPreserve the samples."
    elif scenario == "malformed-capture-pin":
        plan["expectedOutcome"] += "\nhttpsCaptureSha256=invalid"
    elif scenario == "duplicate-capture-pin":
        pin = "\nhttpsCaptureSha256=" + "a" * 64
        plan["expectedOutcome"] += pin + pin
    if scenario not in {"offline", "missing-reference"}:
        plan["authorizationRef"] = "controlled:run-approval"
    digest = run_authorization_digest(baseline["scopeSha256"], plan["runId"], plan)
    if scenario == "changed-outcome":
        plan["expectedOutcome"] = "Unreviewed changed outcome"
    path = root / "run-plan.json"
    save(path, plan)
    backend = StagingAuthorityFixture(baseline, inputs, moment)
    def approval(reference, *, purpose, payload_sha256, now):
        if purpose == staging.EXECUTION_PURPOSE:
            if scenario == "package-denied":
                return None
            return Approval("actor:changeAuthority", start - timedelta(minutes=2), end)
        if not purpose.startswith("run:"):
            return Approval("actor:serviceOwner", start - timedelta(minutes=4), end)
        backend.calls.append(purpose)
        assert purpose == "run:internal-https-cutover" and reference == "controlled:run-approval"
        assert now == moment
        if payload_sha256 != digest or scenario == "unauthorized-pki-capture":
            return None
        actor = {
            "self-approval": "actor:operator",
            "wrong-authority": "actor:observer",
        }.get(scenario, "deputy:changeAuthority")
        approved = {
            "too-late": moment - timedelta(minutes=1),
            "too-early": start - timedelta(minutes=3),
        }.get(scenario, moment - timedelta(minutes=10))
        return Approval(actor, approved, moment if scenario == "expired-decision" else end)

    monkeypatch.setattr(backend, "approval", approval)
    if scenario == "self-approval":
        inputs["authorities"]["changeAuthority"]["deputyRef"] = "actor:operator"
        baseline = inspect(packet)
        assert baseline["scopeSha256"] == plan["subjectBindingSha256"]
    report = staging.check_staging(
        root, config_path=config, inventory_path=inventory, run_plan_path=path,
        backend=None if scenario == "offline" else backend, now=moment,
        pki_image_capture=pki_capture,
    )
    run = report["run"]
    if scenario in {
        "wrong-subject", "unknown-procedure", "invalid-operator", "outside-package-window",
        "expired", "malformed-capture-pin", "duplicate-capture-pin",
    }:
        assert run["status"] == "PLAN_INVALID"
        assert "authorizationSha256" not in run
        assert not backend.calls
    elif scenario == "offline":
        assert run["status"] == "PLAN_VALID_AUTHORIZATION_UNVERIFIED"
        assert run["authorizationSha256"] == digest
    elif scenario == "package-denied":
        assert run["status"] == "STAGING_DECISION_REQUIRED"
        assert not backend.calls
    elif scenario in {"verified", "future", "valid-capture-pin", "valid-pki-capture"}:
        assert run["status"] == "RUN_DECISION_VERIFIED"
        assert run["authorizationSha256"] == digest
        assert run["windowOpen"] is (scenario != "future")
    else:
        assert run["status"] == "RUN_DECISION_DENIED"
    assert not report["executionAuthorized"] and report["enterprisePointsAwarded"] == 0


@pytest.mark.parametrize("scenario", [
    "offline", "verified", "missing-manifest", "missing-canary", "changed-bytes", "duplicate-pin",
    "no-pin", "changed-canary", "post-snapshot-canary", "old-canary", "future-stale-canary",
    "wrong-source", "wrong-scope", "wrong-version", "wrong-procedure", "wrong-measurement",
    "wrong-target", "wrong-unit", "old-snapshot", "future-snapshot", "future-stale",
    "exact-deadline", "expired-during-authority-check",
])
def test_recovery_manifest_preflight_binds_approved_run(packet, scenario, monkeypatch, capsys):
    root, assessment, inputs, config, inventory = packet
    moment = datetime.now(UTC).replace(microsecond=0)
    package_start = moment - timedelta(minutes=5)
    package_end = moment + timedelta(hours=1)
    inputs["execution"].update(
        windowStart=package_start.isoformat(), windowEnd=package_end.isoformat(),
    )
    procedure = "controlled:fixture-recovery"
    objectives = assessment["approvedObjectives"]
    for name, target in (
        ("recoveryTimeObjective", "60"), ("recoveryPointObjective", "30"),
    ):
        objectives[name].update(
            target=target, unitAndWindow="seconds; recurrence test", measurementRef=procedure,
        )
    if scenario == "wrong-measurement":
        objectives["recoveryTimeObjective"]["measurementRef"] = "controlled:unrelated-procedure"
    elif scenario == "wrong-unit":
        objectives["recoveryPointObjective"]["unitAndWindow"] = "minutes"
    inputs["controlPlans"]["DR-08"]["procedureRef"] = procedure
    baseline = inspect(packet)
    scope = baseline["scopeSha256"]
    created_age = {"old-snapshot": 31, "future-snapshot": -1, "exact-deadline": 30}
    private_locator = "controlled:fixture-backup"
    canary_age = {
        "old-canary": 31, "post-snapshot-canary": 14, "future-stale-canary": 29,
        "exact-deadline": 30, "expired-during-authority-check": 21,
    }.get(scenario, 17)
    original_canary = {
        "id": "fixture-canary",
        "writtenAt": (moment - timedelta(seconds=canary_age)).isoformat(),
        "value": "original-fixture-value",
    }
    manifest = {
        "schema": "certweaver.rke2-recovery-manifest.v1",
        "subjectBindingSha256": "f" * 64 if scenario == "wrong-scope" else scope,
        "sourceIdentity": ("foreign-source" if scenario == "wrong-source"
                           else assessment["subject"]["deploymentProfileId"]),
        "replacementIdentity": "fixture-replacement",
        "recoveryStartDefinition": "Start at the fixture event",
        "rtoSeconds": 61 if scenario == "wrong-target" else 60,
        "rpoSeconds": 30,
        "snapshot": {
            "sha256": "a" * 64, "bytes": 100, "objectIdentity": private_locator,
            "version": ("v1.36.0+rke2r9" if scenario == "wrong-version"
                        else load_config(config)["spec"]["versions"]["rke2"]),
            "createdAt": (moment - timedelta(seconds=created_age.get(scenario, 15))).isoformat(),
        },
        "canary": {"id": original_canary["id"], "sha256": canonical_digest(original_canary)},
    }
    canary_file = root / "original-canary.json"
    if scenario == "changed-canary":
        original_canary["value"] = "changed-fixture-value"
    save(canary_file, original_canary)
    manifest_file = root / "manifest.json"
    save(manifest_file, manifest)
    digest = hashlib.sha256(manifest_file.read_bytes()).hexdigest()
    pin = f"rke2RecoveryManifestSha256={digest}"
    plan = {
        "runId": "fixture-rke2-recovery",
        "operatorRef": "actor:operator",
        "procedureRef": "controlled:procedure" if scenario == "wrong-procedure" else procedure,
        "subjectBindingSha256": scope,
        "windowStart": (moment + timedelta(seconds={
            "future-stale": 16, "future-stale-canary": 2,
        }.get(scenario, -20))).isoformat(),
        "windowEnd": (moment + timedelta(minutes=3)).isoformat(),
        "expectedOutcome": "Validate recorded recovery targets",
        "authorizationRef": "controlled:run",
    }
    if scenario != "no-pin":
        plan["expectedOutcome"] += "\n" + pin
    if scenario == "duplicate-pin":
        plan["expectedOutcome"] += "\n" + pin
    if scenario == "changed-bytes":
        manifest_file.write_bytes(manifest_file.read_bytes() + b" ")
    plan_file = root / "run-plan.json"
    save(plan_file, plan)
    authority = StagingAuthorityFixture(baseline, inputs, moment)
    resolve = authority.approval

    def approve(reference, *, purpose, payload_sha256, now):
        if purpose == "run:fixture-rke2-recovery":
            authority.calls.append(purpose)
            assert payload_sha256 == run_authorization_digest(scope, plan["runId"], plan)
            return Approval("actor:changeAuthority", moment - timedelta(seconds=22), package_end)
        return resolve(reference, purpose=purpose, payload_sha256=payload_sha256, now=now)

    monkeypatch.setattr(authority, "approval", approve)
    args = [
        "staging-check", str(root), "--config", str(config), "--inventory", str(inventory),
        "--run-plan", str(plan_file), "--json",
    ]
    if scenario != "missing-manifest":
        args += ["--recovery-manifest", str(manifest_file)]
        if scenario != "missing-canary":
            args += ["--recovery-canary", str(canary_file)]
    if scenario != "offline":
        args += ["--authority-config", str(root / "fixture-authority.json")]
        monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda _: authority)

    actual = staging.check_staging
    if scenario == "expired-during-authority-check":
        class Clock(datetime):
            readings = iter((moment, moment + timedelta(seconds=10)))

            @classmethod
            def now(cls, tz):
                return next(cls.readings)

        monkeypatch.setattr(staging, "datetime", Clock)
    else:
        monkeypatch.setattr(cli, "check_staging", lambda *a, **kw: actual(*a, now=moment, **kw))
    parsed = cli.build_parser().parse_args(args)
    valid = {"offline", "verified", "exact-deadline"}
    assert parsed.func(parsed) == (0 if scenario in valid else 2)
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert private_locator not in raw and "fixture-value" not in raw
    assert not report["executionAuthorized"] and report["enterprisePointsAwarded"] == 0
    run = report["run"]
    if scenario in valid | {"expired-during-authority-check"}:
        assert run["recovery"]["manifestSha256"] == digest
        assert run["recovery"]["canaryRpoDeadline"] == (
            moment + timedelta(seconds=30 - canary_age)
        ).isoformat()
        assert run["status"] == ("PLAN_VALID_AUTHORIZATION_UNVERIFIED" if scenario == "offline"
                                 else "RUN_DECISION_VERIFIED")
        assert run["windowOpen"] is (scenario != "expired-during-authority-check")
    else:
        assert run["status"] == "PLAN_INVALID"
        assert "issue" in run and "authorizationSha256" not in run
        assert not authority.calls


def test_assessment_cannot_select_a_different_catalogue(packet):
    packet[1]["catalogueSha256"] = "f" * 64
    assert not inspect(packet)["inputsComplete"]


@pytest.fixture
def staged_git_source(tmp_path):
    if not shutil.which("git"):
        pytest.skip("Git is required for source verification")
    checkout = tmp_path / "source"
    checkout.mkdir()
    env = {key: val for key, val in os.environ.items() if not key.upper().startswith("GIT_")}

    def git(*args):
        return subprocess.run(
            ["git", *args], cwd=checkout, env=env, check=True, capture_output=True, text=True,
        ).stdout.strip()

    git("init", "-q")
    git("config", "core.autocrlf", "false")
    directories = {"collections", "config", "docker", "kubernetes", "playbooks", "roles",
                   "src/certweaver", ".github/workflows", "ci", "scripts"}
    for name in sorted({name for group in SOURCE_GROUPS.values() for name in group}):
        path = checkout / name / "fixture" if name in directories else checkout / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode("utf-8"))
    for entrypoint in ("rke2-ha.yml", "rke2-api-readiness.yml"):
        playbook = project_root() / "playbooks" / entrypoint
        (checkout / "playbooks" / playbook.name).write_bytes(playbook.read_bytes())
    git("add", ".")
    git("-c", "user.name=fixture", "-c", "user.email=test@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", "synthetic source fixture")
    return checkout, git("rev-parse", "HEAD"), git


def test_committed_staging_source_ignores_worktree_filters_and_head_movement(staged_git_source):
    checkout, commit, git = staged_git_source
    baseline = source_fingerprints(checkout, commit)
    for record in baseline["manifests"].values():
        assert canonical_digest(record["files"]) == record["sha256"]
    resource = checkout / "roles" / "fixture"
    resource.write_bytes(b"changed at a different commit")
    git("add", ".")
    git("-c", "user.name=fixture", "-c", "user.email=test@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", "change one deployment resource")
    new = source_fingerprints(checkout, git("rev-parse", "HEAD"))
    assert set(k for k, group in new["manifests"].items()
               if group != baseline["manifests"][k]) == {"deploymentResourcesSha256"}
    resource.write_bytes(b"uncommitted working tree change")
    assert source_fingerprints(checkout, commit) == baseline
    with pytest.raises(ConfigurationError, match="full Git commit"):
        source_fingerprints(checkout, commit[:12])
    with pytest.raises(ConfigurationError, match="Cannot verify committed"):
        source_fingerprints(checkout, git("rev-parse", "HEAD^{tree}"))


def test_staging_source_reads_one_git_batch_and_materializes_exact_bytes(
    staged_git_source, tmp_path, monkeypatch,
):
    checkout, _, git = staged_git_source
    paths = ("roles/one.bin", "roles/two.bin", "roles/empty.bin")
    payload = b"line 1\r\n\x00blob content\n\xff"
    for name in paths[:2]:
        (checkout / name).write_bytes(payload)
    (checkout / paths[2]).touch()
    git("add", ".")
    git("update-index", "--chmod=+x", "--", paths[1])
    git("-c", "user.name=fixture", "-c", "user.email=test@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", "add repeated and empty blobs")
    commit = git("rev-parse", "HEAD")
    (checkout / paths[0]).write_bytes(b"uncommitted bytes")
    actual_run = subprocess.run
    commands = []

    def run(argv, **kwargs):
        commands.append(argv[2:])
        return actual_run(argv, **kwargs)

    monkeypatch.setattr("certweaver.staging_source.subprocess.run", run)
    requested = dict.fromkeys(paths, b"")
    deployment = tmp_path / "deployment"
    report = source_fingerprints(
        checkout, commit, requested_blobs=requested, deployment_root=deployment,
    )
    assert commands[0] == ["cat-file", "-t", commit]
    assert commands[1][0] == "ls-tree"
    assert commands[2:] == [["cat-file", "--batch"]]
    assert requested == {paths[0]: payload, paths[1]: payload, paths[2]: b""}
    assert all((deployment / name).read_bytes() == blob for name, blob in requested.items())
    members = {row["path"]: row
               for row in report["manifests"]["deploymentResourcesSha256"]["files"]}
    assert members[paths[0]]["mode"] == "100644" and members[paths[1]]["mode"] == "100755"
    assert all(members[name]["sha256"] == hashlib.sha256(blob).hexdigest()
               for name, blob in requested.items())


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_staging_git_batch_verifies_both_supported_object_formats(algorithm):
    payload = b"committed\r\n\0binary\n"
    size = str(len(payload)).encode()
    oid = hashlib.new(algorithm, b"blob " + size + b"\0" + payload).hexdigest().encode()
    listing = b"100644 blob " + oid + b" " + size + b"\troles/fixture\0"
    batch = io.BytesIO(oid + b" blob " + size + b"\n" + payload + b"\n")
    requested = {"roles/fixture": b""}
    assert read_staging_blob_batch(staging_tree_members(listing), batch, requested, None) == [{
        "path": "roles/fixture", "mode": "100644", "sha256": hashlib.sha256(payload).hexdigest(),
    }]
    assert requested["roles/fixture"] == payload


@pytest.mark.parametrize(("scenario", "message"), [
    ("truncated", "batch size differs"), ("extra-data", "batch size differs"),
    ("wrong-object", "batch header differs"), ("wrong-kind", "batch header differs"),
    ("wrong-length", "batch header differs"), ("changed-payload", "identity mismatch"),
    ("bad-terminator", "identity mismatch"),
])
def test_staging_source_rejects_malformed_git_batch(scenario, message):
    payload = b"binary\n\x00"
    size = str(len(payload)).encode()
    oid = hashlib.sha256(b"blob " + size + b"\0" + payload).hexdigest().encode()
    listing = b"100644 blob " + oid + b" " + size + b"\troles/fixture\0"
    header = oid + b" blob " + size + b"\n"
    batch = header + payload + b"\n"
    batch = {
        "truncated": batch[:-1],
        "extra-data": batch + b"\0",
        "wrong-object": b"a" * len(oid) + batch[len(oid):],
        "wrong-kind": batch.replace(b" blob ", b" tree ", 1),
        "wrong-length": header.replace(size + b"\n", b"9\n") + payload + b"\n",
        "changed-payload": header + b"other!\n\x00\n",
        "bad-terminator": batch[:-1] + b"\r",
    }[scenario]
    with pytest.raises(ValueError, match=message):
        read_staging_blob_batch(staging_tree_members(listing), io.BytesIO(batch), None, None)


@pytest.mark.parametrize("mismatch", [
    None, "deploymentResourcesSha256", "pipelineDefinitionSha256", "packagingDefinitionSha256",
])
def test_consumer_scoring_replays_committed_fingerprints(packet, staged_git_source, mismatch):
    root, assessment, _, _, _ = packet
    checkout, commit, _ = staged_git_source
    subject = assessment["subject"]
    fingerprints = source_fingerprints(checkout, commit)["manifests"]
    subject.update({key: item["sha256"] for key, item in fingerprints.items()})
    subject["gitCommit"] = commit
    if mismatch is not None:
        subject[mismatch] = "b" * 64
    path = root / "assessment.json"
    save(path, assessment)
    result = evaluate_enterprise(path, source_checkout=checkout)
    assert result.committed_source_verified is (mismatch is None)
    assert result.errors == (() if mismatch is None else (
        f"Committed release source fingerprint mismatch: {mismatch}",
    ))
    assert not result.complete and result.verified_points == 0


@pytest.mark.parametrize("changed", [None, "pipelineDefinitionSha256", "unknown-commit"])
def test_staging_preflight_authenticates_only_matching_source(
    packet, staged_git_source, changed, capsys, monkeypatch,
):
    checkout, commit, _ = staged_git_source
    root, assessment, inputs, config, inventory = packet
    assessment["subject"]["gitCommit"] = commit
    fingerprints = source_fingerprints(checkout, commit)["manifests"]
    assessment["subject"].update({key: val["sha256"] for key, val in fingerprints.items()})
    if changed == "unknown-commit":
        assessment["subject"]["gitCommit"] = "a" * 40
    elif changed:
        assessment["subject"][changed] = "a" * 64
    offline = inspect(packet)
    moment = datetime.now(UTC)
    backend = StagingAuthorityFixture(offline, inputs, moment)
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda _: backend)
    monkeypatch.setattr(cli, "check_staging", lambda *a, **kw:
                        staging.check_staging(*a, now=moment, **kw))
    parsed = cli.build_parser().parse_args([
        "staging-check", str(root), "--config", str(config), "--inventory", str(inventory),
        "--source-checkout", str(checkout), "--authority-config", str(root / "authority.json"),
        "--json",
    ])
    assert parsed.func(parsed) == (2 if changed else 0)
    result = json.loads(capsys.readouterr().out)
    assert result["sourceVerified"] is (changed is None)
    assert result["authorizationVerified"] is (changed is None)
    assert bool(backend.calls) is (changed is None)
    assert not result["executionAuthorized"]


@pytest.mark.parametrize("scenario", [
    "exact", "corrupt", "unmapped", "extra", "duplicate-id", "duplicate-argument", "empty",
    "directory", "symlink", "absent", "pending-provenance",
])
def test_staging_matches_local_candidate_bytes_before_approval(
    packet, scenario, capsys, monkeypatch,
):
    root, assessment, inputs, config, inventory = packet
    moment = datetime.now(UTC)
    local = root / "private fixture.whl"
    content = b"synthetic wheel bytes"
    local.write_bytes(content)
    artifact = assessment["subject"]["releaseArtifacts"][0]
    artifact["sha256"] = hashlib.sha256(content).hexdigest()
    artifact["location"] = "https://example.invalid/controlled-release"
    artifact_id = artifact["artifactId"]
    args = ["--artifact-file", artifact_id, str(local)]
    if scenario == "corrupt":
        local.write_bytes(b"synthetic file bytes")
    elif scenario == "unmapped":
        artifact["artifactId"] = "other"
    elif scenario == "extra":
        args += ["--artifact-file", "extra", str(local)]
    elif scenario == "duplicate-id":
        assessment["subject"]["releaseArtifacts"].append({**artifact, "kind": "other"})
    elif scenario == "duplicate-argument":
        args += args[:]
    elif scenario == "empty":
        local.write_bytes(b"")
    elif scenario == "directory":
        args[-1] = str(root)
    elif scenario == "symlink":
        linked = root / "fixture-link"
        try:
            linked.symlink_to(local)
        except (OSError, NotImplementedError):
            pytest.skip("Symbolic link creation is unavailable")
        args[-1] = str(linked)
    elif scenario == "absent":
        args[-1] = str(root / "missing-file")
    elif scenario == "pending-provenance":
        artifact["provenanceRef"] = None
    offline = inspect(packet)
    backend = StagingAuthorityFixture(offline, inputs, moment)
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda _: backend)
    monkeypatch.setattr(cli, "check_staging", lambda *a, **kw:
                        staging.check_staging(*a, now=moment, **kw))
    parsed = cli.build_parser().parse_args([
        "staging-check", str(root), "--config", str(config), "--inventory", str(inventory),
        "--authority-config", str(root / "authority.json"), "--json", *args,
    ])
    if scenario == "duplicate-argument":
        with pytest.raises(ConfigurationError, match="must be unique"):
            parsed.func(parsed)
        assert not backend.calls
        return
    exact = scenario == "exact"
    assert parsed.func(parsed) == (0 if exact else 2)
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert "private fixture.whl" not in raw and "example.invalid/controlled-release" not in raw
    bytes_match = scenario in {"exact", "pending-provenance"}
    assert report["artifactBytesVerified"] is bytes_match
    assert report["verifiedArtifactByteCount"] == int(bytes_match)
    assert report["authorizationVerified"] is exact
    assert bool(backend.calls) is exact
    assert not report["executionAuthorized"]


@pytest.mark.parametrize("scenario", [
    "verified", "altered-bundle", "malformed", "relative-artifact", "replaced-assessment",
    "provenance-omitted", "changed-policy", "different-valid-bundle",
])
def test_staging_approval_binds_fresh_provenance(
    packet, scenario, capsys, monkeypatch,
):
    root, assessment, inputs, config, inventory = packet
    now = datetime.now(UTC)
    gh = root / "fixture-gh"
    trust = root / "fixture-root"
    file = root / "fixture-file"
    bundle = root / "fixture-bundle"
    for path in (gh, trust, file, bundle):
        path.write_bytes(path.name.encode())

    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    artifact = assessment["subject"]["releaseArtifacts"][0]
    artifact["sha256"] = sha(file)
    baseline = inspect(packet)
    pinned = {
        "schema": "certweaver.github-provenance-input.v1",
        "repository": "example/certweaver",
        "signerWorkflow": "example/certweaver/.github/workflows/release.yml",
        "signerDigest": "7" * 40,
        "sourceCommit": assessment["subject"]["gitCommit"],
        "sourceRef": "refs/tags/v0.1.0",
        "verifier": str(gh), "verifierSha256": sha(gh),
        "trustedRoot": str(trust), "trustedRootSha256": sha(trust),
        "artifacts": {artifact["artifactId"]: {"file": str(file), "bundle": str(bundle)}},
    }
    policy_path = root / "fixture-provenance.json"
    save(policy_path, pinned)

    def verify(argv, **kwargs):
        staged_bundle = argv[argv.index("--bundle") + 1]
        from pathlib import Path

        return subprocess.CompletedProcess(argv, int(Path(staged_bundle).read_bytes() == b"bad"))

    monkeypatch.setattr("certweaver.staging_provenance.subprocess.run", verify)
    reviewed = staging.check_staging(
        root, config_path=config, inventory_path=inventory, provenance_inputs=policy_path,
        now=now,
    )
    assert reviewed["artifactProvenanceVerified"] and reviewed["artifactBytesVerified"]
    assert reviewed["executionAuthorizationSha256"] != baseline["executionAuthorizationSha256"]
    authority = StagingAuthorityFixture(reviewed, inputs, now)
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda _: authority)
    monkeypatch.setattr(cli, "check_staging", lambda *a, **kw:
                        staging.check_staging(*a, now=now, **kw))
    if scenario == "altered-bundle":
        bundle.write_bytes(b"bad")
    elif scenario == "malformed":
        policy_path.write_text('{"private-file-path": "/secret', encoding="utf-8")
    elif scenario == "relative-artifact":
        pinned["artifacts"][artifact["artifactId"]]["file"] = "fixture-file"
        save(policy_path, pinned)
    elif scenario == "replaced-assessment":
        artifact["sha256"] = "1" * 64
        save(root / "assessment.json", assessment)
    elif scenario == "changed-policy":
        pinned["signerDigest"] = "8" * 40
        save(policy_path, pinned)
    elif scenario == "different-valid-bundle":
        bundle.write_bytes(b"alternate valid bundle")
    args = [
        "staging-check", str(root), "--config", str(config), "--inventory", str(inventory),
        "--authority-config", str(root / "authority.json"), "--json",
    ]
    if scenario != "provenance-omitted":
        args.extend(("--provenance-inputs", str(policy_path)))
    parsed = cli.build_parser().parse_args(args)
    assert parsed.func(parsed) == (0 if scenario == "verified" else 2)
    raw = capsys.readouterr().out
    result = json.loads(raw)
    assert "private-file-path" not in raw and str(file) not in raw
    assert result["authorizationVerified"] is (scenario == "verified")
    assert not result["executionAuthorized"] and result["enterprisePointsAwarded"] == 0
    if scenario in {"altered-bundle", "malformed", "relative-artifact", "replaced-assessment"}:
        assert not result["artifactProvenanceVerified"] and not authority.calls
        assert "executionAuthorizationSha256" not in result
    elif scenario in {"provenance-omitted", "changed-policy", "different-valid-bundle"}:
        assert authority.calls == [staging.EXECUTION_PURPOSE]
        assert result["executionAuthorizationSha256"] != reviewed["executionAuthorizationSha256"]


@pytest.mark.parametrize("scenario", [
    "omitted", "matched-files", "attestations-only", "missing-source", "wrong-source", "qualified",
    "parser-mismatch", "wrong-playbook-target", "expanded-bootstrap",
])
def test_launch_requires_qualified_artifact_provenance_before_authority(
    packet, staged_git_source, effective_inventory_fixture, monkeypatch, scenario,
):
    root, assessment, inputs, config, inventory = packet
    checkout, commit, git = staged_git_source
    subject = assessment["subject"]
    if scenario in {"wrong-playbook-target", "expanded-bootstrap"}:
        play = checkout / "playbooks/rke2-ha.yml"
        target = b"localhost" if scenario == "wrong-playbook-target" else b"cluster_servers"
        payload = play.read_bytes()
        play.write_bytes(payload.replace(b"hosts: cluster_bootstrap", b"hosts: " + target))
        git("add", ".")
        git("-c", "user.name=fixture", "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "replace bootstrap targeting")
        commit = git("rev-parse", "HEAD")
    fingerprints = source_fingerprints(checkout, commit)["manifests"]
    subject.update({key: item["sha256"] for key, item in fingerprints.items()})
    subject.update(assuranceClaim="PRODUCTION_LAUNCH", gitCommit=commit)
    if scenario == "wrong-source":
        subject["deploymentResourcesSha256"] = "a" * 64
    artifact = root / "fixture.whl"
    artifact.write_bytes(b"synthetic candidate")
    row = assessment["subject"]["releaseArtifacts"][0]
    row["sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
    save(root / "assessment.json", assessment)
    start = datetime.fromisoformat(inputs["execution"]["windowStart"])
    end = datetime.fromisoformat(inputs["execution"]["windowEnd"])
    now = start - timedelta(minutes=5)
    policy = root / "provenance-inputs.json"
    provenance = {"artifacts": [{"artifactId": row["artifactId"], "artifactSha256": row["sha256"]}]}
    if scenario in {
        "qualified", "missing-source", "wrong-source", "parser-mismatch", "wrong-playbook-target",
        "expanded-bootstrap",
    }:
        provenance["verifiedHostedRun"] = {
            "repositoryId": "123", "runId": "456", "runAttempt": "2",
            "invocationURI": "https://github.com/example/certweaver/actions/runs/456/attempts/2",
            "event": "workflow_dispatch",
        }
        provenance["qualification"] = {
            "receiptSha256": "f" * 64,
            "freshnessExpiresAt": (end + timedelta(hours=1)).isoformat(),
        }
    lock_path = checkout / "ci/python-runtime.lock"
    committed_lock = lock_path.read_bytes()
    lock_path.write_bytes(b"uncommitted lock")

    def verify_provenance(_subject, _path, *, runtime_lock):
        expected = None if scenario in {"missing-source", "wrong-source"} else committed_lock
        assert runtime_lock == expected
        return provenance

    monkeypatch.setattr(
        "certweaver.staging_provenance.verify_staging_provenance", verify_provenance,
    )
    if scenario == "parser-mismatch":
        def mismatch(*args):
            raise ConfigurationError("Effective Ansible inventory differs")

        monkeypatch.setattr(staging, "verify_effective_inventory", mismatch)
    options = {"config_path": config, "inventory_path": inventory, "now": now}
    if scenario != "missing-source":
        options["source_checkout"] = checkout
    if scenario == "matched-files":
        options["artifact_files"] = {row["artifactId"]: artifact}
    elif scenario in {
        "attestations-only", "qualified", "missing-source", "wrong-source", "parser-mismatch",
        "wrong-playbook-target", "expanded-bootstrap",
    }:
        options["provenance_inputs"] = policy
    offline = staging.check_staging(root, **options)
    backend = StagingAuthorityFixture(offline, inputs, now)
    report = staging.check_staging(root, backend=backend, **options)
    if scenario == "qualified":
        assert report["authorizationVerified"] and backend.calls
        assert report["sourceVerified"]
        assert report["playbookTargeting"]["entrypoint"] == "playbooks/rke2-ha.yml"
        assert report["playbookTargetingSha256"] == canonical_digest(report["playbookTargeting"])
        assert [len(play["hosts"]) for play in report["playbookTargeting"]["plays"]] == [
            3, 3, 1, 2, 3, 3,
        ]
        assert report["playbookTargeting"]["plays"][4]["name"].startswith("Verify managed RKE2 VIP")
        assert report["artifactProvenanceSha256"] == canonical_digest(provenance)
        assert report["verifiedHostedRun"] == provenance["verifiedHostedRun"]
        assert report["artifactProvenanceReport"] == provenance
        assert report["verifiedQualification"]["receiptSha256"] == "f" * 64
    elif scenario in {"missing-source", "wrong-source"}:
        assert not report["sourceVerified"] and report["artifactProvenanceVerified"]
        assert not report["inputsComplete"] and not backend.calls
        assert "executionAuthorizationSha256" not in report
    elif scenario == "parser-mismatch":
        assert report["sourceVerified"] and report["artifactProvenanceVerified"]
        assert not report["inputsComplete"] and not backend.calls
        assert "executionAuthorizationSha256" not in report
        assert any(issue["path"] == "/localInventory/effective" for issue in report["issues"])
    elif scenario in {"wrong-playbook-target", "expanded-bootstrap"}:
        assert report["sourceVerified"] and report["effectiveInventorySha256"]
        assert not report["inputsComplete"] and not backend.calls
        assert "executionAuthorizationSha256" not in report
        assert any(issue["path"] == "/localPlaybook" for issue in report["issues"])
    else:
        assert not report["inputsComplete"] and not report["authorizationVerified"]
        assert report["authorizationStatus"] == "LAUNCH_PROVENANCE_REQUIRED"
        assert "executionAuthorizationSha256" not in report and not backend.calls
        assert report["artifactBytesVerified"] is (scenario != "omitted")
        assert report["artifactProvenanceVerified"] is (scenario == "attestations-only")
        path = "/localProvenance/qualification" if scenario == "attestations-only" else (
            "/localProvenance"
        )
        assert any(issue["path"] == path for issue in report["issues"])
    assert not report["executionAuthorized"] and not report["enterprisePointsAwarded"]


@pytest.mark.parametrize("scenario", [
    "exact", "missing", "duplicate", "wrong", "changed-package", "changed-provenance",
    "changed-effective-inventory", "deploy", "deploy-unpinned", "deploy-wrong-pin",
    "deploy-duplicate-pin", "deploy-missing-secret", "deploy-with-https", "deploy-with-recovery",
    "deploy-missing-ssh-pin", "deploy-changed-ssh-file", "deploy-missing-ssh-file",
    "deploy-duplicate-ssh-pin", "deploy-readiness", "deploy-readiness-install-pin",
    "deploy-readiness-no-policy", "deploy-readiness-pin-change", "deploy-readiness-procedure",
    "deploy-readiness-no-run-pin", "deploy-readiness-overlay", "deploy-readiness-overlay-change",
    "deploy-readiness-overlay-wrong-name",
    "deploy-readiness-overlay-fault",
])
def test_launch_run_is_pinned_to_the_exact_preflight_package(
    packet, staged_git_source, effective_inventory_fixture, monkeypatch, scenario,
):
    root, assessment, inputs, config, inventory = packet
    checkout, commit, _ = staged_git_source
    subject = assessment["subject"]
    readiness = scenario.startswith("deploy-readiness")
    overlay = scenario.startswith("deploy-readiness-overlay")
    fault = scenario == "deploy-readiness-overlay-fault"
    if fault:
        assessment["approvedObjectives"]["apiAvailability"]["target"] = (
            "99% in the normal window\nHA-04 maxSampleGapMs=1000\nHA-04 maxClientGapMs=1000\n"
            "HA-04 maxRequestMs=500\nHA-04 maxFailedClientProbes=3"
        )
        assessment["approvedObjectives"]["componentRecoveryBudget"]["target"] = (
            "HA-04 maxRemovalMs=10000\nHA-04 maxReinsertionMs=10000"
        )
    overlay_path = root / "readiness.json"
    activated_inventory = root / "activated.yml"
    if readiness and scenario != "deploy-readiness-no-policy":
        edited = yaml.safe_load(config.read_text())
        platform = edited["spec"]["platform"]
        readiness_policy = {
            "serverName": "api.staging.example.org",
            "serverCaSHA256": "a" * 64,
            "clientCaSHA256": "b" * 64,
            "clientPEMSHA256": {
                node["name"]: f"{i:064x}" for i, node in enumerate(platform["nodes"], 1)
            },
        }
        if overlay:
            platform["vip"]["dnsName"] = readiness_policy["serverName"]
            save(overlay_path, readiness_policy)
        else:
            platform["loadBalancer"]["apiReadiness"] = readiness_policy
        config.write_text(yaml.safe_dump(edited))
        subject["configSha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
        write_inventory(load_config(config), inventory)
        inputs["deployment"]["renderedInventorySha256"] = canonical_digest(
            inventory_from_config(load_config(config))
        )
    fingerprints = source_fingerprints(checkout, commit)["manifests"]
    subject.update({key: item["sha256"] for key, item in fingerprints.items()})
    subject.update(assuranceClaim="PRODUCTION_LAUNCH", gitCommit=commit)
    save(root / "assessment.json", assessment)
    now = datetime.now(UTC).replace(microsecond=0)
    start, end = now - timedelta(minutes=5), now + timedelta(minutes=15)
    inputs["execution"].update(windowStart=start.isoformat(), windowEnd=end.isoformat())
    if scenario == "deploy-readiness-procedure":
        inputs["controlPlans"]["HA-04"]["procedureRef"] = "controlled:ha04"
    save(root / "staging-inputs.json", inputs)
    verified = {
        "artifacts": [{"artifactId": "fixture-wheel"}],
        "qualification": {
            "receiptSha256": "a" * 64,
            "freshnessExpiresAt": (end + timedelta(hours=1)).isoformat(),
        },
    }
    monkeypatch.setattr(
        "certweaver.staging_provenance.verify_staging_provenance", lambda *_, **__: verified,
    )
    options = dict(config_path=config, inventory_path=inventory, now=now, source_checkout=checkout,
                   provenance_inputs=root / "policy.json")
    if scenario.startswith("deploy") and scenario != "deploy-missing-ssh-file":
        import base64

        algorithm = b"ssh-ed25519"
        key = len(algorithm).to_bytes(4, "big") + algorithm + b"\x00\x00\x00\x20" + b"x" * 32
        hosts = yaml.safe_load(inventory.read_bytes())["all"]["children"]["pki_linux"]["hosts"]
        known_hosts = root / "known_hosts"
        encoded = base64.b64encode(key).decode("ascii")
        known_hosts.write_text("".join(
            f"{host['ansible_host']} ssh-ed25519 {encoded}\n" for host in hosts.values()
        ), encoding="ascii")
        options["ssh_known_hosts"] = known_hosts
        if os.name != "posix":
            if scenario == "deploy":
                rejected = staging.check_staging(root, **options)
                assert not rejected["inputsComplete"]
                assert "executionAuthorizationSha256" not in rejected
                assert any(
                    issue["path"] == "/localSshKnownHosts" and "POSIX controller" in issue["reason"]
                    for issue in rejected["issues"]
                ), rejected["issues"]
            # Replay the approval binding on Windows without weakening the POSIX SSH parser.
            def fixture_ssh_snapshot(path, _hosts, destination):
                raw = path.read_bytes()
                if destination is not None:
                    destination.write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()

            monkeypatch.setattr(staging, "snapshot_ssh_host_keys", fixture_ssh_snapshot)
    if readiness:
        if scenario == "deploy-readiness-no-policy":
            rejected = staging.check_staging(root, rke2_readiness=True, **options)
            assert not rejected["inputsComplete"]
            assert any("requires an approved RKE2 apiReadiness" in issue["reason"]
                       for issue in rejected["issues"])
            return
        installed = staging.check_staging(root, **options)
        if overlay:
            assert installed["inputsComplete"], installed["issues"]
            active = staging.rke2_readiness_overlay(load_config(config), overlay_path)
            write_inventory(active, activated_inventory)
            options.update(inventory_path=activated_inventory, rke2_readiness_config=overlay_path)
            if scenario == "deploy-readiness-overlay-wrong-name":
                save(overlay_path, {**readiness_policy, "serverName": "wrong.example.org"})
                rejected = staging.check_staging(root, rke2_readiness=True, **options)
                assert not rejected["inputsComplete"]
                assert any(issue["path"] == "/inputs/deployment/readiness"
                           for issue in rejected["issues"])
                return
            if fault:
                baseline = staging.check_staging(root, **{
                    **options, "inventory_path": inventory, "rke2_readiness_config": None,
                })
                active_inventory = inventory_from_config(active)
                variables = active_inventory["all"]["vars"]
                backends = active_inventory["all"]["children"]["cluster_servers"]["hosts"]
                from certweaver.rke2_ha04 import policy_digest

                policy = {
                    "configSha256": subject["configSha256"],
                    "backends": {name: host["ansible_host"] for name, host in backends.items()},
                    "proxyConfigSha256": dict.fromkeys(backends, "d" * 64),
                    "proxyClientPemSha256": readiness_policy["clientPEMSHA256"],
                    "serverCaSha256": readiness_policy["serverCaSHA256"],
                    "clientAddress": variables["certweaver_vip"],
                    "clientPort": variables["certweaver_api_front_port"],
                    "clientServerName": readiness_policy["serverName"],
                    "systemNamespaceUid": "e4d73927-b08a-48ad-9a2e-5d26c287c02e",
                    "faultTargets": dict.fromkeys(("STOPPED", "UNREADY"), next(iter(backends))),
                    "maxSampleGapMs": 1000, "maxRemovalMs": 10000, "maxReinsertionMs": 10000,
                    "maxClientGapMs": 1000, "maxRequestMs": 500, "maxFailedClientProbes": 3,
                }
                policy_path = root / "fault.json"
                save(policy_path, policy)
                # Derive the fault package digest using a provisional run. The first response
                # returns the digest but rejects the untethered run.
                plan_path = root / "fault-run.json"
                plan = {
                    "runId": "fault", "operatorRef": "actor:operator",
                    "procedureRef": inputs["controlPlans"]["HA-04"]["procedureRef"],
                    "subjectBindingSha256": baseline["scopeSha256"],
                    "windowStart": start.isoformat(), "windowEnd": end.isoformat(),
                    "expectedOutcome": "Synthetic\nrke2Ha04PolicySha256=" + policy_digest(policy),
                }
                save(plan_path, plan)
                fault_options = {
                    **options, "ha04_policy_path": policy_path, "run_plan_path": plan_path,
                }
                check = staging.check_staging(root, **fault_options)
                assert check["inputsComplete"] and check["run"]["status"] == "PLAN_INVALID"
                assert check["scopeSha256"] == baseline["scopeSha256"]
                assert check["localInventorySha256"] != baseline["localInventorySha256"]
                plan["expectedOutcome"] += (
                    "\nstagingExecutionSha256=" + check["executionAuthorizationSha256"]
                )
                save(plan_path, plan)
                check = staging.check_staging(root, **fault_options)
                assert check["run"]["status"] == "PLAN_VALID_AUTHORIZATION_UNVERIFIED"
                assert not check["run"].get("deploymentPlanVerified")
                from certweaver.enterprise import scope_digest

                assessment["approvedObjectives"]["apiAvailability"]["target"] = (
                    assessment["approvedObjectives"]["apiAvailability"]["target"].replace(
                        "maxFailedClientProbes=3", "maxFailedClientProbes=1",
                    )
                )
                plan["subjectBindingSha256"] = scope_digest(assessment)
                save(root / "assessment.json", assessment)
                save(plan_path, plan)
                check = staging.check_staging(root, **fault_options)
                lines = plan["expectedOutcome"].splitlines()
                lines[-1] = "stagingExecutionSha256=" + check["executionAuthorizationSha256"]
                plan["expectedOutcome"] = "\n".join(lines)
                save(plan_path, plan)
                check = staging.check_staging(root, **fault_options)
                assert check["run"]["status"] == "PLAN_INVALID"
                assert "frozen apiAvailability" in check["run"]["issue"]
                return
        options["rke2_readiness"] = True
    baseline = staging.check_staging(root, **options)
    assert baseline["inputsComplete"], baseline["issues"]
    if readiness:
        assert baseline["stagingDeploySha256"] != installed["stagingDeploySha256"]
        assert baseline["playbookTargeting"]["entrypoint"] == "playbooks/rke2-api-readiness.yml"
        assert [play["serial"] for play in baseline["playbookTargeting"]["plays"]] == [None, 1]
    if overlay:
        assert baseline["scopeSha256"] == installed["scopeSha256"]
        assert baseline["localConfigSha256"] == installed["localConfigSha256"]
        assert baseline["inputPackageSha256"] == installed["inputPackageSha256"]
        assert baseline["renderedInventorySha256"] == installed["renderedInventorySha256"]
        assert baseline["localInventorySha256"] != installed["localInventorySha256"]
        assert baseline["executionAuthorizationSha256"] != installed["executionAuthorizationSha256"]
    package_digest = baseline["executionAuthorizationSha256"]
    run = {
        "runId": "fixture", "operatorRef": "actor:operator", "procedureRef": "controlled:procedure",
        "subjectBindingSha256": baseline["scopeSha256"], "windowStart": start.isoformat(),
        "windowEnd": end.isoformat(), "expectedOutcome": "Verify the selected service",
        "authorizationRef": "controlled:fixture-run",
    }
    pin = "\nstagingExecutionSha256=" + ("f" * 64 if scenario == "wrong" else package_digest)
    if scenario != "missing":
        run["expectedOutcome"] += pin
    if scenario == "duplicate":
        run["expectedOutcome"] += pin
    if scenario.startswith("deploy") and scenario != "deploy-unpinned":
        digest = "0" * 64 if scenario == "deploy-wrong-pin" else baseline["stagingDeploySha256"]
        if scenario == "deploy-readiness-install-pin":
            digest = installed["stagingDeploySha256"]
        deploy_pin = "\nstagingDeploySha256=" + digest
        run["expectedOutcome"] += deploy_pin
        if "sshKnownHostsSha256" in baseline and scenario != "deploy-missing-ssh-pin":
            ssh_digest = baseline["sshKnownHostsSha256"]
            ssh_pin = f"\nstagingSshKnownHostsSha256={ssh_digest}"
            run["expectedOutcome"] += ssh_pin
            if scenario == "deploy-duplicate-ssh-pin":
                run["expectedOutcome"] += ssh_pin
        if scenario == "deploy-changed-ssh-file":
            with known_hosts.open("a", encoding="ascii") as changed:
                changed.write("# changed after approval\n")
        if scenario == "deploy-duplicate-pin":
            run["expectedOutcome"] += deploy_pin
        if scenario == "deploy-with-https":
            run["expectedOutcome"] += "\nhttpsCaptureSha256=" + "a" * 64
        if scenario == "deploy-with-recovery":
            run["expectedOutcome"] += "\nrke2RecoveryManifestSha256=" + "a" * 64
    plan = root / "run.json"
    if scenario == "deploy-readiness-no-run-pin":
        run["expectedOutcome"] = run["expectedOutcome"].split("\nstagingDeploySha256=")[0]
    save(plan, run)
    if scenario == "changed-package":
        inputs["execution"]["cleanupPlanRef"] = "controlled:revised-cleanup"
        save(root / "staging-inputs.json", inputs)
    elif scenario == "changed-provenance":
        verified["qualification"]["receiptSha256"] = "b" * 64
    elif scenario == "changed-effective-inventory":
        monkeypatch.setattr(
            staging, "verify_effective_inventory", lambda *_: ("d" * 64, "new-ansible"),
        )
    if scenario == "deploy-readiness-no-run-pin":
        rejected = staging.check_staging(root, run_plan_path=plan, **options)
        assert rejected["inputsComplete"]
        assert "stagingDeploySha256" in rejected["run"]["issue"]
        return
    if scenario == "deploy-readiness-overlay-change":
        save(overlay_path, {**readiness_policy, "serverCaSHA256": "c" * 64})
        rejected = staging.check_staging(root, run_plan_path=plan, **options)
        assert not rejected["inputsComplete"] and "run" not in rejected
        assert any(issue["path"] == "/localInventory" for issue in rejected["issues"])
        write_inventory(
            staging.rke2_readiness_overlay(load_config(config), overlay_path), activated_inventory,
        )
        rejected = staging.check_staging(root, run_plan_path=plan, **options)
        assert rejected["inputsComplete"] and rejected["run"]["status"] == "PLAN_INVALID"
        assert "stagingExecutionSha256" in rejected["run"]["issue"]
        return
    if scenario == "deploy-readiness-pin-change":
        changed = yaml.safe_load(config.read_text())
        changed["spec"]["platform"]["loadBalancer"]["apiReadiness"]["serverCaSHA256"] = "c" * 64
        config.write_text(yaml.safe_dump(changed))
        write_inventory(load_config(config), inventory)
        denied = staging.check_staging(root, run_plan_path=plan, **options)
        assert not denied["inputsComplete"] and "run" not in denied
        paths = {issue["path"] for issue in denied["issues"]}
        assert "/assessment/subject/configSha256" in paths
        assert any(issue["path"] == "/inputs/deployment/renderedInventorySha256"
                   for issue in denied["issues"])
        return
    current = staging.check_staging(root, **options)
    assert current["scopeSha256"] == baseline["scopeSha256"]
    backend = StagingAuthorityFixture(current, inputs, now)
    approve_package = backend.approval

    def approve(reference, *, purpose, payload_sha256, now):
        if purpose == "run:fixture":
            backend.calls.append(purpose)
            assert payload_sha256 == run_authorization_digest(
                baseline["scopeSha256"], "fixture", run,
            )
            return Approval("deputy:changeAuthority", start, end)
        return approve_package(reference, purpose=purpose, payload_sha256=payload_sha256, now=now)

    monkeypatch.setattr(backend, "approval", approve)
    workspace = None
    if scenario.startswith("deploy"):
        workspace = root / "private"
        workspace.mkdir(mode=0o700)
        fixture_contents = {
            "RKE2/K3s token": b"synthetic-token-for-tests-only",
            "Keepalived authentication": b"TestOnly",
            "etcd S3 configuration": b"etcd-s3-insecure=false\n",
        }
        for name, secret in required_deployment_secret_files(load_config(config)).items():
            assert root.parent in secret.resolve().parents
            secret.parent.mkdir(parents=True, exist_ok=True)
            if not readiness and scenario != "deploy-missing-secret":
                secret.write_bytes(fixture_contents[name])
        committed_playbook = checkout / baseline["playbookTargeting"]["entrypoint"]
        expected_playbook = committed_playbook.read_bytes()
        committed_playbook.write_bytes(b"uncommitted edit")
    checked = staging.check_staging(
        root, run_plan_path=plan, backend=backend, deployment_root=workspace, **options,
    )
    if scenario not in {"deploy-missing-secret", "deploy-missing-ssh-file"}:
        assert checked["inputsComplete"], checked["issues"]
    if scenario in {"exact", "deploy", "deploy-readiness", "deploy-readiness-overlay"}:
        assert checked["run"]["status"] == "RUN_DECISION_VERIFIED"
        assert checked["run"]["stagingExecutionSha256"] == package_digest
        assert checked["run"]["stagingExecution"] == {
            "approvalRef": inputs["execution"]["authorizationRef"],
            "inputPackageSha256": baseline["inputPackageSha256"],
            "inventoryFileSha256": baseline["localInventorySha256"],
            "effectiveInventorySha256": baseline["effectiveInventorySha256"],
            "playbookTargetingSha256": baseline["playbookTargetingSha256"],
            "artifactProvenanceSha256": baseline["artifactProvenanceSha256"],
            "qualificationValidUntil": verified["qualification"]["freshnessExpiresAt"],
            "changeAuthority": inputs["authorities"]["changeAuthority"],
        }
        assert "run:fixture" in backend.calls
        if scenario.startswith("deploy"):
            assert checked["run"]["deploymentPlanVerified"]
            assert checked["deploymentEntrypoint"] == baseline["playbookTargeting"]["entrypoint"]
            assert (workspace / checked["deploymentEntrypoint"]).read_bytes() == expected_playbook
            assert not (workspace / ".github").exists()
            saved_inventory = workspace / "inventory.yml"
            assert saved_inventory.read_bytes() == options["inventory_path"].read_bytes()
            assert (workspace / "known_hosts").read_bytes() == known_hosts.read_bytes()
            if readiness and os.name == "posix":
                from certweaver import staging_deployment

                def local_transcript(
                    _command, _workspace, _environment, transcript, _remaining, *, unit,
                ):
                    transcript.write(b"synthetic activation fixture\n")
                    return 0

                # Keep a current window for the recorder; the fixture already verified this one.
                checked["ansibleCoreVersion"] = "2.21.5"
                monkeypatch.setattr(staging_deployment, "_controller_home", lambda: root)
                monkeypatch.setattr(staging_deployment, "_run_in_scope", local_transcript)
                evidence = root / "activation-evidence"
                assert staging_deployment.record_execution(
                    evidence, ["fixture"], workspace, {}, checked,
                ) == 0
                planned = {**run, "stagingExecution": checked["run"]["stagingExecution"]}
                raw = (evidence / "receipt.json").read_bytes()
                replayed = staging_deployment.deployment_evidence_run(raw, {"fixture": planned})
                assert replayed["passed"]
                assert replayed["entrypoint"] == checked["deploymentEntrypoint"]
                tampered = raw.replace(b"rke2-api-readiness.yml", b"rke2-ha.yml")
                with pytest.raises(ValueError, match="differs from the approved"):
                    staging_deployment.deployment_evidence_run(tampered, {"fixture": planned})
            if os.name == "posix":
                assert saved_inventory.stat().st_mode & 0o777 == 0o600
    elif scenario == "deploy-missing-ssh-file":
        assert not checked["inputsComplete"] and not backend.calls
        assert any(issue["path"] == "/localSshKnownHosts" for issue in checked["issues"])
        return
    elif scenario == "deploy-missing-secret":
        assert not checked["inputsComplete"] and not backend.calls
        assert any(issue["path"] == "/localConfig/secretFiles" for issue in checked["issues"])
        assert "deploymentEntrypoint" not in checked
        return
    else:
        assert checked["run"]["status"] == "PLAN_INVALID"
        pin_name = "stagingDeploySha256" if scenario.startswith("deploy") else (
            "stagingExecutionSha256"
        )
        if scenario == "deploy-readiness-procedure":
            pin_name = "reviewed HA-04 procedure"
        if scenario in {"deploy-with-https", "deploy-with-recovery"}:
            pin_name = "dedicated installation run"
        if scenario in {
            "deploy-missing-ssh-pin", "deploy-changed-ssh-file", "deploy-duplicate-ssh-pin",
        }:
            pin_name = "stagingSshKnownHostsSha256"
        assert pin_name in checked["run"]["issue"]
        assert "authorizationSha256" not in checked["run"] and not backend.calls
    assert checked["inputsComplete"] and not checked["executionAuthorized"]


@pytest.mark.parametrize("scenario", [
    "package-start-at-expiry", "run-start-at-expiry", "run-crosses-expiry", "run-ends-at-expiry",
    "receipt-expired-before-approval", "receipt-expired-during-approval",
])
def test_qualification_expiry_blocks_staging_authorization(packet, monkeypatch, scenario):
    root, _, inputs, config, inventory = packet
    moment = datetime.now(UTC).replace(microsecond=0)
    expiry = moment + timedelta(minutes=1)
    package_start = (
        expiry if scenario == "package-start-at-expiry" else moment - timedelta(minutes=2)
    )
    inputs["execution"].update(
        windowStart=package_start.isoformat(), windowEnd=(moment + timedelta(hours=1)).isoformat(),
    )
    baseline = inspect(packet)
    verified = {
        "artifacts": [{"artifactId": "fixture-wheel"}],
        "qualification": {"freshnessExpiresAt": expiry.isoformat()},
    }
    monkeypatch.setattr(
        "certweaver.staging_provenance.verify_staging_provenance", lambda *_, **__: verified,
    )
    path = root / "run.json"
    run_start = expiry if scenario in {"run-start-at-expiry", "package-start-at-expiry"} else moment
    run_end = expiry if scenario in {
        "run-ends-at-expiry", "receipt-expired-before-approval", "receipt-expired-during-approval",
    } else moment + timedelta(minutes=3)
    save(path, {
        "runId": "fixture", "procedureRef": "controlled:procedure", "operatorRef": "actor:operator",
        "expectedOutcome": "Fixture", "subjectBindingSha256": baseline["scopeSha256"],
        "windowStart": run_start.isoformat(),
        "windowEnd": run_end.isoformat(),
        "authorizationRef": "controlled:fixture-run",
    })
    options = dict(
        config_path=config, inventory_path=inventory, run_plan_path=path,
        provenance_inputs=root / "fixture-policy.json",
    )
    offline = staging.check_staging(root, now=moment, **options)
    backend = StagingAuthorityFixture(offline, inputs, moment)
    original = backend.approval

    def approve(reference, *, purpose, payload_sha256, now):
        if purpose == "run:fixture":
            backend.calls.append(purpose)
            assert payload_sha256 == offline["run"]["authorizationSha256"]
            return Approval("deputy:changeAuthority", moment - timedelta(minutes=1), run_end)
        return original(reference, purpose=purpose, payload_sha256=payload_sha256, now=now)

    monkeypatch.setattr(backend, "approval", approve)
    if scenario in {"receipt-expired-before-approval", "receipt-expired-during-approval"}:
        during = scenario == "receipt-expired-during-approval"

        class Clock(datetime):
            times = iter([moment, moment if during else expiry, expiry])

            @classmethod
            def now(cls, tz):
                return next(cls.times)

        monkeypatch.setattr(staging, "datetime", Clock)
        report = staging.check_staging(root, backend=backend, **options)
        assert bool(backend.calls) is during
        assert report["authorizationStatus"] == "QUALIFICATION_EXPIRED"
    else:
        report = staging.check_staging(root, backend=backend, now=moment, **options)
        assert bool(backend.calls) is (scenario == "run-ends-at-expiry")
    if scenario == "run-ends-at-expiry":
        assert report["authorizationVerified"] and report["run"]["authorizationVerified"]
        assert report["run"]["windowOpen"] and not report["executionAuthorized"]
        return
    assert not report["authorizationVerified"] and not report["executionAuthorized"]
    if scenario == "package-start-at-expiry":
        assert not report["inputsComplete"] and "executionAuthorizationSha256" not in report
    else:
        assert report["run"]["status"] == "PLAN_INVALID"
        assert not report["run"]["windowOpen"] and "authorizationSha256" not in report["run"]
    if scenario.startswith("receipt-expired"):
        assert not report["executionWindowOpen"] and "executionAuthorizationSha256" not in report
    if scenario == "run-crosses-expiry":
        assert "does not cover the planned run window" in report["run"]["issue"]


def test_criterion_key_order_does_not_change_semantic_binding(packet):
    control = packet[1]["controls"]["GOV-01"]
    control["criteriaResults"] = dict(reversed(list(control["criteriaResults"].items())))
    assert inspect(packet)["inputsComplete"]


@pytest.mark.parametrize("body", ["[]", "[broken", "spec: {mode: invalid}"])
def test_bad_configuration_contents_are_reported_without_echo(packet, body):
    packet[3].write_text(body)
    assert not inspect(packet)["inputsComplete"]


@pytest.mark.parametrize("body", ["[]", "x" * 100])
def test_nonmapping_and_oversized_inventory_are_blocked(packet, body, monkeypatch):
    packet[4].write_text(body)
    original = staging._check_inventory

    def bounded(*args, **kwargs):
        monkeypatch.setattr(staging, "MAX_DOCUMENT_BYTES", 20)
        return original(*args, **kwargs)

    monkeypatch.setattr(staging, "_check_inventory", bounded)
    assert not inspect(packet)["inputsComplete"]


def test_json_size_limit_and_invalid_packaged_template_fail_closed(tmp_path, monkeypatch):
    path = tmp_path / "oversized.json"
    path.write_text('{"value":"' + "x" * 100 + '"}')
    monkeypatch.setattr(staging, "MAX_DOCUMENT_BYTES", 20)
    with pytest.raises(ConfigurationError):
        staging._read(path)
    target = tmp_path / "docs/readiness"
    target.mkdir(parents=True)
    (target / "enterprise-assessment.template.json").write_text("{}")
    monkeypatch.setattr(staging, "project_root", lambda: tmp_path)
    with pytest.raises(ConfigurationError, match="Packaged assessment template"):
        staging._template()


def test_cli_exit_codes_and_private_value_redaction(packet, capsys):
    root, _, inputs, config, inventory = packet
    parser = cli.build_parser()
    args = parser.parse_args(
        [
            "staging-check",
            str(root),
            "--config",
            str(config),
            "--inventory",
            str(inventory),
            "--json",
        ]
    )
    assert args.func(args) == 0
    assert not json.loads(capsys.readouterr().out)["executionAuthorized"]
    inputs["access"]["kubeconfigRef"] = None
    inspect(packet)
    args.json = False
    assert args.func(args) == 2
    assert "/inputs/access/kubeconfigRef" in capsys.readouterr().out


def test_cli_rejects_denied_decision_when_authority_requested(packet, capsys, monkeypatch):
    root, _, inputs, config, inventory = packet
    offline = inspect(packet)
    moment = datetime.now(UTC)
    authority = StagingAuthorityFixture(offline, inputs, moment)
    authority.mutation = staging.EXECUTION_PURPOSE
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda _: authority)
    original = staging.check_staging
    monkeypatch.setattr(cli, "check_staging", lambda *a, **kw: original(*a, now=moment, **kw))
    args = cli.build_parser().parse_args([
        "staging-check", str(root), "--config", str(config), "--inventory", str(inventory),
        "--authority-config", str(root / "authority.json"), "--json",
    ])
    assert args.func(args) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["authorizationStatus"] == "EXECUTION_DECISION_DENIED"
    assert report["inputsComplete"] and not report["authorizationVerified"]
    assert authority.calls == [staging.EXECUTION_PURPOSE]


@pytest.mark.parametrize(
    "scenario", ["valid", "closed", "digest-mismatch", "changed-plan", "partial", "weaker-margin"],
)
def test_https_watch_requires_authenticated_matching_run_before_contact(
    tmp_path, scenario, monkeypatch, capsys,
):
    from cryptography.hazmat.primitives.serialization import Encoding
    from test_internal_https import _root

    _, ca = _root()
    root = tmp_path / "root.pem"
    root.write_bytes(ca.public_bytes(Encoding.PEM))
    moment = datetime.now(UTC)
    plan = {
        "runId": "tls-renewal", "procedureRef": "controlled:procedure",
        "operatorRef": "actor:operator", "expectedOutcome": "Verified rotation",
        "subjectBindingSha256": "a" * 64, "windowStart": moment.isoformat(),
        "windowEnd": (moment + timedelta(minutes=1)).isoformat(),
    }
    parser = cli.build_parser()
    argv = [
        "internal-https-watch", "--profile", "profile.json", "--root-ca", str(root),
        "--name", "service.example", "--address", "127.0.0.1",
        "--minimum-remaining-seconds", "120", "--samples", "3", "--interval-seconds", "1",
        "--baseline-leaf-sha256", "a" * 64, "--max-gap-seconds", "2",
    ]
    monkeypatch.setattr(cli, "_internal_https_profile", lambda _: {
        "directoryURL": "https://step-ca.example/acme/kubernetes/directory",
        "rootDerSHA256": hashlib.sha256(ca.public_bytes(Encoding.DER)).hexdigest(),
        "issuerName": "step-ca-internal", "ingressClass": "traefik",
        "services": [{
            "dnsName": "service.example", "namespace": "workload", "certificateName": "service-tls",
            "tlsSecretName": "workload-tls",
        }],
    })
    args = parser.parse_args([*argv, "--print-capture-digest"])
    assert args.func(args) == 0
    digest = capsys.readouterr().out.strip()
    if scenario == "digest-mismatch":
        digest = "d" * 64
    plan["expectedOutcome"] += f"\nhttpsCaptureSha256={digest}"
    path = tmp_path / "plan.json"
    save(path, plan)
    binding = staging.run_plan_binding(plan)
    report = {
        "authorizationVerified": True,
        "run": {
            **binding, "status": "RUN_DECISION_VERIFIED",
            "authorizationVerified": True, "windowOpen": scenario != "closed",
        },
    }
    if scenario == "changed-plan":
        report["run"]["authorizationSha256"] = "e" * 64
    fake_backend = object()
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda _: fake_backend)
    def preflight(*args, **kwargs):
        assessment = {
            "subject": {"assuranceClaim": "PRODUCTION_LAUNCH"},
            "approvedObjectives": {
                "renewalSafetyByCertificateClass": {
                    "target": (
                        "workload/service-tls service.example minimumRemainingSeconds="
                        + ("121" if scenario == "weaker-margin" else "120")
                        + " maximumGapSeconds=2"
                    ),
                    "unitAndWindow": "seconds",
                    "measurementRef": "controlled:procedure",
                },
            },
        }
        staging._check_https_cutover_run(report["run"], plan, kwargs["https_capture"], assessment)
        return report

    monkeypatch.setattr(cli, "check_staging", preflight)
    calls = []

    def observe(*args, **kwargs):
        calls.append(kwargs["run"])
        return []

    monkeypatch.setattr(cli, "watch_internal_https", observe)
    flags = ["--staging-directory", str(tmp_path), "--staging-config", "certweaver.yml",
             "--staging-inventory", "inventory.yml", "--authority-config", "authority.json"]
    args = parser.parse_args([*argv, "--run-plan", str(path),
                              *(flags if scenario != "partial" else [])])
    if scenario == "valid":
        assert args.func(args) == 0
        assert calls == [binding]
    else:
        with pytest.raises(ConfigurationError, match="(requires|does not bind|weaker)"):
            args.func(args)
        assert not calls


def test_deployment_validation_rejects_unpinned_adapter_before_authority(
    packet, monkeypatch
):
    _, assessment, inputs, config, inventory = packet
    loaded = load_config(config)
    loaded.pop("__source_path__")
    loaded["spec"]["environment"] = "staging"
    loaded["spec"]["adapters"]["enabled"] = ["acme-sh"]
    config.write_text(yaml.safe_dump(loaded), encoding="utf-8")
    assessment["subject"]["selectedAdapters"] = ["acme-sh"]
    assessment["subject"]["configSha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
    rendered = inventory_from_config(load_config(config))
    inputs["deployment"]["renderedInventorySha256"] = canonical_digest(rendered)
    write_inventory(load_config(config), inventory)
    assert staging.validate_config(load_config(config)).ok
    checked = inspect(packet)
    assert not checked["inputsComplete"]
    assert any(issue["path"] == "/localConfig" for issue in checked["issues"])
    assert "executionAuthorizationSha256" not in checked
