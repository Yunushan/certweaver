from __future__ import annotations

import runpy
import shutil
import tarfile
from io import BytesIO

import pytest
import yaml
from jinja2 import Environment, StrictUndefined

from certweaver.config import load_config, validate_config
from certweaver.registry import project_root
from certweaver.render import inventory_from_config

PIN = "sha256:" + "a" * 64  # Format-only fixture; never production approval.
STEP_CHART_SHA256 = "1a211cfa59eab3bea4712a7b344e8c8e8714ee784655b6ba36d9689870044c03"
CERT_MANAGER_PINS = {
    "controller": "sha256:" + "1" * 64,
    "webhook": "sha256:" + "2" * 64,
    "cainjector": "sha256:" + "3" * 64,
    "startupapicheck": "sha256:" + "4" * 64,
    "acmesolver": "sha256:" + "5" * 64,
}


@pytest.mark.parametrize("pinned", [False, True])
def test_cert_manager_image_digests_reach_the_helm_install(pinned):
    config = load_config(project_root() / "config/certweaver.example.yml")
    if pinned:
        config["spec"]["versions"]["certManagerImageDigests"] = CERT_MANAGER_PINS
    assert validate_config(config, for_deployment=True).ok
    inventory_vars = inventory_from_config(config)["all"]["vars"]
    role = project_root() / "roles/cluster_addons/tasks/main.yml"
    tasks = yaml.safe_load(role.read_text(encoding="utf-8"))
    install = next(task for task in tasks if task["name"] == "Install cert-manager")
    argv = install["ansible.builtin.command"]["argv"]
    template = Environment(undefined=StrictUndefined).from_string(
        argv[argv.index("--set-string") + 1]
    )
    result = template.render(**inventory_vars, **install["vars"])
    if not pinned:
        assert "certweaver_cert_manager_image_digests" not in inventory_vars
        assert result == ""
        return
    assert inventory_vars["certweaver_cert_manager_image_digests"] == CERT_MANAGER_PINS
    assert dict(pair.split("=") for pair in result.split(",")) == {
        "image.digest": CERT_MANAGER_PINS["controller"],
        "webhook.image.digest": CERT_MANAGER_PINS["webhook"],
        "cainjector.image.digest": CERT_MANAGER_PINS["cainjector"],
        "startupapicheck.image.digest": CERT_MANAGER_PINS["startupapicheck"],
        "acmesolver.image.digest": CERT_MANAGER_PINS["acmesolver"],
    }


@pytest.mark.parametrize(("mode", "environment", "retain"), [
    ("rke2-ha", "staging", True), ("rke2-ha", "production", False),
    ("existing-kubernetes", "staging", False),
])
def test_cert_manager_startup_evidence_is_only_retained_for_staged_rke2(mode, environment, retain):
    tasks = yaml.safe_load((project_root() / "roles/cluster_addons/tasks/main.yml").read_text())
    install = next(task for task in tasks if task["name"] == "Install cert-manager")
    values = next(arg for arg in install["ansible.builtin.command"]["argv"]
                  if "cainjector.podDisruptionBudget.enabled=" in arg)
    jinja = Environment(undefined=StrictUndefined)
    jinja.filters["bool"] = bool
    rendered = jinja.from_string(values).render(
        certweaver_mode=mode, certweaver_environment=environment,
        certweaver_addons={"certManager": {"highAvailability": True}}, **install["vars"],
    )
    expected = ["cainjector.podDisruptionBudget.enabled=true"]
    if retain:
        expected.extend([
            r"startupapicheck.jobAnnotations.helm\.sh/hook-delete-policy=before-hook-creation",
            "startupapicheck.ttlSecondsAfterFinished=3600",
        ])
    assert rendered.split(",") == expected


@pytest.mark.parametrize("pins", [
    {},
    {"controller": PIN},
    {**CERT_MANAGER_PINS, "unexpected": PIN},
    {**CERT_MANAGER_PINS, "acmesolver": ""},
    {**CERT_MANAGER_PINS, "cainjector": "v1.21.3"},
    {**CERT_MANAGER_PINS, "controller": PIN.upper()},
    {**CERT_MANAGER_PINS, "startupapicheck": PIN + "\n"},
    {**CERT_MANAGER_PINS, "webhook": 1},
])
def test_cert_manager_rejects_unreviewed_image_pin_sets(pins):
    config = load_config(project_root() / "config/certweaver.example.yml")
    config["spec"]["versions"]["certManagerImageDigests"] = pins
    result = validate_config(config, for_deployment=True)
    assert not result.ok
    assert any("spec.versions.certManagerImageDigests" in failure for failure in result.errors)


@pytest.mark.parametrize(
    "addon,version",
    [
        ("certManager", "certManager"),
        ("approverPolicy", "approverPolicy"),
        ("trustManager", "trustManager"),
        ("csiDriver", "csiDriver"),
        ("traefik", "traefikChart"),
    ],
)
def test_each_enabled_core_chart_requires_its_own_archive_identity(addon, version):
    data = load_config(project_root() / "config/certweaver.example.yml")
    data["spec"]["addons"][addon]["enabled"] = True
    del data["spec"]["versions"]["chartChecksums"][addon]
    assert any(f"chartChecksums.{addon}" in e for e in validate_config(data).errors)
    data["spec"]["environment"] = "staging"
    assert validate_config(data).ok
    assert any(f"chartChecksums.{addon}" in w for w in validate_config(data).warnings)
    assert not validate_config(data, for_deployment=True).ok
    data["spec"]["versions"]["chartChecksums"][addon] = PIN
    data["spec"]["versions"][version] = "v1.2.3"
    assert validate_config(data, for_deployment=True).ok
    assert inventory_from_config(data)["all"]["vars"]["certweaver_chart_checksums"][addon] == PIN


@pytest.mark.parametrize("version", ["latest", "^1.0.0", ">=1.2.3", "*", "1.2", 42, {}])
def test_chart_ranges_and_nonversion_values_are_rejected(version):
    data = load_config(project_root() / "config/certweaver.example.yml")
    data["spec"]["addons"]["traefik"]["chartVersion"] = version
    assert any("literal release version" in e for e in validate_config(data).errors)


@pytest.mark.parametrize(
    "slug,key", [("step-ca", "step_ca_chart"), ("openbao-pki", "openbao_chart")]
)
def test_kubernetes_adapter_chart_inputs_are_mandatory_only_for_chart_paths(slug, key):
    data = load_config(project_root() / "examples/configs/standalone.yml")
    data["spec"]["adapters"]["enabled"] = [slug]
    data["spec"]["adapters"]["options"][slug] = {"installMode": "kubernetes"}
    assert any(key in e for e in validate_config(data, for_deployment=True).errors)
    data["spec"]["adapters"]["versions"][key] = "1.2.3"
    data["spec"]["adapters"]["checksums"][key] = PIN
    assert validate_config(data, for_deployment=True).ok


def test_spire_and_crds_have_independent_versions_and_checksums():
    data = load_config(project_root() / "config/certweaver.example.yml")
    data["spec"]["adapters"]["enabled"] = ["spire"]
    for key, version in [("spire_chart", "1.2.3"), ("spire_crds_chart", "0.4.5")]:
        data["spec"]["adapters"]["versions"][key] = version
        data["spec"]["adapters"]["checksums"][key] = PIN
    assert validate_config(data, for_deployment=True).ok
    del data["spec"]["adapters"]["checksums"]["spire_crds_chart"]
    assert any("spire_crds_chart" in e for e in validate_config(data).errors)


def test_existing_step_ca_requires_the_reviewed_chart_and_image_pins():
    data = load_config(project_root() / "examples/configs/rke2-ha.yml")
    spec = data["spec"]
    spec["adapters"]["enabled"] = ["step-ca"]
    options = spec["adapters"]["options"]["step-ca"]
    options.update(existingCA=True, installMode="kubernetes")
    assert any("existingCA requires" in e for e in validate_config(data).errors)
    spec["adapters"]["versions"].update(step_ca_chart="1.30.1", step_ca_image=PIN)
    spec["adapters"]["checksums"]["step_ca_chart"] = f"sha256:{STEP_CHART_SHA256}"
    assert validate_config(data, for_deployment=True).ok
    options["imageRepository"] = "registry.example.invalid:5000/pki/step-ca"
    assert validate_config(data, for_deployment=True).ok
    for repository in ("step-ca", "registry.example.invalid/pki/step-ca:latest",
                       "registry.example.invalid/pki/step-ca@sha256:" + "a" * 64):
        options["imageRepository"] = repository
        assert any("imageRepository must" in e for e in validate_config(data).errors)
    options["existingCA"] = "true"
    assert any("existingCA must be a boolean" in e for e in validate_config(data).errors)


def test_existing_ca_archive_omits_bootstrap_and_tests(tmp_path, monkeypatch):
    import hashlib

    script = project_root() / "roles/verified_chart/files/prepare-step-ca-chart.py"
    globals_ = runpy.run_path(str(script))
    derive = globals_["derive"]
    source = tmp_path / "original.tgz"
    output = tmp_path / "derived.tgz"
    chart = "step-certificates/Chart.yaml"
    workload = globals_["STATEFULSET"]
    with tarfile.open(source, "w:gz") as archive:
        for name in (chart, workload, *globals_["OMIT"]):
            payload = globals_["POD_MARKER"] + b"fixture\n" if name == workload else b"unchanged"
            entry = tarfile.TarInfo(name)
            entry.size = len(payload)
            archive.addfile(entry, BytesIO(payload))
    with pytest.raises(ValueError, match="reviewed Smallstep"):
        derive(source, output)
    assert not output.exists()
    monkeypatch.setitem(
        derive.__globals__, "UPSTREAM_SHA256", hashlib.sha256(source.read_bytes()).hexdigest()
    )
    assert derive(source, output)
    with tarfile.open(output) as archive:
        assert archive.getnames() == [chart, workload]
        assert archive.extractfile(chart).read() == b"unchanged"
        assert b"automountServiceAccountToken: false\n" in archive.extractfile(workload).read()
    assert not derive(source, output)


@pytest.mark.parametrize("change", ["remote-ref", "no-helper", "unverified", "dependency-update"])
def test_source_guard_rejects_unverified_chart_installation(tmp_path, change):
    shutil.copytree(project_root() / "roles", tmp_path / "roles")
    path = tmp_path / "roles/cluster_addons/tasks/main.yml"
    document = yaml.safe_load(path.read_text())
    index = next(i for i, task in enumerate(document) if task["name"] == "Install cert-manager")
    install = document[index]
    if change == "remote-ref":
        install["ansible.builtin.command"]["argv"][4] = "oci://example.invalid/unverified"
    elif change == "no-helper":
        document.pop(index - 1)
    elif change == "unverified":
        install["when"].remove("certweaver_chart_verified | default(false) | bool")
    else:
        install["ansible.builtin.command"]["argv"].append("--dependency-update")
    path.write_text(yaml.safe_dump(document))
    inspect = runpy.run_path(str(project_root() / "scripts/check-adapter-acquisition.py"))[
        "inspect"
    ]
    assert inspect(tmp_path)["guardErrors"]


def test_source_inventory_retains_all_ten_chart_identities_and_expected_archive_hash_inputs():
    inspect = runpy.run_path(str(project_root() / "scripts/check-adapter-acquisition.py"))[
        "inspect"
    ]
    report = inspect(project_root())
    charts = [e for e in report["entries"] if e["kind"] == "helm-chart"]
    assert len({e["declaration"]["key"] for e in charts}) == 10
    assert not report["guardErrors"]
    assert all(e["declaration"]["checksum"] and e["declaration"]["version"] for e in charts)


@pytest.mark.parametrize(
    "slug,addon",
    [
        ("cert-manager", "certManager"),
        ("trust-manager", "trustManager"),
        ("cert-manager-csi-driver", "csiDriver"),
        ("traefik-acme", "traefik"),
    ],
)
def test_adapter_cannot_claim_a_disabled_core_chart(slug, addon):
    data = load_config(project_root() / "config/certweaver.example.yml")
    data["spec"]["adapters"]["enabled"] = [slug]
    data["spec"]["addons"][addon]["enabled"] = False
    assert any("Adapter " + slug + " requires enabled" in e for e in validate_config(data).errors)
