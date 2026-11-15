"""Protect the offline gate's deployed-input translation and failure boundaries."""

import runpy

import pytest
import yaml
from jinja2 import UndefinedError

from certweaver.config import load_config
from certweaver.registry import project_root
from certweaver.render import inventory_from_config

tools = runpy.run_path(str(project_root() / "scripts/check-platform-baseline.py"))


@pytest.mark.parametrize("value", ["a&b<node>\"quoted'", "café/path?x=1&y=2", "{{ literal }}"])
def test_helm_argument_text_context_preserves_values_without_html_encoding(value):
    task = {
        "ansible.builtin.command": {
            "argv": [
                "helm",
                "upgrade",
                "--install",
                "release",
                "chart.tgz",
                "--set",
                "value={{ raw }}",
            ]
        }
    }
    result = tools["template_arguments"](task, {"raw": value}, project_root())
    assert result == ["template", "release", "chart.tgz", "--set", "value=" + value]


def test_helm_argument_translation_still_rejects_missing_variables():
    task = {
        "ansible.builtin.command": {
            "argv": ["helm", "upgrade", "--install", "release", "{{ absent }}"]
        }
    }
    with pytest.raises(UndefinedError):
        tools["template_arguments"](task, {}, project_root())


def test_baseline_translates_actual_deployment_overrides_and_private_values_paths():
    root = project_root()
    variables = inventory_from_config(load_config(root / "config/certweaver.example.yml"))["all"][
        "vars"
    ]
    variables["certweaver_chart_archive_path"] = "/private/verified.tgz"
    tasks = yaml.safe_load(
        (root / "roles/cluster_addons/tasks/main.yml").read_text(encoding="utf-8")
    )
    task = next(
        t for t in tasks if t["name"] == "Install Traefik without independent ACME resolver"
    )
    args = tools["template_arguments"](task, variables, root)
    assert args[:3] == ["template", "traefik", "/private/verified.tgz"]
    assert str(root / "kubernetes/traefik/values.yaml") in args
    assert "ports.web.nodePort=30080" in args
    assert "ports.websecure.nodePort=30443" in args
    assert not {"--wait", "--timeout", "--create-namespace"} & set(args)


@pytest.mark.parametrize("ha", [True, False])
def test_addon_replica_and_disruption_settings_follow_explicit_topology(ha):
    root = project_root()
    config = load_config(root / "examples/configs/existing-kubernetes.yml")
    config["spec"]["addons"]["certManager"]["highAvailability"] = ha
    config["spec"]["addons"]["approverPolicy"]["highAvailability"] = ha
    config["spec"]["addons"]["trustManager"]["highAvailability"] = ha
    config["spec"]["addons"]["traefik"]["highAvailability"] = ha
    variables = inventory_from_config(config)["all"]["vars"]
    variables["certweaver_chart_archive_path"] = "/private/verified.tgz"
    tasks = yaml.safe_load((root / "roles/cluster_addons/tasks/main.yml").read_text())
    cert_task = next(t for t in tasks if t["name"] == "Install cert-manager")
    traefik_task = next(
        t for t in tasks if t["name"] == "Install Traefik without independent ACME resolver"
    )
    cert_args = tools["template_arguments"](cert_task, variables, root)
    traefik_args = tools["template_arguments"](traefik_task, variables, root)
    assert f"replicaCount={2 if ha else 1}" in cert_args
    assert f"webhook.replicaCount={3 if ha else 1}" in cert_args
    assert f"cainjector.replicaCount={2 if ha else 1}" in cert_args
    for prefix in ("", "webhook.", "cainjector."):
        assert f"{prefix}podDisruptionBudget.enabled={str(ha).lower()}" in cert_args
    assert f"deployment.replicas={3 if ha else 1}" in traefik_args
    assert f"podDisruptionBudget.enabled={str(ha).lower()}" in traefik_args
    for name in ("Install approver-policy", "Install trust-manager"):
        task = next(t for t in tasks if t["name"] == name)
        args = tools["template_arguments"](task, variables, root)
        assert f"replicaCount={2 if ha else 1}" in args
        assert f"podDisruptionBudget.enabled={str(ha).lower()}" in args
        if name == "Install approver-policy":
            digest_index = args.index("--set-string") + 1
            assert args[digest_index] == (
                f"image.digest={config['spec']['versions']['approverPolicyImageDigest']}"
            )


@pytest.mark.parametrize("kind", ["certManager", "approverPolicy", "trustManager", "traefik"])
def test_single_node_render_guard_requires_one_replica_and_no_disruption_budget(kind):
    names = (
        ["cert-manager", "cert-manager-webhook", "cert-manager-cainjector"]
        if kind == "certManager"
        else ["cert-manager-approver-policy"]
        if kind == "approverPolicy"
        else ["trust-manager"]
        if kind == "trustManager"
        else ["traefik"]
    )
    docs = [
        {"kind": "Deployment", "metadata": {"name": name}, "spec": {"replicas": 1}}
        for name in names
    ]
    tools["inspect_single_node_addons"](kind, docs)
    docs[0]["spec"]["replicas"] = 2
    with pytest.raises(ValueError, match="one replica"):
        tools["inspect_single_node_addons"](kind, docs)
    docs[0]["spec"]["replicas"] = 1
    docs.append({"kind": "PodDisruptionBudget", "metadata": {"name": "unexpected"}})
    with pytest.raises(ValueError, match="disruption budgets"):
        tools["inspect_single_node_addons"](kind, docs)


@pytest.mark.parametrize("flag", ["--disable-openapi-validation", "--skip-schema-validation"])
def test_unhandled_deployment_flags_cannot_silently_escape_the_offline_gate(flag):
    task = {
        "ansible.builtin.command": {"argv": ["helm", "upgrade", "--install", "x", "x.tgz", flag]}
    }
    with pytest.raises(ValueError, match="Unhandled deployed chart flag"):
        tools["template_arguments"](task, {}, project_root())


def test_fresh_cluster_baseline_rejects_a_retired_api_before_resource_checks():
    with pytest.raises(ValueError, match="Retired API"):
        tools["inspect_rendered"](
            "traefik", [{"apiVersion": "policy/v1beta1", "kind": "PodDisruptionBudget"}]
        )


@pytest.mark.parametrize(
    "flags,accepted",
    [
        (["--controllers=-certificaterequests-approver"], True),
        ([], False),
        (["--controllers=*"], False),
        (["--controllers=-certificaterequests-approver", "--controllers=*"], False),
    ],
)
def test_automatic_approval_guard_rejects_missing_or_overridden_negative_selection(flags, accepted):
    resources = [
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "cert-manager"},
            "spec": {
                "template": {
                    "spec": {
                        "containers": [{"args": flags}],
                        "priorityClassName": "system-cluster-critical",
                    }
                }
            },
        }
    ]
    if accepted:
        tools["inspect_rendered"]("certManager", resources)
    else:
        with pytest.raises(ValueError, match="Automatic CertificateRequest approval"):
            tools["inspect_rendered"]("certManager", resources)
