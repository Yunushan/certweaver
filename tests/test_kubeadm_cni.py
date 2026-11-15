"""Exercise CNI artifact and apply logic with synthetic manifests and clients."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest
import yaml

from certweaver.errors import ConfigurationError
from certweaver.kubeadm import inspect_cni_artifact, validate_cni_artifact
from certweaver.registry import project_root

IMAGE = "registry.example.invalid/network/agent@sha256:" + "a" * 64
SIDECAR = "registry.example.invalid/network/helper@sha256:" + "b" * 64


@pytest.fixture
def manifest():
    resource = {
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {"name": "cni-agent"},
        "spec": {
            "template": {
                "spec": {
                    "containers": [{"name": "agent", "image": IMAGE}],
                    "initContainers": [{"name": "helper", "image": SIDECAR}],
                }
            }
        },
    }
    return yaml.safe_dump(resource, sort_keys=False)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def test_cni_accepts_a_vendor_tag_with_a_digest_and_preserves_exact_approval(manifest):
    tagged = IMAGE.replace(".invalid/", ".invalid:5000/").replace("/agent@", "/agent:v1.20.4@")
    manifest = manifest.replace(IMAGE, tagged)
    assert validate_cni_artifact("cilium", manifest, digest(manifest), [tagged, SIDECAR])
    with pytest.raises(ConfigurationError, match="exactly match"):
        validate_cni_artifact("cilium", manifest, digest(manifest), [IMAGE, SIDECAR])


@pytest.mark.parametrize("kind", ["cilium", "calico", "custom"])
def test_reviewed_manifest_and_all_images_must_match(manifest, kind):
    assert validate_cni_artifact(kind, manifest, digest(manifest), [IMAGE, SIDECAR])


@pytest.mark.parametrize(
    "failure",
    [
        "digest",
        "missing-image",
        "extra-image",
        "mutable-image",
        "duplicate",
        "alias",
        "invalid",
        "empty",
    ],
)
def test_rejects_unapproved_or_ambiguous_cni_artifacts(manifest, failure):
    approved = [IMAGE, SIDECAR]
    if failure == "missing-image":
        approved.pop()
    elif failure == "extra-image":
        approved.append("registry.example.invalid/extra@sha256:" + "c" * 64)
    elif failure == "mutable-image":
        manifest = manifest.replace(IMAGE, "registry.example.invalid/network/agent:latest")
    elif failure == "duplicate":
        manifest += "kind: DaemonSet\n"
    elif failure == "alias":
        manifest += "ambiguous: &value [one]\nother: *value\n"
    elif failure == "invalid":
        manifest = "invalid: ["
    elif failure == "empty":
        manifest = "---\n"
    expected = "0" * 64 if failure == "digest" else digest(manifest)
    with pytest.raises(ConfigurationError):
        validate_cni_artifact("custom", manifest, expected, approved)


def test_rejects_invalid_unicode_and_empty_resource_kind():
    with pytest.raises(ConfigurationError):
        validate_cni_artifact("custom", "\ud800", "0" * 64, [IMAGE])
    document = "apiVersion: v1\nkind: ''\n"
    with pytest.raises(ConfigurationError):
        validate_cni_artifact("custom", document, digest(document), [IMAGE])


def test_crd_only_stage_is_inspected_and_requires_explicit_empty_image_allowance():
    document = yaml.safe_dump(
        {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "networkpolicies.example.invalid"},
            "spec": {
                "group": "example.invalid",
                "names": {"plural": "networkpolicies", "kind": "NetworkPolicy"},
                "versions": [{"name": "v1", "served": True}],
            },
        }
    )
    assert inspect_cni_artifact("custom", document, digest(document), [], True) == {
        "images": [],
        "crds": ["networkpolicies.example.invalid"],
        "daemonSets": [],
        "discoveries": [{"groupVersion": "example.invalid/v1", "resource": "networkpolicies"}],
        "customDefinitions": [
            {"group": "example.invalid", "kind": "NetworkPolicy", "served": ["v1"]},
        ],
        "resourceTypes": [["apiextensions.k8s.io/v1", "CustomResourceDefinition"]],
    }
    with pytest.raises(ConfigurationError):
        validate_cni_artifact("custom", document, digest(document), [])
    invalid = document.replace("networkpolicies.example.invalid", "-invalid")
    with pytest.raises(ConfigurationError):
        inspect_cni_artifact("custom", invalid, digest(invalid), [], True)


def test_crd_schema_container_properties_are_not_mistaken_for_running_pods():
    crd = {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "foos.example.invalid"},
        "spec": {
            "group": "example.invalid",
            "names": {"plural": "foos", "kind": "Foo"},
            "versions": [
                {
                    "name": "v1",
                    "served": True,
                    "schema": {
                        "openAPIV3Schema": {"properties": {"containers": {"type": "array"}}}
                    },
                }
            ],
        },
    }
    document = yaml.safe_dump({"apiVersion": "v1", "kind": "List", "items": [crd]})
    assert inspect_cni_artifact("custom", document, digest(document), [], True) == {
        "images": [],
        "crds": ["foos.example.invalid"],
        "daemonSets": [],
        "discoveries": [{"groupVersion": "example.invalid/v1", "resource": "foos"}],
        "customDefinitions": [{"group": "example.invalid", "kind": "Foo", "served": ["v1"]}],
        "resourceTypes": [["apiextensions.k8s.io/v1", "CustomResourceDefinition"]],
    }


@pytest.fixture
def application(tmp_path, manifest, monkeypatch):
    if sys.platform != "linux":
        pytest.skip("Linux file-descriptor execution required")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic CA")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    server = "https://api.example.invalid:6443"
    config = {
        "current-context": "test",
        "contexts": [{"name": "test", "context": {"cluster": "cluster", "user": "admin"}}],
        "clusters": [
            {
                "name": "cluster",
                "cluster": {
                    "server": server,
                    "certificate-authority-data": base64.b64encode(
                        cert.public_bytes(serialization.Encoding.PEM)
                    ).decode(),
                },
            }
        ],
        "users": [
            {
                "name": "admin",
                "user": {"client-certificate-data": "cert", "client-key-data": "secret"},
            }
        ],
    }
    config_data = tmp_path / "config.json"
    config_data.write_text(json.dumps(config), encoding="utf-8")
    kubeconfig = tmp_path / "admin.conf"
    kubeconfig.write_text("synthetic-kubeconfig", encoding="utf-8")
    kubeconfig.chmod(0o600)
    executable = tmp_path / "kubectl"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "path = next(arg.split('=', 1)[1] for arg in args if arg.startswith('--kubeconfig='))\n"
        "assert pathlib.Path(path).read_text() == 'synthetic-kubeconfig'\n"
        "with open(os.environ['FAKE_LOG'], 'a') as out: out.write(json.dumps(args) + '\\n')\n"
        "if 'config' in args: print(pathlib.Path(os.environ['FAKE_CONFIG']).read_text())\n"
        "elif '--raw=/readyz' in args: print('ok')\n"
        "elif '--raw=/apis/example.invalid/v1' in args:\n"
        "    resources = [{'name': 'networkpolicies'}, {'name': 'ippools'}]\n"
        "    if os.environ.get('FAKE_DISCOVERY_FAIL'): resources = []\n"
        "    if os.environ.get('FAKE_DISCOVERY_COUNT'):\n"
        "        counter = pathlib.Path(os.environ['FAKE_DISCOVERY_COUNT'])\n"
        "        count = int(counter.read_text()) + 1 if counter.exists() else 1\n"
        "        counter.write_text(str(count))\n"
        "        if count < 3: resources = []\n"
        "    response = {'apiVersion': 'v1', 'kind': 'APIResourceList',\n"
        "                'groupVersion': 'example.invalid/v1', 'resources': resources}\n"
        "    print(json.dumps(response))\n"
        "elif 'apply' in args:\n"
        "    pathlib.Path(os.environ['FAKE_APPLIED']).write_bytes(sys.stdin.buffer.read())\n"
        "    sys.exit(1 if os.environ.get('FAKE_FAIL') else 0)\n"
        "elif 'wait' in args: sys.exit(1 if os.environ.get('FAKE_WAIT_FAIL') else 0)\n",
        encoding="utf-8",
    )
    executable.chmod(0o700)
    log = tmp_path / "calls.jsonl"
    applied = tmp_path / "applied.yaml"
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.setenv("FAKE_CONFIG", str(config_data))
    monkeypatch.setenv("FAKE_APPLIED", str(applied))
    data = {
        "kubectl": str(executable),
        "kubectlSHA256": hashlib.sha256(executable.read_bytes()).hexdigest(),
        "manifestSHA256": digest(manifest),
        "manifestBase64": base64.b64encode(manifest.encode()).decode(),
        "server": server,
        "caCertificateSHA256": hashlib.sha256(
            cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest(),
    }
    root = project_root()
    module = runpy.run_path(str(root / "roles/kubeadm_cni/files/apply-cni.py"))
    helper = root / "roles/kubeadm_api_health/files/verify-api.py"
    return module, data, kubeconfig, helper, config_data, log, applied, manifest


def test_apply_uses_verified_api_and_exact_manifest_on_stdin(application):
    module, data, kubeconfig, helper, _, log, applied, manifest = application
    module["apply"](data, kubeconfig_path=str(kubeconfig), helper_path=str(helper))
    assert applied.read_bytes() == manifest.encode()
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(calls) == 3
    assert "--server-side" in calls[-1] and calls[-1][-2:] == ["-f", "-"]
    cache = next(arg.split("=", 1)[1] for arg in calls[-1] if arg.startswith("--cache-dir="))
    assert not os.path.exists(cache)
    assert manifest not in log.read_text()


@pytest.mark.parametrize("wait_fails", [False, True])
def test_apply_waits_for_each_crd_and_stops_on_failure(application, wait_fails, monkeypatch):
    module, data, kubeconfig, helper, _, log, applied, _ = application
    data["waitForCRDs"] = ["networkpolicies.example.invalid", "ippools.example.invalid"]
    data["waitForDiscovery"] = [
        {"groupVersion": "example.invalid/v1", "resource": "networkpolicies"},
        {"groupVersion": "example.invalid/v1", "resource": "ippools"},
    ]
    if wait_fails:
        monkeypatch.setenv("FAKE_WAIT_FAIL", "1")
        with pytest.raises(module["ApplyError"], match="Established"):
            module["apply"](data, kubeconfig_path=str(kubeconfig), helper_path=str(helper))
    else:
        module["apply"](data, kubeconfig_path=str(kubeconfig), helper_path=str(helper))
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    wait_calls = [call for call in calls if "wait" in call]
    assert len(wait_calls) == (1 if wait_fails else 2)
    assert all("--for=condition=Established" in call for call in wait_calls)
    assert applied.exists()


def test_apply_stops_when_crd_discovery_never_appears(application, monkeypatch):
    module, data, kubeconfig, helper, _, log, applied, _ = application
    data["waitForCRDs"] = ["networkpolicies.example.invalid"]
    data["waitForDiscovery"] = [
        {"groupVersion": "example.invalid/v1", "resource": "networkpolicies"}
    ]
    monkeypatch.setenv("FAKE_DISCOVERY_FAIL", "1")
    monkeypatch.setattr(module["time"], "sleep", lambda _: None)
    with pytest.raises(module["ApplyError"], match="discovery"):
        module["apply"](data, kubeconfig_path=str(kubeconfig), helper_path=str(helper))
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert sum("--raw=/apis/example.invalid/v1" in call for call in calls) == 10
    assert applied.exists()


def test_apply_retries_until_crd_discovery_appears(application, monkeypatch, tmp_path):
    module, data, kubeconfig, helper, _, log, _, _ = application
    data["waitForCRDs"] = ["networkpolicies.example.invalid"]
    data["waitForDiscovery"] = [
        {"groupVersion": "example.invalid/v1", "resource": "networkpolicies"}
    ]
    monkeypatch.setenv("FAKE_DISCOVERY_COUNT", str(tmp_path / "discovery-count"))
    monkeypatch.setattr(module["time"], "sleep", lambda _: None)
    module["apply"](data, kubeconfig_path=str(kubeconfig), helper_path=str(helper))
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert sum("--raw=/apis/example.invalid/v1" in call for call in calls) == 3


@pytest.mark.parametrize("failure", ["manifest", "binary", "ca", "server", "permissions", "apply"])
def test_apply_rejects_untrusted_inputs_or_reports_failure(application, failure, monkeypatch):
    module, original, kubeconfig, helper, config_data, log, applied, _ = application
    data = copy.deepcopy(original)
    if failure == "manifest":
        data["manifestSHA256"] = "0" * 64
    elif failure == "binary":
        data["kubectlSHA256"] = "0" * 64
    elif failure == "ca":
        data["caCertificateSHA256"] = "0" * 64
    elif failure == "server":
        config = json.loads(config_data.read_text())
        config["clusters"][0]["cluster"]["server"] = "https://foreign.example.invalid:6443"
        config_data.write_text(json.dumps(config))
    elif failure == "permissions":
        kubeconfig.chmod(0o644)
    else:
        monkeypatch.setenv("FAKE_FAIL", "1")
    with pytest.raises(module["ApplyError"]):
        module["apply"](data, kubeconfig_path=str(kubeconfig), helper_path=str(helper))
    assert applied.exists() == (failure == "apply")
    if log.exists():
        assert "secret" not in log.read_text()


@pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("ansible-playbook"), reason="Linux Ansible required"
)
@pytest.mark.parametrize(
    "kind,scenario",
    [
        ("cilium", "run"),
        ("calico", "run"),
        ("custom", "run"),
        ("custom", "check"),
        ("custom", "wrong-digest"),
        ("custom", "unapproved-image"),
        ("custom", "unauthorized"),
        ("custom", "staged"),
        ("custom", "later-invalid"),
        ("custom", "duplicate-crd"),
        ("custom", "use-before-crd"),
        ("custom", "empty-image-set"),
        ("custom", "wait-fails"),
        ("custom", "check-staged"),
    ],
)
def test_cni_role_validates_local_bytes_before_synthetic_apply(tmp_path, manifest, kind, scenario):
    root = project_root()
    tasks = yaml.safe_load((root / "roles/kubeadm_cni/tasks/main.yml").read_text())
    block = next(task["block"] for task in tasks if "block" in task)
    block[0]["ansible.builtin.tempfile"]["path"] = str(tmp_path)
    fake = tmp_path / "fake.py"
    fake.write_text(
        "import base64, hashlib, json, os, pathlib, sys\n"
        "data = json.load(sys.stdin)\n"
        "manifest = base64.b64decode(data['manifestBase64'])\n"
        "assert hashlib.sha256(manifest).hexdigest() == data['manifestSHA256']\n"
        "with open(os.environ['FAKE_MARKER'], 'a') as out:\n"
        "    event = {'sha256': data['manifestSHA256'], 'crds': data['waitForCRDs'],\n"
        "             'discoveries': data['waitForDiscovery']}\n"
        "    out.write(json.dumps(event) + '\\n')\n"
        "print('synthetic-confidential-marker')\n"
        "if os.environ.get('FAKE_WAIT_FAILURE') and data['waitForCRDs']: sys.exit(1)\n",
        encoding="utf-8",
    )
    api_stub = tmp_path / "verify-api.py"
    api_stub.write_text("# synthetic helper\n", encoding="utf-8")
    for index, source in ((1, fake), (2, api_stub)):
        copy_task = block[index]["ansible.builtin.copy"]
        copy_task["src"] = str(source)
        copy_task.pop("owner")
        copy_task.pop("group")
    role = tmp_path / "roles/kubeadm_cni"
    (role / "tasks").mkdir(parents=True)
    (role / "filter_plugins").mkdir()
    (role / "tasks/main.yml").write_text(yaml.safe_dump(tasks), encoding="utf-8")
    shutil.copyfile(root / "roles/kubeadm_cni/tasks/review.yml", role / "tasks/review.yml")
    shutil.copyfile(
        root / "roles/kubeadm_cni/tasks/_inspect-stage.yml", role / "tasks/_inspect-stage.yml"
    )
    stage_apply = yaml.safe_load((root / "roles/kubeadm_cni/tasks/_apply-stage.yml").read_text())
    stage_apply[0]["ansible.builtin.command"]["argv"][0] = sys.executable
    (role / "tasks/_apply-stage.yml").write_text(yaml.safe_dump(stage_apply), encoding="utf-8")
    shutil.copyfile(
        root / "roles/kubeadm_cni/filter_plugins/cni.py", role / "filter_plugins/cni.py"
    )
    manifest_path = tmp_path / "manifest.yml"
    manifest_path.write_text(manifest, encoding="utf-8")
    staged = scenario in {
        "staged",
        "later-invalid",
        "duplicate-crd",
        "use-before-crd",
        "empty-image-set",
        "wait-fails",
        "check-staged",
    }
    if staged:
        crd_manifest = yaml.safe_dump(
            {
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "foos.example.invalid"},
                "spec": {
                    "group": "example.invalid",
                    "names": {"plural": "foos", "kind": "Foo"},
                    "versions": [{"name": "v1", "served": True}],
                },
            }
        )
        crd_path = tmp_path / "crd.yml"
        crd_path.write_text(crd_manifest, encoding="utf-8")
        stages = [{"path": str(crd_path), "sha256": digest(crd_manifest), "approvedImages": []}]
        if scenario == "duplicate-crd":
            stages.append(dict(stages[0]))
        if scenario != "empty-image-set":
            manifest += (
                "---\napiVersion: example.invalid/v1\nkind: Foo\nmetadata: {name: fixture}\n"
            )
            manifest_path.write_text(manifest, encoding="utf-8")
            stages.append(
                {
                    "path": str(manifest_path),
                    "sha256": "0" * 64 if scenario == "later-invalid" else digest(manifest),
                    "approvedImages": [IMAGE, SIDECAR],
                }
            )
        if scenario == "use-before-crd":
            stages.reverse()
    book = tmp_path / "play.yml"
    book.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Test CNI role without a cluster",
                    "hosts": "localhost",
                    "connection": "local",
                    "gather_facts": False,
                    "become": False,
                    "vars": {
                        "ansible_python_interpreter": sys.executable,
                        "certweaver_kubeadm_cni_authorized": scenario != "unauthorized",
                        "certweaver_kubeadm_cni_type": kind,
                        "certweaver_kubeadm_cni_manifest_path": str(manifest_path),
                        "certweaver_kubeadm_cni_manifest_sha256": "0" * 64
                        if scenario == "wrong-digest"
                        else digest(manifest),
                        "certweaver_kubeadm_cni_approved_images": [IMAGE]
                        if scenario == "unapproved-image"
                        else [IMAGE, SIDECAR],
                        "certweaver_kubectl_path": "/fake/kubectl",
                        "certweaver_kubectl_sha256": "a" * 64,
                        "certweaver_kubeadm_expected_server": "https://api.example.invalid:6443",
                        "certweaver_kubeadm_ca_certificate_sha256": "b" * 64,
                    },
                    "tasks": [{"ansible.builtin.include_role": {"name": "kubeadm_cni"}}],
                }
            ]
        ),
        encoding="utf-8",
    )
    if staged:
        document = yaml.safe_load(book.read_text(encoding="utf-8"))
        document[0]["vars"]["certweaver_kubeadm_cni_stages"] = stages
        book.write_text(yaml.safe_dump(document), encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    marker = tmp_path / "applied"
    env = os.environ.copy()
    env.update(
        {
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_LOCAL_TEMP": str(tmp_path),
            "ANSIBLE_ROLES_PATH": str(tmp_path / "roles"),
            "PYTHONPATH": str(root / "src"),
            "FAKE_MARKER": str(marker),
        }
    )
    env.pop("ANSIBLE_FILTER_PLUGINS", None)
    if scenario == "wait-fails":
        env["FAKE_WAIT_FAILURE"] = "1"
    command = ["ansible-playbook", "-i", "localhost,", str(book)]
    if scenario in {"check", "check-staged"}:
        command.append("--check")
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (scenario in {"run", "check", "staged", "check-staged"}), (
        output
    )
    assert marker.exists() == (scenario in {"run", "staged", "wait-fails"})
    if marker.exists():
        applied = [json.loads(line) for line in marker.read_text().splitlines()]
        if scenario == "run":
            assert applied == [{"sha256": digest(manifest), "crds": [], "discoveries": []}]
        else:
            assert applied[0] == {
                "sha256": digest(crd_manifest),
                "crds": ["foos.example.invalid"],
                "discoveries": [{"groupVersion": "example.invalid/v1", "resource": "foos"}],
            }
            if scenario == "staged":
                assert applied[1] == {"sha256": digest(manifest), "crds": [], "discoveries": []}
            else:
                assert len(applied) == 1
    assert "synthetic-confidential-marker" not in output
    assert not list(tmp_path.glob("certweaver-cni-*"))
