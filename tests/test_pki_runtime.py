from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import ssl
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certweaver.cli import build_parser
from certweaver.enterprise import canonical_digest
from certweaver.errors import ConfigurationError
from certweaver.internal_https import render_internal_https
from certweaver.pki_binding import BOUND_OBSERVATION, REPLAYABLE_OBSERVATION, capture_policy
from certweaver.pki_capture import _api_get, _collection, containerd_projection
from certweaver.pki_runtime import pki_evidence_run, review_pki_runtime
from certweaver.registry import project_root
from certweaver.staging import _check_run_plan, run_plan_binding


def _digest(number):
    return f"sha256:{number:064x}"


def _list(kind, items):
    return {
        "apiVersion": "v1", "kind": kind, "metadata": {"resourceVersion": "101"}, "items": items,
    }


@pytest.fixture
def evidence_files(tmp_path):
    nodes = {"rke2-01": "amd64", "rke2-02": "arm64", "rke2-03": "amd64"}
    components = {
        "controller": ("apps/v1", "ReplicaSet"),
        "webhook": ("apps/v1", "ReplicaSet"),
        "cainjector": ("apps/v1", "ReplicaSet"),
        "startupapicheck": ("batch/v1", "Job"),
        "acmesolver": ("acme.cert-manager.io/v1", "Challenge"),
        "approverPolicy": ("apps/v1", "ReplicaSet"),
        "stepCa": ("apps/v1", "StatefulSet"),
    }
    policy = {
        "schema": "certweaver.pki-runtime-image-policy.v1", "subjectSha256": "a" * 64,
        "runId": "rke2-staging-pki", "nodes": nodes, "components": {},
    }
    evidence = {
        "schema": "certweaver.pki-runtime-image-observation.v1",
        "subjectSha256": policy["subjectSha256"], "runId": policy["runId"],
        "nodes": _list("NodeList", [
            {"metadata": {"name": name}, "status": {"nodeInfo": {
                "operatingSystem": "linux", "architecture": arch,
                "containerRuntimeVersion": "containerd://2.2.5",
            }}} for name, arch in nodes.items()
        ]),
        "pods": {}, "containerd": {},
    }
    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()

    def blob(value):
        raw = json.dumps(value).encode()
        sha = hashlib.sha256(raw).hexdigest()
        (blob_dir / sha).write_bytes(raw)
        return {"digest": f"sha256:{sha}", "size": len(raw)}

    for index, (component, (api, kind)) in enumerate(components.items(), 1):
        name = component.lower()
        ns = "step-ca" if component == "stepCa" else "cert-manager"
        labels = {"app.kubernetes.io/component": name}
        repo = {
            "approverPolicy": "quay.io/jetstack/cert-manager-approver-policy",
            "stepCa": "registry.example.test:5000/pki/step-ca",
        }.get(component, f"quay.io/jetstack/cert-manager-{component}")
        base = 16 * index
        manifest_type = "application/vnd.oci.image.manifest.v1+json"
        manifests, platforms = [], {}
        for offset, arch in enumerate(("amd64", "arm64"), 1):
            configuration = blob({
                "os": "linux", "architecture": arch,
                "rootfs": {"type": "layers", "diff_ids": [_digest(base + offset)]},
            })
            manifest = blob({
                "schemaVersion": 2, "mediaType": manifest_type,
                "layers": [{"digest": _digest(base + offset + 3)}],
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                           **configuration},
            })
            manifests.append({
                **manifest, "mediaType": manifest_type,
                "platform": {"os": "linux", "architecture": arch},
            })
            platforms[arch] = {"manifest": manifest["digest"], "config": configuration["digest"]}
        pin = blob({
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": manifests,
        })["digest"]
        spec_image = f"{repo}:v1.2.3@{pin}"
        node = "rke2-01" if index % 2 else "rke2-02"
        platform = platforms[nodes[node]]
        rule = {
            "namespace": ns, "labels": labels, "container": name, "image": spec_image,
            "podCount": 1, "platforms": platforms,
        }
        policy["components"][component] = rule
        current = (
            {"imageID": f"{repo}@{pin}", "state": {"terminated": {"exitCode": 0}}, "ready": False}
            if component == "startupapicheck" else {
                "imageID": f"docker-pullable://{repo}@{platform['manifest']}",
                "state": {"running": {"startedAt": "2026-11-15T09:10:10Z"}}, "ready": True,
            }
        )
        if component == "cainjector":
            current["imageID"] = platform["config"]
        identifier, uid = f"{base:064x}", f"pod-{name}"
        pod = {
            "metadata": {
                "uid": uid, "name": f"{name}-1", "namespace": ns, "labels": labels.copy(),
                "ownerReferences": [{
                    "apiVersion": api, "kind": kind, "controller": True, "uid": f"owner-{name}",
                }],
            },
            "spec": {"nodeName": node, "containers": [{"name": name, "image": spec_image}]},
            "status": {
                "phase": "Succeeded" if component == "startupapicheck" else "Running",
                "containerStatuses": [
                    {"name": name, "containerID": f"containerd://{identifier}", **current},
                ],
            },
        }
        if component == "startupapicheck":
            evidence["containerd"][identifier] = {
                "node": node, "podUID": uid, "container": name, "configDigest": platform["config"],
            }
        evidence["pods"][component] = _list("PodList", [pod])
    policy_path = tmp_path / "policy.json"
    evidence_path = tmp_path / "observations.json"
    config_path = tmp_path / "deployment.yml"
    configuration = yaml.safe_load(
        (project_root() / "config/certweaver.example.yml").read_text(encoding="utf-8")
    )
    spec = configuration["spec"]
    spec["addons"]["certManager"]["highAvailability"] = False
    spec["addons"]["approverPolicy"]["highAvailability"] = False
    spec["versions"]["certManagerImageDigests"] = {
        name: policy["components"][name]["image"].split("@")[-1]
        for name in ("controller", "webhook", "cainjector", "startupapicheck", "acmesolver")
    }
    spec["versions"]["approverPolicyImageDigest"] = (
        policy["components"]["approverPolicy"]["image"].split("@")[-1]
    )
    adapter = spec["adapters"]
    adapter["enabled"].append("step-ca")
    adapter["versions"].update(
        step_ca_chart="1.30.1",
        step_ca_image=policy["components"]["stepCa"]["image"].split("@")[-1],
    )
    adapter["checksums"]["step_ca_chart"] = (
        "sha256:1a211cfa59eab3bea4712a7b344e8c8e8714ee784655b6ba36d9689870044c03"
    )
    adapter["options"]["step-ca"].update(
        existingCA=True, imageRepository="registry.example.test:5000/pki/step-ca",
    )
    config_path.write_text(yaml.safe_dump(configuration), encoding="utf-8")
    policy["configSha256"] = hashlib.sha256(config_path.read_bytes()).hexdigest()

    def write():
        policy_path.write_text(json.dumps(policy), encoding="utf-8")
        digest = hashlib.sha256(policy_path.read_bytes()).hexdigest()
        evidence["policySha256"] = digest
        evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
        return policy_path, digest, evidence_path, config_path, blob_dir

    return policy, evidence, write


def test_staging_pki_image_review_through_cli(evidence_files, capsys):
    policy_path, digest, evidence_path, config_path, blobs = evidence_files[2]()
    args = build_parser().parse_args([
        "staging-pki-image-review", "--policy", str(policy_path), "--policy-sha256", digest,
        "--observations", str(evidence_path),
        "--config", str(config_path), "--oci-blobs", str(blobs),
    ])
    assert args.func(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["result"] == "VERIFIED_OBSERVATIONS"
    assert report["policySha256"] == digest
    assert report["observationSha256"] == hashlib.sha256(evidence_path.read_bytes()).hexdigest()
    assert len(report["components"]) == 7
    assert report["components"]["startupapicheck"][0]["containerdConfigVerified"]
    assert not report["components"]["controller"][0]["containerdConfigVerified"]


def test_approved_capture_checks_authority_before_api_and_replays_run(
    issuer_scope, capsys, monkeypatch,
):
    policy, evidence, write, issuer_profile, issuer_ca = issuer_scope
    policy_path, digest, _, config, blobs = write()
    output = policy_path.with_name("bound.json")
    origin, ca_sha = "https://api.example.test:6443", "c" * 64
    arguments = [
        "--policy", str(policy_path), "--policy-sha256", digest, "--config", str(config),
        "--oci-blobs", str(blobs), "--issuer-profile", str(issuer_profile), "--issuer-root-ca",
        str(issuer_ca), "--api-origin", origin, "--api-ca-sha256", ca_sha,
    ]
    parser = build_parser()
    now = datetime.now(UTC)
    mark = parser.parse_args(["staging-pki-image-capture", *arguments, "--print-capture-digest"])
    assert mark.func(mark) == 0
    capture = capture_policy(policy, digest, origin, ca_sha)
    assert capsys.readouterr().out.strip() == canonical_digest(capture)
    plan = {
        "runId": policy["runId"], "operatorRef": "operator:a", "procedureRef": "pki-validation",
        "subjectBindingSha256": policy["subjectSha256"], "authorizationRef": "approval:sample",
        "windowStart": (now - timedelta(minutes=1)).isoformat(),
        "windowEnd": (now + timedelta(minutes=5)).isoformat(),
        "expectedOutcome": f"PKI checks\npkiImageCaptureSha256={canonical_digest(capture)}",
    }
    run = run_plan_binding(plan)
    plan_file = policy_path.with_name("plan.json")
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    candidate = parser.parse_args([
        "staging-pki-image-capture", *arguments, "--api-ca", str(issuer_ca), "--client-cert",
        str(issuer_ca), "--client-key", str(issuer_ca), "--output", str(output),
        "--staging-directory", str(policy_path.parent), "--staging-inventory", str(config),
        "--authority-config", str(plan_file), "--run-plan", str(plan_file),
    ])
    calls = []
    state = {"authorizationVerified": False, "run": {
        **run, "authorizationVerified": True, "windowOpen": True,
    }}

    def verify(_directory, **kwargs):
        assert kwargs["config_path"] == config and kwargs["pki_image_capture"] == capture
        return state

    def api(*_, run_deadline):
        assert isinstance(run_deadline, float)
        calls.append("API")
        return object()

    monkeypatch.setattr("certweaver.cli.HttpsAssuranceBackend", lambda _: object())
    monkeypatch.setattr("certweaver.cli.check_staging", verify)
    monkeypatch.setattr("certweaver.pki_capture._api_get", api)
    monkeypatch.setattr("certweaver.pki_capture._capture", lambda *_: evidence)
    with pytest.raises(ConfigurationError, match="verified open staging run"):
        candidate.func(candidate)
    assert not calls and not output.exists()
    state["authorizationVerified"] = True
    candidate.api_origin = "https://other.example.test"
    with pytest.raises(ConfigurationError, match="does not bind"):
        candidate.func(candidate)
    assert not calls and not output.exists()
    candidate.api_origin = origin
    assert candidate.func(candidate) == 0
    report = json.loads(capsys.readouterr().out)
    saved = json.loads(output.read_bytes())
    assert calls == ["API"] and saved["schema"] == REPLAYABLE_OBSERVATION
    assert saved["run"] == run and saved["capture"] == capture
    assert report["observationSha256"] == hashlib.sha256(output.read_bytes()).hexdigest()

    def replay(replay_plan):
        return review_pki_runtime(policy_path, digest, output, config, blobs,
                                  issuer_profile=issuer_profile, issuer_root_ca=issuer_ca,
                                  run_plan=replay_plan)

    assert replay(plan)["observationSha256"] == report["observationSha256"]
    assert pki_evidence_run(output.read_bytes(), {policy["runId"]: plan}, policy["configSha256"])[
        "run"
    ] == run
    with pytest.raises(ConfigurationError, match="approved run plan"):
        replay(None)
    with pytest.raises(ConfigurationError, match="approved run identity"):
        replay({**plan, "operatorRef": "operator:b"})
    for record, pattern in [
        ({**saved, "finishedAt": plan["windowEnd"]}, "outside.*run window"),
        ({**saved, "capture": {**capture, "apiCaSha256": "d" * 64}}, "does not bind"),
        ({**saved, "observations": {**saved["observations"], "pods": {}}}, "approved run"),
        ({**saved, "replayInputs": {}}, "embedded replay inputs"),
    ]:
        output.write_text(json.dumps(record), encoding="utf-8")
        with pytest.raises(ConfigurationError, match=pattern):
            replay(plan)
    legacy = {key: value for key, value in saved.items() if key != "replayInputs"}
    legacy["schema"] = BOUND_OBSERVATION
    output.write_text(json.dumps(legacy), encoding="utf-8")
    assert replay(plan)["result"] == "VERIFIED_OBSERVATIONS"
    with pytest.raises(ConfigurationError, match="assessment requires a replayable"):
        pki_evidence_run(output.read_bytes(), {policy["runId"]: plan}, policy["configSha256"])


@pytest.mark.parametrize("case", ["valid", "wrong-config", "wrong-mode", "wrong-procedure",
                                 "duplicate-pin", "no-package-pin", "deployment-pin"])
def test_staging_requires_a_dedicated_pki_run(case):
    now = datetime.now(UTC)
    start, end = now - timedelta(minutes=1), now + timedelta(minutes=1)
    policy = {"runId": "test", "configSha256": "b" * 64, "subjectSha256": "a" * 64}
    capture = capture_policy(policy, "c" * 64, "https://api.example.test", "d" * 64)
    inputs = {"deployment": {"mode": "rke2-ha"}, "controlPlans": {
        "PKI-14": {"procedureRef": "pki-check"}, "HA-04": {"procedureRef": "fault-check"},
    }}
    package = {"scopeSha256": policy["subjectSha256"], "localConfigSha256": policy["configSha256"],
               "executionAuthorizationSha256": "e" * 64}
    pin = f"pkiImageCaptureSha256={canonical_digest(capture)}"
    plan = {"runId": "test", "operatorRef": "operator:a", "procedureRef": "pki-check",
            "subjectBindingSha256": policy["subjectSha256"], "windowStart": start.isoformat(),
            "windowEnd": end.isoformat(), "expectedOutcome": pin}
    if case != "no-package-pin":
        execution_digest = package["executionAuthorizationSha256"]
        plan["expectedOutcome"] += f"\nstagingExecutionSha256={execution_digest}"
    if case == "wrong-config":
        package["localConfigSha256"] = "f" * 64
    elif case == "wrong-mode":
        inputs["deployment"]["mode"] = "k3s-ha"
    elif case == "wrong-procedure":
        plan["procedureRef"] = "fault-check"
    elif case == "duplicate-pin":
        plan["expectedOutcome"] += f"\n{pin}"
    elif case == "deployment-pin":
        plan["expectedOutcome"] += f"\nstagingDeploySha256={'f' * 64}"
    result = _check_run_plan(plan, inputs, package, now, start, end,
                             require_package_pin=False, require_deployment_pin=False,
                             pki_image_capture=capture)
    assert result["status"] == (
        "PLAN_VALID_AUTHORIZATION_UNVERIFIED" if case == "valid" else "PLAN_INVALID"
    )


def test_staging_pki_capture_projects_and_replays_complete_issuer_scope(
    issuer_scope, tmp_path, capsys, monkeypatch,
):
    policy, evidence, write, profile, root = issuer_scope
    policy_path, digest, _, config, blobs = write()
    scope = evidence["issuerScope"]
    scope["challenges"]["items"][0]["spec"]["token"] = "sensitive-acme-token"
    scope["issuers"]["items"][0]["spec"] = {"acme": {"solvers": [{"dns01": {
        "webhook": {"config": {"userValue": "sensitive-webhook-token"}},
    }}]}}
    for podlist in evidence["pods"].values():
        pod = podlist["items"][0]
        pod["spec"]["containers"][0]["env"] = [{"value": "sensitive-environment-value"}]
        pod["metadata"]["annotations"] = {"example": "sensitive-pod-annotation"}
    calls = []

    def fake_get(uri):
        path = urlsplit(uri)
        query = parse_qs(path.query)
        calls.append((path.path, query))
        assert query["limit"] == ["64"]
        if path.path == "/api/v1/nodes":
            page = copy.deepcopy(evidence["nodes"])
            if "continue" in query:
                assert query["continue"] == ["opaque+/=cursor"]
                page["items"] = page["items"][1:]
            else:
                page["items"] = page["items"][:1]
                page["metadata"]["continue"] = "opaque+/=cursor"
            return page
        if path.path.startswith("/api/v1/namespaces/"):
            for name, rule in policy["components"].items():
                selector = ",".join(f"{k}={v}" for k, v in sorted(rule["labels"].items()))
                if (path.path == f"/api/v1/namespaces/{rule['namespace']}/pods"
                        and query["labelSelector"] == [selector]):
                    return copy.deepcopy(evidence["pods"][name])
            pytest.fail("Unexpected Pod selector in the capture request")
        suffix = path.path.rsplit("/", 1)[1]
        return copy.deepcopy(scope["clusterIssuers" if suffix == "clusterissuers" else suffix])

    monkeypatch.setattr("certweaver.pki_capture._api_get", lambda *_: fake_get)
    projection = tmp_path / "projection.json"
    projection.write_text(json.dumps(evidence["containerd"]), encoding="utf-8")
    output = tmp_path / "safe-observations.json"
    args = build_parser().parse_args([
        "staging-pki-image-capture", "--policy", str(policy_path), "--policy-sha256", digest,
        "--config", str(config), "--oci-blobs", str(blobs), "--output", str(output),
        "--issuer-profile", str(profile), "--issuer-root-ca", str(root),
        "--api-origin", "https://api.example.test:6443", "--api-ca", str(root),
        "--api-ca-sha256", "b" * 64, "--client-cert", str(root), "--client-key", str(root),
        "--containerd-proof", str(projection),
    ])
    assert args.func(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["apiOrigin"] == "https://api.example.test:6443"
    assert report["startedAt"] <= report["finishedAt"]
    assert len(calls) == 12
    assert "sensitive-" not in output.read_text(encoding="utf-8")
    assert review_pki_runtime(policy_path, digest, output, config, blobs,
                              issuer_profile=profile, issuer_root_ca=root)["result"] == (
        "VERIFIED_OBSERVATIONS"
    )
    first = output.read_bytes()
    with pytest.raises(ConfigurationError, match="output already exists"):
        args.func(args)
    assert output.read_bytes() == first

    args.output = tmp_path / "partial.json"
    scope["issuers"]["items"][0]["spec"]["acme"]["solvers"][0]["dns01"]["akamai"] = {}
    with pytest.raises(ConfigurationError, match="Akamai Edge DNS-01"):
        args.func(args)
    assert not args.output.exists()

    del scope["issuers"]["items"][0]["spec"]["acme"]["solvers"][0]["dns01"]["akamai"]

    def writing_failed(path, _data):
        path.write_bytes(b"partial")
        raise OSError("synthetic write failure")

    monkeypatch.setattr("certweaver.pki_capture._write_snapshot", writing_failed)
    with pytest.raises(ConfigurationError, match="cannot create private observation file"):
        args.func(args)
    assert not args.output.exists()


@pytest.mark.parametrize(("version", "token", "error"), [
    ("102", "", "invalid NodeList snapshot page"),
    ("101", "same", "invalid NodeList continuation"),
])
def test_pki_capture_rejects_inconsistent_pagination(version, token, error):
    first, second = (_list("NodeList", []) for _ in range(2))
    first["metadata"]["continue"] = "same"
    second["metadata"].update(resourceVersion=version, **{"continue": token})
    pages = iter((first, second))
    with pytest.raises(ConfigurationError, match=error):
        _collection(lambda _uri: next(pages), "/api/v1/nodes", "v1", "NodeList", lambda item: item)


def test_containerd_projection_checks_identity_and_omits_private_inputs():
    identifier = "a" * 64
    original = {
        "status": {"id": identifier, "labels": {"io.kubernetes.pod.uid": "pod-uid"},
                   "metadata": {"name": "step-ca"}},
        "info": {"config": {"image": {"image": _digest(1)}, "envs": [{"value": "secret"}]}},
    }
    raw = json.dumps(original).encode()
    assert containerd_projection(io.BytesIO(raw), "rke2-01", identifier) == {
        identifier: {"node": "rke2-01", "podUID": "pod-uid", "container": "step-ca",
                     "configDigest": _digest(1)},
    }
    with pytest.raises(ConfigurationError, match="expected local identity"):
        containerd_projection(io.BytesIO(raw), "rke2-01", "b" * 64)


@pytest.mark.skipif(os.name != "posix", reason="POSIX API client credential custody")
def test_pki_transport_uses_pinned_mutual_tls_and_get_only(tmp_path):
    now = datetime.now(UTC)
    ca = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fixture API root")])
    authority_key = ec.generate_private_key(ec.SECP256R1())

    def issue(name, key, is_ca):
        builder = (
            x509.CertificateBuilder().subject_name(name).issuer_name(ca)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        )
        if is_ca:
            usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
            builder = builder.add_extension(usage, critical=True)
        else:
            names = x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))])
            builder = builder.add_extension(names, critical=False)
            authority = x509.AuthorityKeyIdentifier.from_issuer_public_key(
                authority_key.public_key(),
            )
            builder = builder.add_extension(authority, critical=False)
        return builder.sign(authority_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    root = tmp_path / "ca.pem"
    root.write_bytes(issue(ca, authority_key, True))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    key = tmp_path / "key.pem"
    key.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    key.chmod(0o600)
    leaf = tmp_path / "leaf.pem"
    leaf.write_bytes(issue(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fixture API leaf")]),
                          leaf_key, False))
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append((self.path, bool(self.connection.getpeercert())))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"kind":"NodeList"}')

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(leaf, key)
        tls.load_verify_locations(cafile=root)
        tls.verify_mode = ssl.CERT_REQUIRED
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            origin = f"https://127.0.0.1:{server.server_port}"
            with pytest.raises(ConfigurationError, match="approved SHA-256"):
                _api_get(origin, root, "a" * 64, leaf, key)
            digest = hashlib.sha256(root.read_bytes()).hexdigest()
            closed = _api_get(origin, root, digest, leaf, key, run_deadline=0)
            with pytest.raises(ConfigurationError, match="cannot read the reviewed Kubernetes API"):
                closed("/api/v1/nodes?limit=64")
            get = _api_get(origin, root, digest, leaf, key)
            assert get("/api/v1/nodes?limit=64") == {"kind": "NodeList"}
        finally:
            server.shutdown()
            worker.join(timeout=5)
    assert received == [("/api/v1/nodes?limit=64", True)]


@pytest.fixture
def issuer_scope(evidence_files, tmp_path):
    policy, evidence, write = evidence_files
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fixture root")])
    moment = datetime.now(UTC)
    root = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(moment - timedelta(days=1)).not_valid_after(moment + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    root_path = tmp_path / "root.pem"
    root_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    profile = {
        "directoryURL": "https://step-ca.services.example/acme/internal/directory",
        "rootDerSHA256": root.fingerprint(hashes.SHA256()).hex(),
        "issuerName": "step-ca-internal", "ingressClass": "traefik",
        "services": [{
            "namespace": "workloads", "certificateName": "reports",
            "dnsName": "reports.services.example", "tlsSecretName": "reports-tls",
        }],
    }
    profile_path = tmp_path / "issuer-profile.json"
    profile_path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
    policy["issuerProfileSha256"] = canonical_digest(profile)
    cluster_issuer = render_internal_https(profile, root_path)[0]
    cluster_issuer["metadata"]["uid"] = "issuer-uid"
    scope = {
        "clusterIssuers": {
            **_list("ClusterIssuerList", [cluster_issuer]), "apiVersion": "cert-manager.io/v1",
        },
        "issuers": {
            **_list("IssuerList", [{
                "metadata": {"name": "unrelated", "namespace": "other", "uid": "another-issuer"},
                "spec": {"selfSigned": {}},
            }]), "apiVersion": "cert-manager.io/v1",
        },
        "challenges": {
            **_list("ChallengeList", [{
                "metadata": {"name": "reports-challenge", "namespace": "workloads",
                             "uid": "owner-acmesolver"},
                "spec": {
                    "type": "HTTP-01", "dnsName": "reports.services.example",
                    "solver": copy.deepcopy(cluster_issuer["spec"]["acme"]["solvers"][0]),
                    "issuerRef": {"name": "step-ca-internal", "group": "cert-manager.io",
                                  "kind": "ClusterIssuer"},
                    "token": "fixture-sensitive-token",
                },
                "status": {"presented": True},
            }]), "apiVersion": "acme.cert-manager.io/v1",
        },
    }
    evidence["issuerScope"] = scope
    policy["components"]["acmesolver"]["namespace"] = "workloads"
    solver = evidence["pods"]["acmesolver"]["items"][0]
    solver["metadata"]["namespace"] = "workloads"
    solver["metadata"]["ownerReferences"][0]["name"] = "reports-challenge"
    return policy, evidence, write, profile_path, root_path


def test_staging_pki_issuer_scope_through_cli(issuer_scope, capsys):
    policy, evidence, write, profile, root = issuer_scope
    acme = evidence["issuerScope"]["clusterIssuers"]["items"][0]["spec"]["acme"]
    acme["privateKeySecretRef"]["key"] = "tls.key"
    acme["skipTLSVerify"] = False
    evidence["issuerScope"]["issuers"]["items"][0]["spec"] = {"acme": {"solvers": [
        {"dns01": {"cloudflare": {"apiTokenSecretRef": {"name": "provider", "key": "token"}}}},
    ]}}
    policy_path, digest, evidence_path, config, blobs = write()
    args = build_parser().parse_args([
        "staging-pki-image-review", "--policy", str(policy_path), "--policy-sha256", digest,
        "--observations", str(evidence_path), "--config", str(config), "--oci-blobs", str(blobs),
        "--issuer-profile", str(profile), "--issuer-root-ca", str(root),
    ])
    assert args.func(args) == 0
    output = capsys.readouterr().out
    assert "fixture-sensitive-token" not in output
    report = json.loads(output)
    assert report["issuerScope"] == {
        "issuerProfileSha256": policy["issuerProfileSha256"], "clusterIssuerUID": "issuer-uid",
        "listResourceVersions": {"clusterIssuers": "101", "issuers": "101", "challenges": "101"},
        "solverChallenges": [{"podUID": "pod-acmesolver", "challengeUID": "owner-acmesolver",
                              "namespace": "workloads", "name": "reports-challenge"}],
        "akamaiDns01Observed": False,
    }


@pytest.mark.parametrize(("case", "reason"), [
    ("missing-profile", "requires the profile"),
    ("profile-edited", "profile differs"),
    ("missing-scope", "observations do not match"),
    ("paged-issuers", "complete IssuerList"),
    ("more-challenges", "complete ChallengeList"),
    ("wrong-list-api", "complete ClusterIssuerList"),
    ("duplicate-challenge", "repeated Challenge"),
    ("changed-ca", "ClusterIssuer differs"),
    ("selected-akamai", "Akamai Edge DNS-01"),
    ("other-akamai", "Akamai Edge DNS-01"),
    ("historical-akamai-challenge", "Akamai Edge DNS-01"),
    ("projected-challenge", "incomplete ACME solver configuration"),
    ("missing-owner", "owner Challenge is missing"),
    ("wrong-owner-name", "does not match a presented"),
    ("different-namespace", "does not match a presented"),
    ("wrong-dns", "does not match a presented"),
    ("wrong-issuer-ref", "does not match a presented"),
    ("ingress-override", "does not match a presented"),
    ("not-presented", "does not match a presented"),
])
def test_pki_issuer_scope_rejects_unbound_or_unsafe_observations(issuer_scope, case, reason):
    _, evidence, write, profile, root = issuer_scope
    scope = evidence["issuerScope"]
    cluster_issuer = scope["clusterIssuers"]["items"][0]
    challenge = scope["challenges"]["items"][0]
    solver = evidence["pods"]["acmesolver"]["items"][0]
    if case == "missing-profile":
        profile = None
    elif case == "profile-edited":
        modified = json.loads(profile.read_text())
        modified["ingressClass"] = "other"
        profile.write_text(json.dumps(modified), encoding="utf-8")
    elif case == "missing-scope":
        del evidence["issuerScope"]
    elif case == "paged-issuers":
        scope["issuers"]["metadata"]["continue"] = "next"
    elif case == "more-challenges":
        scope["challenges"]["metadata"]["remainingItemCount"] = 1
    elif case == "wrong-list-api":
        scope["clusterIssuers"]["apiVersion"] = "v1"
    elif case == "duplicate-challenge":
        scope["challenges"]["items"].append(copy.deepcopy(challenge))
    elif case == "changed-ca":
        cluster_issuer["spec"]["acme"]["caBundle"] = "d3Jvbmc="
    elif case == "selected-akamai":
        cluster_issuer["spec"]["acme"]["solvers"].append({"dns01": {"akamai": {}}})
    elif case == "other-akamai":
        other = scope["issuers"]["items"][0]
        other["spec"] = {"acme": {"solvers": [{"dns01": {"akamai": {}}}]}}
    elif case in {"historical-akamai-challenge", "projected-challenge"}:
        old = copy.deepcopy(challenge)
        old["metadata"].update(name="legacy", uid="older-dns-challenge")
        old["spec"].update(type="DNS-01", solver={"dns01": {"akamai": {}}})
        if case == "projected-challenge":
            old["spec"]["solver"]["dns01"].clear()
        old["status"]["presented"] = False
        scope["challenges"]["items"].append(old)
    elif case == "missing-owner":
        solver["metadata"]["ownerReferences"][0]["uid"] = "another-challenge"
    elif case == "wrong-owner-name":
        solver["metadata"]["ownerReferences"][0]["name"] = "another-challenge"
    elif case == "different-namespace":
        challenge["metadata"]["namespace"] = "other"
    elif case == "wrong-dns":
        challenge["spec"]["dnsName"] = "unapproved.example"
    elif case == "wrong-issuer-ref":
        challenge["spec"]["issuerRef"]["kind"] = "Issuer"
    elif case == "ingress-override":
        challenge["spec"]["solver"]["http01"]["ingress"]["ingressClassName"] = "other"
    elif case == "not-presented":
        challenge["status"]["presented"] = False
    with pytest.raises(ConfigurationError, match=reason):
        review_pki_runtime(*write(), issuer_profile=profile, issuer_root_ca=root)


@pytest.mark.parametrize(("mutation", "reason"), [
    ("missing-component", "approved run"),
    ("different-run", "approved run"),
    ("different-subject", "approved run"),
    ("different-policy", "SHA-256 does not match"),
    ("missing-pod", "captured Pod count"),
    ("extra-pod", "captured Pod count"),
    ("paged", "complete PodList"),
    ("sidecar", "unexpected container"),
    ("ephemeral", "unexpected container"),
    ("wrong-replica-owner", "unexpected Pod identity"),
    ("wrong-namespace", "unexpected Pod identity"),
    ("duplicate-pod-id", "unexpected Pod identity"),
    ("duplicate-container-id", "invalid container ID"),
    ("wrong-spec-pin", "unexpected container or Pod image"),
    ("foreign-repo", "image repository mismatch"),
    ("wrong-platform", "runtime image digest mismatch"),
    ("unknown-image", "runtime image digest mismatch"),
    ("unready", "not running and ready"),
    ("failed-hook", "did not exit successfully"),
    ("foreign-node", "reviewed Linux containerd fleet"),
    ("missing-node", "does not cover the reviewed fleet"),
    ("index-only", "requires containerd configuration evidence"),
    ("wrong-cri-digest", "configuration digest or identity mismatch"),
    ("wrong-cri-pod", "configuration digest or identity mismatch"),
    ("unmatched-cri", "unmatched containerd"),
    ("malformed", "malformed Kubernetes or containerd"),
])
def test_rejects_incomplete_or_inconsistent_images(evidence_files, mutation, reason):
    policy, evidence, write = evidence_files
    pods = evidence["pods"]
    pod = pods["controller"]["items"][0]
    status = pod["status"]["containerStatuses"][0]
    proof = next(iter(evidence["containerd"].values()))
    if mutation == "missing-component":
        del pods["controller"]
    elif mutation == "different-run":
        evidence["runId"] = "other-run"
    elif mutation == "different-subject":
        evidence["subjectSha256"] = "b" * 64
    elif mutation == "missing-pod":
        pods["controller"]["items"].clear()
    elif mutation == "extra-pod":
        pods["controller"]["items"].append(copy.deepcopy(pod))
    elif mutation == "paged":
        pods["controller"]["metadata"]["continue"] = "cursor"
    elif mutation == "sidecar":
        pod["spec"]["containers"].append({"name": "unexpected"})
    elif mutation == "ephemeral":
        pod["spec"]["ephemeralContainers"] = [{"name": "unexpected"}]
    elif mutation == "wrong-replica-owner":
        pod["metadata"]["ownerReferences"][0]["kind"] = "DaemonSet"
    elif mutation == "wrong-namespace":
        pod["metadata"]["namespace"] = "default"
    elif mutation == "duplicate-pod-id":
        pods["webhook"]["items"][0]["metadata"]["uid"] = pod["metadata"]["uid"]
    elif mutation == "duplicate-container-id":
        other = pods["webhook"]["items"][0]["status"]["containerStatuses"][0]
        other["containerID"] = status["containerID"]
    elif mutation == "wrong-spec-pin":
        pod["spec"]["containers"][0]["image"] = "registry.example.test:5000/pki/controller:v1.2.3"
    elif mutation == "foreign-repo":
        status["imageID"] = status["imageID"].replace("quay.io/jetstack", "other.example.test/pki")
    elif mutation == "wrong-platform":
        status["imageID"] = policy["components"]["controller"]["platforms"]["arm64"]["manifest"]
    elif mutation == "unknown-image":
        status["imageID"] = _digest(8000)
    elif mutation == "unready":
        status["ready"] = False
    elif mutation == "failed-hook":
        hook_status = pods["startupapicheck"]["items"][0]["status"]["containerStatuses"][0]
        hook_status["state"]["terminated"]["exitCode"] = 1
    elif mutation == "foreign-node":
        evidence["nodes"]["items"][0]["status"]["nodeInfo"]["architecture"] = "arm64"
    elif mutation == "missing-node":
        evidence["nodes"]["items"].pop()
    elif mutation == "index-only":
        evidence["containerd"].clear()
    elif mutation == "wrong-cri-digest":
        proof["configDigest"] = _digest(8000)
    elif mutation == "wrong-cri-pod":
        proof["podUID"] = "other-pod"
    elif mutation == "unmatched-cri":
        evidence["containerd"]["f" * 64] = proof
    elif mutation == "malformed":
        pods["controller"]["items"] = [None]
    policy_path, digest, evidence_path, config, blobs = write()
    with pytest.raises(ConfigurationError, match=reason):
        review_pki_runtime(
            policy_path, "b" * 64 if mutation == "different-policy" else digest,
            evidence_path, config, blobs,
        )


@pytest.mark.parametrize("case", ["missing-image", "unqualified-image", "missing-architecture"])
def test_requires_complete_approved_policy(evidence_files, case):
    policy, _, write = evidence_files
    if case == "missing-image":
        del policy["components"]["acmesolver"]
    elif case == "unqualified-image":
        policy["components"]["acmesolver"]["image"] = "solver:v1.2.3"
    else:
        del policy["components"]["acmesolver"]["platforms"]["arm64"]
    with pytest.raises(ConfigurationError, match="invalid|incomplete"):
        review_pki_runtime(*write())


@pytest.mark.parametrize(("case", "reason"), [
    ("config-byte-change", "deployment configuration SHA-256"),
    ("wrong-config-pin", "differs from the deployment configuration"),
    ("wrong-pod-count", "count for controller differs from deployment"),
    ("wrong-platform-manifest", "OCI index platform manifest"),
    ("wrong-config-digest", "OCI config differs from policy"),
    ("tampered-blob", "OCI blob digest or size mismatch"),
    ("missing-blob", "cannot read OCI blob"),
])
def test_pki_review_requires_deployment_and_oci_artifact_bindings(evidence_files, case, reason):
    policy, _, write = evidence_files
    rule = policy["components"]["controller"]
    if case == "wrong-config-pin":
        rule["image"] = rule["image"].split("@")[0] + "@" + _digest(8000)
    elif case == "wrong-pod-count":
        rule["podCount"] = 2
    elif case == "wrong-platform-manifest":
        rule["platforms"]["amd64"]["manifest"] = rule["platforms"]["arm64"]["manifest"]
    elif case == "wrong-config-digest":
        rule["platforms"]["amd64"]["config"] = rule["platforms"]["arm64"]["config"]
    policy_path, digest, evidence_path, config_path, blobs = write()
    if case == "config-byte-change":
        config_path.write_bytes(config_path.read_bytes() + b"\n")
    if case in {"tampered-blob", "missing-blob"}:
        artifact = blobs / rule["platforms"]["amd64"]["config"].split(":")[-1]
        if case == "tampered-blob":
            artifact.write_bytes(artifact.read_bytes() + b"\n")
        else:
            artifact.unlink()
    with pytest.raises(ConfigurationError, match=reason):
        review_pki_runtime(policy_path, digest, evidence_path, config_path, blobs)
