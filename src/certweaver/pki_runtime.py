"""Replay platform image identity evidence for the internal HTTPS PKI profile."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from .config import validate_config
from .enterprise import (
    MAX_DOCUMENT_BYTES,
    _reject_constant,
    _unique_object,
    canonical_digest,
    run_authorization_digest,
)
from .errors import ConfigurationError
from .installation import IMAGE, backend, options_for_host
from .internal_https import render_internal_https
from .oci_image import INDEX_TYPES, MANIFEST_TYPES, read_blob, read_descriptor, read_platform_config
from .pki_binding import (
    BOUND_OBSERVATION,
    OBSERVATION,
    REPLAYABLE_OBSERVATION,
    unpack_observation,
)
from .recovery import _open_regular
from .staging import _read_staging_yaml, run_plan_binding

_POLICY = "certweaver.pki-runtime-image-policy.v1"
_ARCHITECTURES = {"amd64", "arm64"}
_COMPONENTS = {
    "controller": ("apps/v1", "ReplicaSet"),
    "webhook": ("apps/v1", "ReplicaSet"),
    "cainjector": ("apps/v1", "ReplicaSet"),
    "startupapicheck": ("batch/v1", "Job"),
    "acmesolver": ("acme.cert-manager.io/v1", "Challenge"),
    "approverPolicy": ("apps/v1", "ReplicaSet"),
    "stepCa": ("apps/v1", "StatefulSet"),
}
_SHA = re.compile("[a-f0-9]{64}")
_DIGEST = re.compile("sha256:[a-f0-9]{64}")
_NAME = re.compile("[a-z0-9][a-z0-9.-]{0,252}")
_RUN_ID = re.compile("[A-Za-z0-9_.-]{1,128}")
_TAG = re.compile("[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_CONTAINER_ID = re.compile("containerd://([a-f0-9]{64})")
_ISSUER_API = "cert-manager.io/v1"
_CHALLENGE_API = "acme.cert-manager.io/v1"
_SOLVER_TYPES = {"HTTP-01": "http01", "DNS-01": "dns01"}
_ROOT_LIMIT = 65536
_OBSERVATION_SCHEMAS = {OBSERVATION, BOUND_OBSERVATION, REPLAYABLE_OBSERVATION}


@dataclass(frozen=True)
class PkiReviewInputs:
    policy: dict
    policy_bytes: bytes
    policy_sha256: str
    issuer_profile: dict | None
    issuer_root: bytes | None

    def replay_inputs(self):
        return {
            "policyBase64": base64.b64encode(self.policy_bytes).decode("ascii"),
            "issuerProfile": self.issuer_profile,
            "issuerRootBase64": base64.b64encode(self.issuer_root).decode("ascii"),
        }


def _require(condition, message):
    if not condition:
        raise ConfigurationError(f"PKI runtime images: {message}")


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _fields(value, *names):
    return isinstance(value, dict) and value.keys() == set(names)


def _read_bytes(path, label, limit=MAX_DOCUMENT_BYTES):
    try:
        with _open_regular(path) as stream:
            raw = stream.read(limit + 1)
    except OSError:
        raise ConfigurationError(f"PKI runtime images: cannot read {label}") from None
    _require(0 < len(raw) <= limit, f"{label} is empty or too large")
    return raw


def _decode(raw, label):
    try:
        return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (OSError, ValueError, RecursionError):
        raise ConfigurationError(f"PKI runtime images: cannot read {label}") from None


def _read(path, label, limit=MAX_DOCUMENT_BYTES):
    raw = _read_bytes(path, label, limit)
    value = _decode(raw, label)
    return value, hashlib.sha256(raw).hexdigest(), len(raw)


def _reference(value):
    # A display tag may precede the digest. The tag is never an identity.
    repository, _, digest = value.rpartition("@")
    path, slash, name = repository.rpartition("/")
    name, separator, tag = name.partition(":")
    repository = path + slash + name
    _require(
        _matches(IMAGE, f"{repository}@{digest}") and (not separator or _matches(_TAG, tag)),
        "invalid image digest reference",
    )
    return repository, digest


def _validate_policy(policy):
    fields = ("schema", "subjectSha256", "configSha256", "runId", "nodes", "components")
    if isinstance(policy, dict) and "issuerProfileSha256" in policy:
        _require(
            _matches(_SHA, policy["issuerProfileSha256"]), "invalid approved issuer profile pin",
        )
        fields += ("issuerProfileSha256",)
    _require(
        _fields(policy, *fields)
        and policy["schema"] == _POLICY and _matches(_SHA, policy["subjectSha256"])
        and _matches(_SHA, policy["configSha256"])
        and _matches(_RUN_ID, policy["runId"])
        and isinstance(policy["nodes"], dict) and 1 <= len(policy["nodes"]) <= 64
        and all(_matches(_NAME, name) and isinstance(arch, str) and arch in _ARCHITECTURES
                for name, arch in policy["nodes"].items())
        and isinstance(policy["components"], dict)
        and policy["components"].keys() == _COMPONENTS.keys(),
        "invalid approved policy or incomplete PKI component set",
    )
    for component, rule in policy["components"].items():
        _require(
            _fields(rule, "namespace", "labels", "container", "image", "podCount", "platforms")
            and _matches(_NAME, rule["namespace"]) and _matches(_NAME, rule["container"])
            and isinstance(rule["labels"], dict) and 1 <= len(rule["labels"]) <= 12
            and all(0 < len(key) <= 317 and isinstance(value, str) and len(value) <= 63
                    for key, value in rule["labels"].items())
            and isinstance(rule["image"], str)
            and type(rule["podCount"]) is int and 1 <= rule["podCount"] <= 64
            and isinstance(rule["platforms"], dict)
            and set(policy["nodes"].values()) <= rule["platforms"].keys() <= _ARCHITECTURES,
            f"invalid approved policy for {component}",
        )
        _reference(rule["image"])
        for artifact in rule["platforms"].values():
            _require(
                _fields(artifact, "manifest", "config")
                and all(_matches(_DIGEST, value) for value in artifact.values()),
                f"invalid platform image digest for {component}",
            )


def _check_deployment_config(policy, path):
    try:
        raw, config = _read_staging_yaml(path)
    except (OSError, ValueError, RecursionError, yaml.YAMLError):
        raise ConfigurationError("PKI runtime images: invalid deployment configuration") from None
    _require(hashlib.sha256(raw).hexdigest() == policy["configSha256"],
             "deployment configuration SHA-256 does not match")
    config["__source_path__"] = str(path.resolve())
    _require(validate_config(config, for_deployment=True).ok, "invalid deployment configuration")
    spec = config["spec"]
    _require(spec["mode"] == "rke2-ha", "PKI runtime review requires the RKE2 HA profile")
    nodes = spec["platform"]["nodes"]
    _require({node["name"] for node in nodes} == policy["nodes"].keys(),
             "approved nodes differ from the deployment configuration")
    addons = spec["addons"]
    adapters = spec["adapters"]
    _require(
        addons.get("certManager", {}).get("enabled") is True
        and addons.get("approverPolicy", {}).get("enabled") is True
        and "step-ca" in adapters["enabled"], "deployment does not enable the reviewed PKI stack",
    )
    options = options_for_host(adapters.get("options", {}).get("step-ca", {}), nodes[0]["name"])
    _require(
        backend("step-ca", spec["mode"], options) == "kubernetes"
        and options.get("existingCA") is True,
        "deployment must use the managed existing-CA chart path for Step CA",
    )
    versions = spec["versions"]
    cert_manager = versions.get("certManagerImageDigests", {})
    expected = {
        component: (
            f"quay.io/jetstack/cert-manager-{component}", cert_manager.get(component)
        )
        for component in ("controller", "webhook", "cainjector", "startupapicheck", "acmesolver")
    }
    expected["approverPolicy"] = (
        "quay.io/jetstack/cert-manager-approver-policy", versions.get("approverPolicyImageDigest"),
    )
    expected["stepCa"] = (
        options.get("imageRepository", "cr.smallstep.com/smallstep/step-ca"),
        adapters.get("versions", {}).get("step_ca_image"),
    )
    replicas = {"controller": 2, "webhook": 3, "cainjector": 2}
    for component, rule in policy["components"].items():
        _require(
            _reference(rule["image"]) == expected[component],
            f"approved image for {component} differs from the deployment configuration",
        )
        if component == "acmesolver":
            continue
        namespace = "step-ca" if component == "stepCa" else "cert-manager"
        count = 1
        if component in replicas and addons["certManager"].get("highAvailability", True):
            count = replicas[component]
        if component == "approverPolicy" and addons["approverPolicy"].get("highAvailability", True):
            count = 2
        _require(rule["namespace"] == namespace and rule["podCount"] == count,
                 f"approved namespace or count for {component} differs from deployment")


def _check_oci_artifacts(policy, directory):
    for component, rule in policy["components"].items():
        _, pin = _reference(rule["image"])
        try:
            root = read_blob(directory, pin)
            _require(root["schemaVersion"] == 2, "unexpected OCI root schema version")
            platforms = rule["platforms"]
            if root["mediaType"] in MANIFEST_TYPES:
                _require(len(platforms) == 1, "a single OCI manifest can cover only one platform")
                arch, artifact = next(iter(platforms.items()))
                _require(artifact["manifest"] == pin, "OCI root manifest differs from policy")
                read_platform_config(directory, root, arch=arch, config_digest=artifact["config"])
                continue
            _require(root["mediaType"] in INDEX_TYPES, "expected an OCI image index or manifest")
            for arch, artifact in platforms.items():
                matches = [
                    item for item in root["manifests"]
                    if item.get("platform", {}).get("os") == "linux"
                    and item["platform"].get("architecture") == arch
                ]
                _require(len(matches) == 1 and matches[0]["digest"] == artifact["manifest"],
                         f"OCI index platform manifest differs from policy for {arch}")
                manifest = read_descriptor(directory, matches[0], MANIFEST_TYPES)
                read_platform_config(
                    directory, manifest, arch=arch, config_digest=artifact["config"],
                )
        except (AttributeError, KeyError, TypeError):
            raise ConfigurationError(
                f"PKI runtime images: malformed OCI artifact for {component}"
            ) from None


def _list_items(value, kind, *, api="v1"):
    _require(
        value["apiVersion"] == api and value["kind"] == kind
        and isinstance(value["metadata"]["resourceVersion"], str)
        and bool(value["metadata"]["resourceVersion"])
        and value["metadata"].get("continue", "") == ""
        and value["metadata"].get("remainingItemCount", 0) == 0
        and isinstance(value["items"], list),
        f"expected a complete {kind} with a resource version",
    )
    return value["items"]


def _validate_nodes(raw, approved):
    nodes = {}
    for node in _list_items(raw, "NodeList"):
        name = node["metadata"]["name"]
        info = node["status"]["nodeInfo"]
        _require(
            name in approved and name not in nodes and not node["metadata"].get("deletionTimestamp")
            and info["operatingSystem"] == "linux" and info["architecture"] == approved[name]
            and info["containerRuntimeVersion"].startswith("containerd://"),
            "node capture differs from the reviewed Linux containerd fleet",
        )
        nodes[name] = info["architecture"]
    _require(nodes == approved, "node capture does not cover the reviewed fleet")


def _verify_container_status(status, startup, component):
    state = status["state"]
    if startup:
        _require(
            _fields(state, "terminated") and type(state["terminated"]["exitCode"]) is int
            and state["terminated"]["exitCode"] == 0, "startup API check did not exit successfully",
        )
    else:
        _require(
            _fields(state, "running") and isinstance(state["running"], dict)
            and status["ready"] is True, f"{component} container is not running and ready",
        )


def _pod_identity(pod, rule, component, nodes, runtime, used, seen):
    metadata, spec, status = (pod[name] for name in ("metadata", "spec", "status"))
    uid, node = metadata["uid"], spec["nodeName"]
    owners = [owner for owner in metadata["ownerReferences"] if owner.get("controller") is True]
    _require(
        pod.get("apiVersion", "v1") == "v1" and pod.get("kind", "Pod") == "Pod"
        and _matches(_NAME, uid) and uid not in seen and _matches(_NAME, metadata["name"])
        and metadata["namespace"] == rule["namespace"] and not metadata.get("deletionTimestamp")
        and all(metadata["labels"].get(key) == value for key, value in rule["labels"].items())
        and len(owners) == 1
        and (owners[0]["apiVersion"], owners[0]["kind"]) == _COMPONENTS[component]
        and _matches(_NAME, owners[0]["uid"]) and node in nodes,
        f"unexpected Pod identity or ownership for {component}",
    )
    seen.add(uid)
    containers = spec["containers"]
    statuses = status["containerStatuses"]
    _require(
        len(containers) == len(statuses) == 1
        and containers[0]["name"] == statuses[0]["name"] == rule["container"]
        and not spec.get("initContainers") and not spec.get("ephemeralContainers")
        and not status.get("initContainerStatuses") and not status.get("ephemeralContainerStatuses")
        and containers[0]["image"] == rule["image"],
        f"unexpected container or Pod image for {component}",
    )
    startup = component == "startupapicheck"
    _require(status["phase"] == ("Succeeded" if startup else "Running"),
             f"unexpected Pod phase for {component}")
    container = statuses[0]
    _verify_container_status(container, startup, component)
    identity = _CONTAINER_ID.fullmatch(container["containerID"])
    _require(
        identity is not None and identity[1] not in used, f"invalid container ID for {component}",
    )
    used.add(identity[1])
    platform = rule["platforms"][nodes[node]]
    _verify_running_image(
        container["imageID"], platform, rule, component, runtime.get(identity[1], {}),
        node=node, uid=uid, has_proof=identity[1] in runtime,
    )
    record = {
        "name": metadata["name"], "namespace": rule["namespace"], "podUID": uid,
        "node": node, "architecture": nodes[node], "containerID": container["containerID"],
        "imageID": container["imageID"], "platformManifest": platform["manifest"],
        "containerdConfigVerified": identity[1] in runtime,
    }
    if component == "acmesolver":
        record.update(challengeUID=owners[0]["uid"], challengeName=owners[0].get("name"))
    return record


def _verify_running_image(observed, platform, rule, component, proof, *, node, uid, has_proof):
    repository, pin = _reference(rule["image"])
    if _matches(_DIGEST, observed):
        runtime_digest = observed
    else:
        observed_repository, runtime_digest = _reference(observed.removeprefix("docker-pullable://"))
        _require(
            observed_repository == repository, f"runtime image repository mismatch for {component}",
        )
    _require(runtime_digest in (pin, platform["manifest"], platform["config"]),
             f"runtime image digest mismatch for {component}")
    if has_proof:
        _require(
            _fields(proof, "node", "podUID", "container", "configDigest")
            and proof == {"node": node, "podUID": uid, "container": rule["container"],
                          "configDigest": platform["config"]},
            f"containerd configuration digest or identity mismatch for {component}",
        )
    else:
        _require(
            runtime_digest in (platform["manifest"], platform["config"]),
            f"index-only runtime digest for {component} requires containerd configuration evidence",
        )


def _issuer_resources(document, kind, *, api, namespaced):
    by_uid, identities = {}, set()
    for resource in _list_items(document, kind + "List", api=api):
        metadata = resource["metadata"]
        name, uid = metadata["name"], metadata["uid"]
        namespace = metadata.get("namespace", "")
        _require(
            resource.get("apiVersion", api) == api and resource.get("kind", kind) == kind
            and _matches(_NAME, name) and _matches(_NAME, uid)
            and (_matches(_NAME, namespace) if namespaced else namespace == "")
            and isinstance(resource["spec"], dict)
            and uid not in by_uid and (namespace, name) not in identities,
            f"invalid or repeated {kind} observation",
        )
        by_uid[uid] = resource
        identities.add((namespace, name))
    return by_uid


def _check_akamai_solver(solver, *, expected_kind=None):
    kinds = {"http01", "dns01"} & solver.keys()
    _require(len(kinds) == 1, "missing or ambiguous ACME solver configuration")
    kind, = kinds
    _require((expected_kind is None or kind == expected_kind)
             and isinstance(solver[kind], dict) and bool(solver[kind]),
             "incomplete ACME solver configuration")
    _require(kind != "dns01" or "akamai" not in solver[kind],
             "Akamai Edge DNS-01 found in issuer or challenge inventory")


def _issuer_spec_matches(observed, expected):
    if not _fields(observed, "acme") or not isinstance(observed["acme"], dict):
        return False
    acme = observed["acme"].copy()
    for field in ("skipTLSVerify", "disableAccountKeyGeneration", "enableDurationFeature"):
        if acme.get(field) is False:
            acme.pop(field)
    account = acme.get("privateKeySecretRef")
    if isinstance(account, dict) and account.get("key") == "tls.key":
        acme["privateKeySecretRef"] = {key: value for key, value in account.items() if key != "key"}
    return acme == expected["acme"]


def _review_issuer_scope(observations, profile, root_ca, solver_pods, profile_digest):
    _require(_fields(observations, "clusterIssuers", "issuers", "challenges"),
             "complete issuer and challenge snapshots required")
    expected = render_internal_https(profile, root_ca)[0]
    issuer = expected["metadata"]["name"]
    clusters = _issuer_resources(
        observations["clusterIssuers"], "ClusterIssuer", api=_ISSUER_API, namespaced=False,
    )
    namespaced = _issuer_resources(
        observations["issuers"], "Issuer", api=_ISSUER_API, namespaced=True,
    )
    challenges = _issuer_resources(
        observations["challenges"], "Challenge", api=_CHALLENGE_API, namespaced=True,
    )
    selected = None
    for resource in (*clusters.values(), *namespaced.values()):
        solvers = resource["spec"].get("acme", {}).get("solvers", [])
        _require(isinstance(solvers, list), "malformed issuer solver list")
        for solver in solvers:
            _check_akamai_solver(solver)
    for resource in clusters.values():
        if resource["metadata"]["name"] == issuer:
            selected = resource
            break
    _require(selected is not None and not selected["metadata"].get("deletionTimestamp")
             and _issuer_spec_matches(selected["spec"], expected["spec"]),
             "captured ClusterIssuer differs from the reviewed internal HTTPS issuer")
    for resource in challenges.values():
        spec = resource["spec"]
        _check_akamai_solver(spec["solver"], expected_kind=_SOLVER_TYPES[spec["type"]])

    services = {(item["namespace"], item["dnsName"]) for item in profile["services"]}
    expected_solver = expected["spec"]["acme"]["solvers"][0]
    expected_ref = {"name": issuer, "group": "cert-manager.io", "kind": "ClusterIssuer"}
    observed = []
    for pod in solver_pods:
        challenge = challenges.get(pod["challengeUID"])
        _require(challenge is not None, "solver Pod owner Challenge is missing")
        metadata, spec = challenge["metadata"], challenge["spec"]
        _require(
            metadata["namespace"] == pod["namespace"] and metadata["name"] == pod["challengeName"]
            and not metadata.get("deletionTimestamp")
            and (metadata["namespace"], spec["dnsName"]) in services
            and spec["type"] == "HTTP-01" and spec.get("wildcard", False) is False
            and spec["issuerRef"] == expected_ref and spec["solver"] == expected_solver
            and challenge["status"]["presented"] is True,
            "solver Pod owner does not match a presented, reviewed HTTP-01 challenge",
        )
        observed.append({"podUID": pod["podUID"], "challengeUID": metadata["uid"],
                         "namespace": metadata["namespace"], "name": metadata["name"]})
    return {
        "issuerProfileSha256": profile_digest, "clusterIssuerUID": selected["metadata"]["uid"],
        "listResourceVersions": {
            key: document["metadata"]["resourceVersion"] for key, document in observations.items()
        },
        "solverChallenges": observed, "akamaiDns01Observed": False,
    }


def review_pki_runtime(
    policy_path: Path, policy_sha256: str, observation_path: Path, config: Path, oci_blobs: Path,
    *, issuer_profile: Path | None = None, issuer_root_ca: Path | None = None, run_plan=None,
):
    """Validate saved API and node observations against the approved seven-image policy."""
    inputs = _review_inputs(
        policy_path, policy_sha256, config, oci_blobs, issuer_profile, issuer_root_ca,
    )
    evidence, evidence_digest, _ = _read(observation_path, "image observations")
    run_details = {}
    schema = evidence.get("schema") if isinstance(evidence, dict) else None
    if schema in (BOUND_OBSERVATION, REPLAYABLE_OBSERVATION):
        _require(run_plan is not None and inputs.issuer_profile is not None,
                 "run-bound observations require the approved run plan and issuer profile")
        run = run_plan_binding(run_plan)
        run_details = {key: evidence.get(key) for key in ("capture", "startedAt", "finishedAt")}
        run_details["run"] = run
        if schema == REPLAYABLE_OBSERVATION:
            _require(evidence.get("replayInputs") == inputs.replay_inputs(),
                     "embedded replay inputs differ from the reviewed files")
        evidence = unpack_observation(evidence, inputs.policy, inputs.policy_sha256, run_plan, run)
    else:
        _require(run_plan is None, "the approved run requires a run-bound observation document")
    report = _review_observations(
        inputs.policy, inputs.policy_sha256, evidence, evidence_digest,
        inputs.issuer_profile, inputs.issuer_root,
    )
    return {**report, **run_details}


def _review_inputs(policy_path, policy_sha256, config, oci_blobs, issuer_profile, issuer_root_ca):
    raw = _read_bytes(policy_path, "approved image policy")
    digest = hashlib.sha256(raw).hexdigest()
    _require(digest == policy_sha256, "approved image policy SHA-256 does not match")
    policy = _decode(raw, "approved image policy")
    _validate_policy(policy)
    profile_digest = policy.get("issuerProfileSha256")
    profile = root = None
    if profile_digest is None:
        _require(issuer_profile is None and issuer_root_ca is None,
                 "issuer review requires a pin in the approved image policy")
    else:
        _require(issuer_profile is not None and issuer_root_ca is not None,
                 "approved issuer review requires the profile and its public root CA")
        profile, _, _ = _read(issuer_profile, "approved issuer profile")
        _require(canonical_digest(profile) == profile_digest,
                 "issuer profile differs from the approved image policy")
        issuer = render_internal_https(profile, issuer_root_ca)[0]
        root = base64.b64decode(issuer["spec"]["acme"]["caBundle"], validate=True)
    _check_deployment_config(policy, config)
    _check_oci_artifacts(policy, oci_blobs)
    return PkiReviewInputs(policy, raw, digest, profile, root)


def _embedded_bytes(value, limit, label):
    _require(isinstance(value, str) and 0 < len(value) <= 4 * ((limit + 2) // 3),
             f"invalid embedded {label} encoding")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise ConfigurationError(f"PKI runtime images: invalid embedded {label}") from None
    _require(0 < len(raw) <= limit, f"embedded {label} is empty or too large")
    return raw


def pki_evidence_run(raw, runs, config_sha256):
    """Replay captured image identities and issuer observations for the assessment."""
    if not raw.lstrip(b" \t\r\n\x00").startswith(
        (b"{", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")
    ):
        return None
    try:
        document = _decode(raw, "run-bound PKI observations")
    except ConfigurationError:
        _require(not any(schema.encode("ascii") in raw for schema in _OBSERVATION_SCHEMAS),
                 "malformed PKI observation")
        return None
    schema = document.get("schema") if isinstance(document, dict) else None
    if schema not in (OBSERVATION, BOUND_OBSERVATION, REPLAYABLE_OBSERVATION):
        return None
    _require(schema == REPLAYABLE_OBSERVATION and len(raw) <= MAX_DOCUMENT_BYTES,
             "assessment requires a replayable run-bound PKI observation")
    inputs = document.get("replayInputs")
    _require(_fields(inputs, "policyBase64", "issuerProfile", "issuerRootBase64"),
             "missing PKI replay inputs")
    policy_bytes = _embedded_bytes(inputs["policyBase64"], MAX_DOCUMENT_BYTES, "policy")
    digest = hashlib.sha256(policy_bytes).hexdigest()
    policy = _decode(policy_bytes, "embedded approved image policy")
    _validate_policy(policy)
    profile = inputs["issuerProfile"]
    _require(isinstance(profile, dict) and canonical_digest(profile) == policy.get(
        "issuerProfileSha256"
    ), "embedded issuer profile differs from the approved image policy")
    root = _embedded_bytes(inputs["issuerRootBase64"], _ROOT_LIMIT, "issuer public root")
    run_id = policy["runId"]
    plan = runs.get(run_id)
    _require(plan is not None and policy["configSha256"] == config_sha256,
             "PKI observation run or frozen configuration differs from the assessment")
    subject = plan["subjectBindingSha256"]
    binding = {
        "runId": run_id, "subjectBindingSha256": subject,
        "authorizationSha256": run_authorization_digest(subject, run_id, plan),
        "windowStart": plan["windowStart"], "windowEnd": plan["windowEnd"],
    }
    observations = unpack_observation(document, policy, digest, plan, binding)
    _review_observations(
        policy, digest, observations, hashlib.sha256(raw).hexdigest(), profile, root,
    )
    return {
        "run": binding, "startedAt": document["startedAt"], "finishedAt": document["finishedAt"],
        "passed": True,
    }


def _review_observations(policy, digest, evidence, evidence_digest, profile, issuer_root_ca):
    profile_digest = policy.get("issuerProfileSha256")
    fields = ("schema", "policySha256", "subjectSha256", "runId", "nodes", "pods", "containerd")
    if profile_digest is not None:
        fields += ("issuerScope",)
    issuer_scope = None
    try:
        _require(
            _fields(evidence, *fields) and evidence["schema"] == OBSERVATION
            and evidence["policySha256"] == digest
            and evidence["subjectSha256"] == policy["subjectSha256"]
            and evidence["runId"] == policy["runId"] and isinstance(evidence["pods"], dict)
            and evidence["pods"].keys() == _COMPONENTS.keys()
            and isinstance(evidence["containerd"], dict),
            "observations do not match the approved run",
        )
        _validate_nodes(evidence["nodes"], policy["nodes"])
        seen, used, reported = set(), set(), {}
        for component, rule in policy["components"].items():
            items = _list_items(evidence["pods"][component], "PodList")
            _require(
                len(items) == rule["podCount"], f"unexpected captured Pod count for {component}",
            )
            reported[component] = [
                _pod_identity(
                    pod, rule, component, policy["nodes"], evidence["containerd"], used, seen,
                )
                for pod in items
            ]
        _require(evidence["containerd"].keys() <= used, "unmatched containerd observations")
        if profile_digest is not None:
            issuer_scope = _review_issuer_scope(
                evidence["issuerScope"], profile, issuer_root_ca, reported["acmesolver"],
                profile_digest,
            )
    except (AttributeError, IndexError, KeyError, TypeError):
        raise ConfigurationError(
            "PKI runtime images: malformed Kubernetes or containerd observations"
        ) from None
    report = {"result": "VERIFIED_OBSERVATIONS", "subjectSha256": policy["subjectSha256"],
              "configSha256": policy["configSha256"],
              "runId": policy["runId"], "policySha256": digest,
              "observationSha256": evidence_digest, "components": reported}
    if issuer_scope is not None:
        report["issuerScope"] = issuer_scope
    return report
