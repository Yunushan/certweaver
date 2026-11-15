"""Collect the narrowly scoped evidence accepted by the PKI runtime replay."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .assurance import _trusted_file
from .enterprise import (
    MAX_DOCUMENT_BYTES,
    _reject_constant,
    _time,
    _unique_object,
    canonical_digest,
)
from .errors import ConfigurationError
from .http_input import BoundedHttpInput, time_left
from .internal_https import render_internal_https
from .pki_binding import (
    OBSERVATION,
    ORIGIN,
    REPLAYABLE_OBSERVATION,
    capture_policy,
    observation_times,
)
from .pki_runtime import (
    _CHALLENGE_API,
    _DIGEST,
    _ISSUER_API,
    _NAME,
    _SHA,
    _SOLVER_TYPES,
    _check_akamai_solver,
    _matches,
    _read,
    _require,
    _review_inputs,
    _review_observations,
)
from .recovery import _open_regular
from .staging_deployment import _write_snapshot

_LABEL = re.compile(r"(?:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?/)?"
                    r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?")
_LABEL_VALUE = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?")
_TIMEOUT = 15
_PAGE_SIZE = 64
_MAX_PAGES = 16
_CA_LIMIT = 128 * 1024


def _json_object(raw):
    value = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def _api_get(origin, ca, ca_sha256, certificate, key, *, run_deadline=None):
    _require(os.name == "posix", "API capture requires a POSIX controller")
    _require(_matches(ORIGIN, origin) and _matches(_SHA, ca_sha256),
             "supply a reviewed HTTPS API origin and server CA SHA-256")
    try:
        address = urlsplit(origin)
        hostname, port = address.hostname, address.port or 443
        with _open_regular(_trusted_file(str(ca.absolute()))) as source:
            pem = source.read(_CA_LIMIT + 1)
        _require(0 < len(pem) <= _CA_LIMIT and hashlib.sha256(pem).hexdigest() == ca_sha256,
                 "API CA file differs from its approved SHA-256")
        expected = {ca.public_bytes(Encoding.DER) for ca in x509.load_pem_x509_certificates(pem)}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.hostname_checks_common_name = False
        context.load_verify_locations(cadata=pem.decode("ascii"))
        _require(expected and context.cert_store_stats()["x509"] == len(expected)
                 and set(context.get_ca_certs(binary_form=True)) == expected,
                 "API TLS must trust only the approved server CA bundle")
        context.load_cert_chain(
            _trusted_file(str(certificate.absolute())),
            _trusted_file(str(key.absolute()), private=True),
            password=lambda: "",
        )
    except (OSError, ValueError):
        raise ConfigurationError(
            "PKI runtime images: cannot load reviewed API TLS credentials"
        ) from None

    def get(path):
        deadline = time.monotonic() + _TIMEOUT
        if run_deadline is not None:
            deadline = min(deadline, run_deadline)
        connection = http.client.HTTPSConnection(hostname, port, context=context)
        try:
            connection.timeout = time_left(deadline)
            connection.connect()
            transport = connection.sock
            transport.settimeout(time_left(deadline))
            connection.request("GET", path, headers={
                "Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close",
            })
            wire = BoundedHttpInput(transport, deadline, MAX_DOCUMENT_BYTES + 64 * 1024)
            with http.client.HTTPResponse(wire, method="GET") as response:
                response.begin()
                _require(response.status == 200
                         and len(response.headers.get_all("Content-Type", [])) == 1
                         and response.headers.get_content_type() == "application/json"
                         and response.headers.get_all("Content-Encoding", []) in ([], ["identity"]),
                         "API must return a successful, uncompressed JSON list")
                body = response.read(MAX_DOCUMENT_BYTES + 1)
                time_left(deadline)
            _require(0 < len(body) <= MAX_DOCUMENT_BYTES, "API response exceeds its size limit")
            return _json_object(body)
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            raise ConfigurationError(
                "PKI runtime images: cannot read the reviewed Kubernetes API"
            ) from None
        finally:
            connection.close()

    return get


def _collection(get, path, api, kind, project, *, labels=None, max_items=1024):
    query = {"limit": _PAGE_SIZE}
    if labels:
        _require(all(_matches(_LABEL, key) and _matches(_LABEL_VALUE, value)
                     for key, value in labels.items()), "unsupported Pod selector syntax")
        query["labelSelector"] = ",".join(f"{key}={value}" for key, value in sorted(labels.items()))
    seen, items, version = set(), [], None
    for _ in range(_MAX_PAGES):
        page = get(path + "?" + urlencode(query))
        metadata = page["metadata"]
        current = metadata["resourceVersion"]
        continuation = metadata.get("continue", "")
        _require(page["apiVersion"] == api and page["kind"] == kind
                 and isinstance(page["items"], list)
                 and isinstance(current, str) and 0 < len(current) <= 256
                 and (version is None or version == current), f"invalid {kind} snapshot page")
        version = current
        _require(len(items) + len(page["items"]) <= max_items, f"unexpected {kind} resource count")
        items.extend(project(row) for row in page["items"])
        if continuation == "":
            _require(metadata.get("remainingItemCount", 0) == 0, f"incomplete {kind} snapshot")
            return {"apiVersion": api, "kind": kind,
                    "metadata": {"resourceVersion": version}, "items": items}
        _require(isinstance(continuation, str) and 0 < len(continuation) <= 8192
                 and continuation not in seen, f"invalid {kind} continuation")
        seen.add(continuation)
        query["continue"] = continuation
    raise ConfigurationError(f"PKI runtime images: {kind} pagination limit exceeded")


def _keep(value, *fields):
    return {key: value[key] for key in fields if key in value}


def _node(node):
    _require(node.get("kind", "Node") == "Node" and node.get("apiVersion", "v1") == "v1",
             "unexpected resource in Kubernetes node list")
    info = node["status"]["nodeInfo"]
    return {"metadata": _keep(node["metadata"], "name", "deletionTimestamp"),
            "status": {"nodeInfo": _keep(info, "architecture", "operatingSystem",
                                        "containerRuntimeVersion")}}


def _pod(pod, rule):
    metadata, spec, status = (pod[name] for name in ("metadata", "spec", "status"))
    result = _keep(pod, "kind", "apiVersion")
    result["metadata"] = _keep(metadata, "namespace", "name", "uid", "deletionTimestamp")
    result["metadata"]["labels"] = _keep(metadata["labels"], *rule["labels"])
    result["metadata"]["ownerReferences"] = [
        _keep(owner, "apiVersion", "kind", "name", "uid", "controller")
        for owner in metadata["ownerReferences"]
    ]
    result["spec"] = {"nodeName": spec["nodeName"], "containers": [
        _keep(container, "name", "image") for container in spec["containers"]
    ]}
    result["status"] = {"phase": status["phase"], "containerStatuses": []}
    for key in ("initContainers", "ephemeralContainers"):
        _require(not spec.get(key), "unexpected additional container in reviewed PKI Pod")
    for key in ("initContainerStatuses", "ephemeralContainerStatuses"):
        _require(not status.get(key), "unexpected additional container in reviewed PKI status")
    for current in status["containerStatuses"]:
        state = {}
        for key, value in current["state"].items():
            _require(key in {"running", "terminated", "waiting"} and isinstance(value, dict),
                     "malformed reviewed PKI container state")
            state[key] = _keep(value, "exitCode") if key == "terminated" else {}
        status_record = _keep(current, "name", "ready", "imageID", "containerID")
        result["status"]["containerStatuses"].append({**status_record, "state": state})
    return result


def _solver_discriminants(solver, *, expected_kind=None):
    _check_akamai_solver(solver, expected_kind=expected_kind)
    kind, = {"http01", "dns01"} & solver.keys()
    return {kind: {provider: {} for provider in solver[kind]}}


def _issuer_resource(item, selected_name=None):
    metadata = _keep(item["metadata"], "uid", "name", "namespace", "deletionTimestamp")
    spec = item["spec"]
    if selected_name is None or metadata["name"] != selected_name:
        solvers = spec.get("acme", {}).get("solvers", [])
        _require(isinstance(solvers, list), "invalid issuer solver list")
        spec = {"acme": {"solvers": [_solver_discriminants(solver) for solver in solvers]}}
    return {**_keep(item, "kind", "apiVersion"), "metadata": metadata, "spec": spec}


def _challenge(item, owner_uids):
    metadata = _keep(item["metadata"], "uid", "name", "namespace", "deletionTimestamp")
    original = item["spec"]
    spec = _keep(original, "type")
    if metadata["uid"] in owner_uids:
        spec.update(_keep(original, "dnsName", "wildcard", "issuerRef", "solver"))
    else:
        spec["solver"] = _solver_discriminants(
            original["solver"], expected_kind=_SOLVER_TYPES[spec["type"]],
        )
    return {**_keep(item, "kind", "apiVersion"), "metadata": metadata, "spec": spec,
            "status": _keep(item.get("status", {}), "presented")}


def _capture(get, policy, digest, profile, root_ca, runtime):
    nodes = _collection(get, "/api/v1/nodes", "v1", "NodeList", _node,
                        max_items=len(policy["nodes"]))
    pods = {}
    for component, rule in policy["components"].items():
        pods[component] = _collection(
            get, f"/api/v1/namespaces/{rule['namespace']}/pods", "v1", "PodList",
            lambda pod, rule=rule: _pod(pod, rule), labels=rule["labels"],
            max_items=rule["podCount"],
        )
    observation = {"schema": OBSERVATION, "policySha256": digest,
                   "subjectSha256": policy["subjectSha256"], "runId": policy["runId"],
                   "nodes": nodes, "pods": pods, "containerd": runtime}
    if profile is not None:
        selected = render_internal_https(profile, root_ca)[0]["metadata"]["name"]
        owners = {
            owner["uid"] for pod in pods["acmesolver"]["items"]
            for owner in pod["metadata"]["ownerReferences"] if owner.get("controller") is True
        }
        base = f"/apis/{_ISSUER_API}"
        observation["issuerScope"] = {
            "clusterIssuers": _collection(
                get, f"{base}/clusterissuers", _ISSUER_API, "ClusterIssuerList",
                lambda item: _issuer_resource(item, selected),
            ),
            "issuers": _collection(
                get, f"{base}/issuers", _ISSUER_API, "IssuerList", _issuer_resource,
            ),
            "challenges": _collection(
                get, f"/apis/{_CHALLENGE_API}/challenges", _CHALLENGE_API, "ChallengeList",
                lambda item: _challenge(item, owners),
            ),
        }
    return observation


def pki_capture_digest(policy_path, policy_sha256, config, oci_blobs, *, origin, ca_sha256,
                       issuer_profile=None, issuer_root_ca=None):
    inputs = _review_inputs(
        policy_path, policy_sha256, config, oci_blobs, issuer_profile, issuer_root_ca,
    )
    _require(inputs.issuer_profile is not None,
             "an approved PKI capture requires the reviewed issuer profile")
    return canonical_digest(capture_policy(inputs.policy, inputs.policy_sha256, origin, ca_sha256))


def capture_pki_runtime(
    policy_path: Path, policy_sha256: str, config: Path, oci_blobs: Path, output: Path,
    *, origin: str, api_ca: Path, api_ca_sha256: str, client_cert: Path, client_key: Path,
    issuer_profile: Path | None = None, issuer_root_ca: Path | None = None, containerd=(),
    authorize=None,
):
    """Collect read-only Kubernetes lists and save a successfully replayed projection."""
    inputs = _review_inputs(
        policy_path, policy_sha256, config, oci_blobs, issuer_profile, issuer_root_ca,
    )
    policy, digest, profile = inputs.policy, inputs.policy_sha256, inputs.issuer_profile
    runtime = {}
    for path in containerd:
        record, _, _ = _read(path, "containerd projection")
        _require(isinstance(record, dict) and not (runtime.keys() & record.keys()),
                 "duplicated or malformed containerd projection")
        runtime.update(record)
    _require(not output.exists() and not output.is_symlink(), "capture output already exists")
    policy_binding = capture_policy(policy, digest, origin, api_ca_sha256)
    run, options = None, {}
    if authorize is not None:
        _require(profile is not None, "run-bound capture requires the approved issuer profile")
        run = authorize(policy_binding)
    monotonic_start = time.monotonic()
    started = datetime.now(UTC)
    if run is not None:
        observation_times(run, started.isoformat(), started.isoformat())
        options["run_deadline"] = monotonic_start + (
            _time(run["windowEnd"]) - started
        ).total_seconds()
    get = _api_get(origin, api_ca, api_ca_sha256, client_cert, client_key, **options)
    try:
        observations = _capture(get, policy, digest, profile, inputs.issuer_root, runtime)
        finished = datetime.now(UTC)
        metadata = {"startedAt": started.isoformat(), "finishedAt": finished.isoformat()}
        if run is not None:
            observation_times(run, metadata["startedAt"], metadata["finishedAt"])
            metadata.update(run=run, capture=policy_binding)
        document = (
            {"schema": REPLAYABLE_OBSERVATION, **metadata, "observations": observations,
             "replayInputs": inputs.replay_inputs()}
            if run is not None else observations
        )
        raw = json.dumps(document, allow_nan=False, sort_keys=True).encode() + b"\n"
        _require(len(raw) <= MAX_DOCUMENT_BYTES, "observations exceed the output size limit")
        report = _review_observations(
            policy, digest, observations, hashlib.sha256(raw).hexdigest(),
            profile, inputs.issuer_root,
        )
        with tempfile.TemporaryDirectory(prefix=".pki-capture-", dir=output.parent) as scratch:
            snapshot = Path(scratch) / "observations.json"
            _write_snapshot(snapshot, raw)
            os.link(snapshot, output)
    except (KeyError, IndexError, TypeError, AttributeError, ValueError, RecursionError):
        raise ConfigurationError("PKI runtime images: malformed API capture") from None
    except OSError:
        raise ConfigurationError(
            "PKI runtime images: cannot create private observation file"
        ) from None
    return {**report, **metadata, "apiOrigin": origin, "apiCaSha256": api_ca_sha256}


def containerd_projection(stream, node, container_id):
    """Read `crictl inspect` JSON without retaining its environment or mounts."""
    _require(_matches(_NAME, node) and _matches(_SHA, container_id),
             "supply the approved node name and full container ID")
    try:
        raw = stream.read(MAX_DOCUMENT_BYTES + 1)
        _require(0 < len(raw) <= MAX_DOCUMENT_BYTES, "inspect response exceeds its size limit")
        document = _json_object(raw)
        status = document["status"]
        uid = status["labels"]["io.kubernetes.pod.uid"]
        name = status["metadata"]["name"]
        digest = document["info"]["config"]["image"]["image"]
        _require(status["id"] == container_id and _matches(_NAME, uid) and _matches(_NAME, name)
                 and _matches(_DIGEST, digest), "inspect output lacks the expected local identity")
    except (OSError, KeyError, IndexError, TypeError, ValueError, RecursionError):
        raise ConfigurationError(
            "PKI runtime images: malformed containerd inspect response"
        ) from None
    return {container_id: {"node": node, "podUID": uid, "container": name, "configDigest": digest}}
