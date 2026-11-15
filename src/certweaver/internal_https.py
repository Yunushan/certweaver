"""Render internal HTTPS plans and verify served certificates during qualification."""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NamedTuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .enterprise import _reject_constant, _time, _unique_object, canonical_digest
from .errors import ConfigurationError
from .http_input import BoundedHttpInput, time_left

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_SHA256 = re.compile(r"[a-f0-9]{64}")
_SAMPLE_SCHEMA = "certweaver.internal-https-continuity-sample.v1"
_EVIDENCE_SCHEMA = "certweaver.internal-https-cutover-evidence.v1"
_CAPTURE_PIN = "httpsCaptureSha256="
_CAPTURE_IDENTITIES = ("namespace", "certificateName", "trustedRootDerSha256")
_RENEWAL_TARGET = re.compile(
    r"(?P<namespace>[a-z0-9-]{1,63})/(?P<certificate>[a-z0-9-]{1,63}) "
    r"(?P<dns>[a-z0-9.-]{1,253}) minimumRemainingSeconds=(?P<minimum>[1-9][0-9]{0,7}) "
    r"maximumGapSeconds=(?P<gap>[1-9][0-9]{0,7})"
)
_LOG_LIMIT = 8 * 1024 * 1024
_EVIDENCE_LIMIT = 12 * 1024 * 1024
_HTTP_BODY_LIMIT = 16 * 1024
_HTTP_WIRE_LIMIT = 80 * 1024
_MAX_DURATION_SECONDS = (2**63 - 1) // 1_000_000_000
_DIRECTORY = re.compile(
    r"https://(?P<host>[a-z0-9.-]+)(?::(?P<port>[1-9][0-9]{0,4}))?"
    r"/acme/[A-Za-z0-9_-]{1,64}/directory"
)


class HttpsCapture(NamedTuple):
    sha256: str
    endpoint: dict
    maximum_gap_seconds: int


def capture_policy(profile, dns_name, address, port, minimum_remaining_seconds, http,
                   samples, interval_seconds, *, root_ca, baseline_leaf_sha256, max_gap_seconds):
    _, endpoint = _endpoint_details(profile, root_ca, dns_name, address, port,
                                    minimum_remaining_seconds, http)
    return HttpsCapture(
        _capture_digest(endpoint, samples, interval_seconds, baseline_leaf_sha256, max_gap_seconds),
        endpoint, max_gap_seconds,
    )


def capture_digest(profile, dns_name, address, port, minimum_remaining_seconds, http,
                   samples, interval_seconds, *, root_ca, baseline_leaf_sha256, max_gap_seconds):
    return capture_policy(
        profile, dns_name, address, port, minimum_remaining_seconds, http,
        samples, interval_seconds,
        root_ca=root_ca, baseline_leaf_sha256=baseline_leaf_sha256, max_gap_seconds=max_gap_seconds,
    ).sha256


def verify_cutover_objectives(endpoint, max_gap_seconds, objectives, procedure_ref):
    """Bind the capture setting floors and ceilings to the frozen renewal objective."""
    objective = objectives["renewalSafetyByCertificateClass"]
    target = objective["target"] or ""
    lines = [line for line in target.splitlines() if line.strip()]
    _require(
        1 <= len(lines) <= 100
        and (objective["unitAndWindow"] or "").split(";", 1)[0].strip() == "seconds"
        and objective["measurementRef"] == procedure_ref,
        "renewal objective requires service targets in seconds and the approved run procedure",
    )
    targets = {}
    for line in lines:
        row = _RENEWAL_TARGET.fullmatch(line.strip())
        _require(
            row is not None and _label(row["namespace"]) and _label(row["certificate"])
            and _dns(row["dns"]) and int(row["minimum"]) <= 365 * 86400,
            "invalid service target in the approved renewal objective",
        )
        key = (row["namespace"], row["certificate"])
        _require(key not in targets, "duplicate Certificate in the approved renewal objective")
        targets[key] = row
    row = targets.get((endpoint.get("namespace"), endpoint.get("certificateName")))
    _require(
        row is not None and row["dns"] == endpoint.get("dnsName"),
        "capture service differs from the approved renewal objective",
    )
    _require(
        type(endpoint.get("minimumRemainingSeconds")) is int and type(max_gap_seconds) is int
        and endpoint["minimumRemainingSeconds"] >= int(row["minimum"])
        and 1 <= max_gap_seconds <= int(row["gap"]),
        "capture margin or sampling gap is weaker than the approved renewal objective",
    )


def _capture_digest(
    endpoint, samples, interval_seconds, baseline_leaf_sha256, max_gap_seconds, *, legacy=False,
):
    _require(_fingerprint(baseline_leaf_sha256), "supply the approved baseline DER SHA-256")
    _require(type(max_gap_seconds) is int and 1 <= max_gap_seconds <= 300,
             "require a maximum sampling gap of 1 to 300 seconds")
    _validate_schedule(samples, interval_seconds)
    _require(max_gap_seconds >= interval_seconds,
             "the approved sampling gap cannot be shorter than the interval")
    identities = {}
    if not legacy:
        _require(
            _label(endpoint.get("namespace")) and _label(endpoint.get("certificateName"))
            and _fingerprint(endpoint.get("trustedRootDerSha256")),
            "capture policy requires the exact namespace, Certificate name and root CA SHA-256",
        )
        identities = {field: endpoint[field] for field in _CAPTURE_IDENTITIES}
    return canonical_digest({
        "schema": f"certweaver.internal-https-capture-policy.v{2 if legacy else 3}",
        **{key: endpoint[key] for key in (
            "profileSha256", "dnsName", "address", "port", "minimumRemainingSeconds",
        )},
        **identities,
        "httpCheck": endpoint.get("httpCheck"),
        "samples": samples, "intervalSeconds": interval_seconds,
        "baselineLeafDerSha256": baseline_leaf_sha256, "maximumGapSeconds": max_gap_seconds,
    })


def approved_capture_digest(plan):
    pins = [line.strip().removeprefix(_CAPTURE_PIN)
            for line in plan["expectedOutcome"].splitlines()
            if line.strip().startswith(_CAPTURE_PIN)]
    if not pins:
        return None
    _require(len(pins) == 1 and _fingerprint(pins[0]),
             "run plan requires exactly one valid capture policy SHA-256")
    return pins[0]


def _require(condition, message):
    if not condition:
        raise ConfigurationError(f"Internal HTTPS: {message}")


def _label(value):
    return isinstance(value, str) and _LABEL.fullmatch(value) is not None


def _dns(value):
    return (
        isinstance(value, str) and len(value) <= 253
        and len(value.split(".")) >= 2 and not value.split(".")[-1].isdigit()
        and all(_label(part) for part in value.split("."))
    )


def _fields(data, required, optional=()):
    return isinstance(data, dict) and set(required) <= data.keys() <= set(required) | set(optional)


def _resource(api, kind, name, *, namespace=None, **fields):
    metadata = {"name": name}
    if namespace is not None:
        metadata["namespace"] = namespace
    return {"apiVersion": api, "kind": kind, "metadata": metadata, **fields}


def _request_duration(seconds: int) -> str:
    hours, remainder = divmod(seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    return f"{hours}h{minutes}m{seconds}s"


def _trusted_root(source, expected):
    _require(isinstance(expected, str) and _SHA256.fullmatch(expected), "invalid root DER SHA-256")
    try:
        if isinstance(source, bytes):
            raw = source
        else:
            with source.open("rb") as stream:
                raw = stream.read(65537)
        # Validate the supplied file independently of the TLS context's trust store.
        _require(
            len(raw) <= 65536 and re.fullmatch(
                rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+"
                rb"-----END CERTIFICATE-----\r?\n?", raw
            ),
            "supply one canonical public CA certificate",
        )
        ca = x509.load_pem_x509_certificate(raw)
        constraints = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        _require(constraints.ca, "supply a public CA certificate")
    except (OSError, ValueError, x509.DuplicateExtension, x509.ExtensionNotFound) as exc:
        raise ConfigurationError("Internal HTTPS: invalid public CA certificate") from exc
    _require(
        hashlib.sha256(ca.public_bytes(Encoding.DER)).hexdigest() == expected,
        "public CA certificate does not match the approved DER fingerprint",
    )
    try:
        ca.verify_directly_issued_by(ca)
        try:
            usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            pass
        else:
            _require(usage.key_cert_sign, "the approved root must allow certificate signing")
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm) as exc:
        raise ConfigurationError("Internal HTTPS: supply the approved self-signed root CA") from exc
    return raw


def render_internal_https(profile: dict, root_ca: Path | bytes) -> list[dict]:
    fields = {"directoryURL", "rootDerSHA256", "issuerName", "ingressClass", "services"}
    _require(_fields(profile, fields, {"externalAccountBinding"}), "invalid profile fields")
    directory = profile["directoryURL"]
    endpoint = _DIRECTORY.fullmatch(directory) if isinstance(directory, str) else None
    _require(
        endpoint and _dns(endpoint["host"]) and int(endpoint["port"] or 443) <= 65535,
        "supply the reviewed HTTPS step-ca ACME directory",
    )
    issuer, ingress = (profile[key] for key in ("issuerName", "ingressClass"))
    _require(
        _label(issuer) and len(issuer) <= 55 and _label(ingress),
        "invalid issuer name or ingress class",
    )
    rows = profile["services"]
    _require(isinstance(rows, list) and 1 <= len(rows) <= 100, "require 1 to 100 service entries")
    secrets, names, policies = set(), set(), []
    documents = []
    dns_names = []
    root = _trusted_root(root_ca, profile["rootDerSHA256"])
    acme = {
        "server": directory,
        "caBundle": base64.b64encode(root).decode("ascii"),
        "privateKeySecretRef": {"name": f"{issuer}-account"},
    }
    if "externalAccountBinding" in profile:
        eab = profile["externalAccountBinding"]
        _require(_fields(eab, {"keyID", "secretName", "secretKey"}), "invalid EAB reference")
        key = eab["keyID"]
        _require(
            isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", key)
            and _label(eab["secretName"])
            and isinstance(eab["secretKey"], str)
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,253}", eab["secretKey"])
            and eab["secretName"] != f"{issuer}-account",
            "EAB requires an existing Secret reference and a distinct account Secret",
        )
        acme["externalAccountBinding"] = {
            "keyID": key, "keySecretRef": {"name": eab["secretName"], "key": eab["secretKey"]}
        }
    issuer_ref = {"name": issuer, "kind": "ClusterIssuer", "group": "cert-manager.io"}
    for item in rows:
        _require(
            _fields(item, {"namespace", "certificateName", "dnsName", "tlsSecretName"},
                    {"durationSeconds", "maxLeafValiditySeconds"}),
            "invalid service entry fields",
        )
        ns, name, dns, secret = (
            item[key] for key in ("namespace", "certificateName", "dnsName", "tlsSecretName")
        )
        _require(
            all(_label(x) for x in (ns, name, secret)) and _dns(dns)
            and ns not in {"default", "kube-system", "kube-public", "kube-node-lease",
                           "cert-manager", "step-ca"},
            "supply a dedicated workload namespace and an exact DNS name",
        )
        _require(
            (ns, name) not in names and (ns, secret) not in secrets
            and dns not in dns_names and dns != endpoint["host"],
            "duplicate service identity, TLS Secret or CA endpoint name",
        )
        names.add((ns, name))
        secrets.add((ns, secret))
        dns_names.append(dns)
        policy = "cw-https-" + hashlib.sha256(f"{issuer}/{ns}/{name}".encode()).hexdigest()[:24]
        policies.append(policy)
        usages = ["digital signature", "server auth"]
        constraints = {"privateKey": {"algorithm": "ECDSA", "minSize": 256, "maxSize": 256}}
        lifetime = {}
        if "durationSeconds" in item or "maxLeafValiditySeconds" in item:
            requested = item.get("durationSeconds")
            ceiling = item.get("maxLeafValiditySeconds")
            _require(
                type(requested) is int and type(ceiling) is int
                and 3600 <= requested <= ceiling <= _MAX_DURATION_SECONDS,
                "set the requested duration and leaf validity ceiling together in whole seconds "
                "with at least 3600 seconds and a ceiling no smaller than the request",
            )
            duration = _request_duration(requested)
            constraints["maxDuration"] = duration
            lifetime["duration"] = duration
        documents.extend([
            _resource("policy.cert-manager.io/v1alpha1", "CertificateRequestPolicy", policy, spec={
                "selector": {"issuerRef": issuer_ref, "namespace": {"matchNames": [ns]}},
                "allowed": {
                    "dnsNames": {"values": [dns], "required": True},
                    "isCA": False, "usages": usages,
                },
                "constraints": constraints,
            }),
            _resource("cert-manager.io/v1", "Certificate", name, namespace=ns, spec={
                "secretName": secret, "issuerRef": issuer_ref, "dnsNames": [dns],
                "isCA": False, "usages": usages, "renewBeforePercentage": 33,
                "privateKey": {"algorithm": "ECDSA", "size": 256, "rotationPolicy": "Always"},
                **lifetime,
            }),
        ])
    acme["solvers"] = [{
        "selector": {"dnsNames": sorted(dns_names)},
        "http01": {"ingress": {"ingressClassName": ingress}},
    }]
    role = f"cw-https-{issuer}"
    rbac_api = "rbac.authorization.k8s.io/v1"
    return [
        _resource("cert-manager.io/v1", "ClusterIssuer", issuer, spec={"acme": acme}),
        _resource(rbac_api, "ClusterRole", role, rules=[{
            "apiGroups": ["policy.cert-manager.io"],
            "resources": ["certificaterequestpolicies"], "resourceNames": sorted(policies),
            "verbs": ["use"],
        }]),
        _resource(rbac_api, "ClusterRoleBinding", role,
                  roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                           "name": role},
                  subjects=[{"kind": "ServiceAccount", "name": "cert-manager",
                             "namespace": "cert-manager"}]),
        *documents,
    ]


class _Endpoint(NamedTuple):
    context: ssl.SSLContext
    address: str
    port: int
    dns_name: str
    details: dict


def _endpoint_details(profile, root_ca, dns_name, address, port, minimum_remaining_seconds, http):
    try:
        target = ipaddress.IPv4Address(address)
    except ipaddress.AddressValueError:
        raise ConfigurationError(
            "Internal HTTPS: supply the service endpoint IPv4 address"
        ) from None
    _require(
        not (
            target.is_unspecified or target.is_multicast
            or target.is_link_local or target.is_reserved
        )
        and type(port) is int and 1 <= port <= 65535,
        "invalid service endpoint address or port",
    )
    _require(
        type(minimum_remaining_seconds) is int and 1 <= minimum_remaining_seconds <= 365 * 86400,
        "minimum remaining validity must be between one second and 365 days",
    )
    documents = render_internal_https(profile, root_ca)
    reviewed_service = next(
        (doc for doc in documents if doc["kind"] == "Certificate"
         and doc["spec"]["dnsNames"] == [dns_name]),
        None,
    )
    _require(reviewed_service is not None, "the name must match a service in the reviewed profile")
    return documents[0]["spec"]["acme"]["caBundle"], {
        "profileSha256": canonical_digest(profile),
        "namespace": reviewed_service["metadata"]["namespace"],
        "certificateName": reviewed_service["metadata"]["name"],
        "dnsName": dns_name,
        "address": str(target),
        "port": port,
        "trustedRootDerSha256": profile["rootDerSHA256"],
        "minimumRemainingSeconds": minimum_remaining_seconds,
        **({"httpCheck": http} if http is not None else {}),
    }


def _endpoint(profile, root_ca, dns_name, address, port, minimum_remaining_seconds, http=None):
    root_snapshot, details = _endpoint_details(
        profile, root_ca, dns_name, address, port, minimum_remaining_seconds, http,
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.hostname_checks_common_name = False
    tls.load_verify_locations(cadata=base64.b64decode(root_snapshot).decode("ascii"))
    trusted_fingerprints = {
        hashlib.sha256(certificate).hexdigest()
        for certificate in tls.get_ca_certs(binary_form=True)
    }
    _require(
        tls.cert_store_stats()["x509"] == 1
        and trusted_fingerprints == {profile["rootDerSHA256"]},
        "TLS context must trust only the approved root CA",
    )
    return _Endpoint(tls, details["address"], port, dns_name, details)


def http_sample_policy(path, status, body_sha256, timeout_ms):
    values = path, status, body_sha256, timeout_ms
    if all(value is None for value in values):
        return None
    _require(
        isinstance(path, str) and len(path) <= 512
        and re.fullmatch(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*", path) is not None
        and not {".", ".."}.intersection(path.split("/"))
        and type(status) is int and 200 <= status <= 299
        and _fingerprint(body_sha256)
        and type(timeout_ms) is int and 1 <= timeout_ms <= 8000,
        "HTTP sampling requires a local path, 2xx status, body SHA-256, and 1–8000 ms timeout",
    )
    return {"path": path, "status": status, "bodySha256": body_sha256, "timeoutMs": timeout_ms}


def _http_observation(connection, dns_name, port, policy, run_deadline):
    start = time.monotonic()
    deadline = start + policy["timeoutMs"] / 1000
    if run_deadline is not None:
        deadline = min(deadline, run_deadline)
    host = dns_name if port == 443 else f"{dns_name}:{port}"
    request = (
        f"GET {policy['path']} HTTP/1.1\r\nHost: {host}\r\n"
        "Connection: close\r\nCache-Control: no-cache\r\nAccept-Encoding: identity\r\n\r\n"
    ).encode("ascii")
    status = None
    body_digest = None
    try:
        connection.settimeout(time_left(deadline))
        connection.sendall(request)
        wire = BoundedHttpInput(connection, deadline, _HTTP_WIRE_LIMIT)
        with http.client.HTTPResponse(wire, method="GET") as res:
            res.begin()
            status = res.status
            if status == policy["status"]:
                transfer = res.headers.get_all("Transfer-Encoding", [])
                lengths = res.headers.get_all("Content-Length", [])
                encodings = res.headers.get_all("Content-Encoding", [])
                no_body_status = status in (204, 205)
                if (
                    res.version not in (10, 11)
                    or encodings not in ([], ["identity"])
                    or (transfer and (not res.chunked or len(transfer) != 1 or lengths))
                    or len(lengths) > 1
                    or (no_body_status and (transfer or lengths not in ([], ["0"])))
                    or (not res.chunked and (
                        res.length is None or not 0 <= res.length <= _HTTP_BODY_LIMIT
                        or (lengths and not re.fullmatch("[0-9]+", lengths[0]))
                    ))
                ):
                    raise http.client.HTTPException
                expected_length = res.length
                body = res.read(_HTTP_BODY_LIMIT + 1)
                if len(body) > _HTTP_BODY_LIMIT or (
                    expected_length is not None and len(body) != expected_length
                ):
                    raise http.client.HTTPException
                body_digest = hashlib.sha256(body).hexdigest()
    except (OSError, ValueError, http.client.HTTPException):
        pass
    duration_ms = round((time.monotonic() - start) * 1000, 3)
    return {"status": status, "bodySha256": body_digest, "durationMs": duration_ms}


def _http_passed(observation, policy):
    return (
        observation["status"] == policy["status"]
        and observation["bodySha256"] == policy["bodySha256"]
        and observation["durationMs"] <= policy["timeoutMs"]
    )


def _observe(endpoint, run_deadline=None):
    tls, address, port, dns_name, details = endpoint
    deadline = time.monotonic() + 8
    if run_deadline is not None:
        deadline = min(deadline, run_deadline)
    try:
        with socket.create_connection((address, port), timeout=time_left(deadline)) as transport:
            transport.settimeout(time_left(deadline))
            with tls.wrap_socket(transport, server_hostname=dns_name) as connection:
                certificate = connection.getpeercert()
                leaf_der = connection.getpeercert(binary_form=True)
                leaf_sha256 = hashlib.sha256(leaf_der).hexdigest()
                protocol = connection.version()
                verified_chain = getattr(connection, "get_verified_chain", lambda: None)()
                now = datetime.now(UTC)
                _require(("DNS", dns_name) in certificate.get("subjectAltName", ()),
                         "the served leaf lacks the exact approved DNS SAN")
                if "httpCheck" in details:
                    http = _http_observation(
                        connection, dns_name, port, details["httpCheck"], run_deadline
                    )
        before, after = (
            datetime.fromtimestamp(ssl.cert_time_to_seconds(certificate[field]), UTC)
            for field in ("notBefore", "notAfter")
        )
    except ssl.SSLCertVerificationError:
        raise ConfigurationError(
            "Internal HTTPS: TLS chain, identity or validity verification failed"
        ) from None
    except (OSError, ValueError, KeyError, TypeError):
        raise ConfigurationError(
            "Internal HTTPS: could not obtain a verified TLS observation"
        ) from None

    try:
        subject_key = x509.load_der_x509_certificate(leaf_der).public_key()
        public_key_der = subject_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except (ValueError, UnsupportedAlgorithm):
        raise ConfigurationError("Internal HTTPS: could not read the served public key") from None
    public_key_sha256 = hashlib.sha256(public_key_der).hexdigest()
    remaining = int((after - now).total_seconds())
    _require(
        remaining >= details["minimumRemainingSeconds"],
        "the served leaf is below the validity margin",
    )
    return {
        "schema": "certweaver.internal-https-observation.v1",
        "observedAt": now.isoformat(),
        **details,
        "tlsVersion": protocol,
        "leafDerSha256": leaf_sha256,
        "publicKeySpkiSha256": public_key_sha256,
        "verifiedChainDerSha256": (
            [hashlib.sha256(der).hexdigest() for der in verified_chain]
            if verified_chain is not None else None
        ),
        "serial": certificate["serialNumber"],
        "notBefore": before.isoformat(),
        "notAfter": after.isoformat(),
        "remainingSeconds": remaining,
        **({"http": http} if "httpCheck" in details else {}),
    }


def _fingerprint(value):
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def probe_internal_https(
    profile: dict,
    root_ca: Path,
    *,
    dns_name: str,
    address: str,
    port: int,
    expected_leaf_sha256: str,
    minimum_remaining_seconds: int,
    previous_key_sha256: str | None = None,
) -> dict:
    """Open one authenticated TLS connection and compare the actual leaf to issuance evidence."""
    _require(_fingerprint(expected_leaf_sha256), "supply the expected issued leaf DER SHA-256")
    _require(previous_key_sha256 is None or _fingerprint(previous_key_sha256),
             "supply the previous served key's SPKI DER SHA-256")
    endpoint = _endpoint(profile, root_ca, dns_name, address, port, minimum_remaining_seconds)
    observation = _observe(endpoint)
    _require(observation["leafDerSha256"] == expected_leaf_sha256,
             "the served leaf differs from the expected issuance")
    _require(
        previous_key_sha256 is None or observation["publicKeySpkiSha256"] != previous_key_sha256,
        "the served certificate still uses the previous public key",
    )
    return {**observation, "previousPublicKeySpkiSha256": previous_key_sha256}


def _validate_schedule(samples, interval_seconds):
    _require(type(samples) is int and 3 <= samples <= 1800, "require 3 to 1800 samples")
    _require(
        type(interval_seconds) is int and 1 <= interval_seconds <= 300
        and (samples - 1) * interval_seconds <= 14400,
        "require an interval of 1 to 300 seconds and a window of at most four hours",
    )


def watch_internal_https(
    profile, root_ca, *, dns_name, address, port, minimum_remaining_seconds,
    samples, interval_seconds, http=None, run=None, baseline_leaf_sha256=None,
):
    """Yield every TLS sample from one reviewed relying-party path, including failures."""
    _validate_schedule(samples, interval_seconds)
    endpoint = _endpoint(profile, root_ca, dns_name, address, port, minimum_remaining_seconds, http)
    start = time.monotonic()
    next_sample = start
    run_deadline = None
    if run is not None:
        opened, closes = (_time(run[k]) for k in ("windowStart", "windowEnd"))
        now = datetime.now(UTC)
        available = (closes - now).total_seconds()
        _require(opened <= now and available > (samples - 1) * interval_seconds,
                 "sampling schedule does not fit the approved run window")
        run_deadline = start + available
    for index in range(samples):
        if index:
            wake = next_sample if run_deadline is None else min(next_sample, run_deadline)
            time.sleep(max(0, wake - time.monotonic()))
        attempt = time.monotonic()
        next_sample = attempt + interval_seconds
        started = datetime.now(UTC)
        if run is not None:
            _require(opened <= started < closes and attempt < run_deadline,
                     "approved run window closed during capture")
        record = {
            "schema": _SAMPLE_SCHEMA,
            "sequence": index + 1,
            "plannedSamples": samples,
            "intervalSeconds": interval_seconds,
            "startedAt": started.isoformat(),
            "startElapsedMs": int((attempt - start) * 1000),
            "endpoint": endpoint.details,
            **({"run": run} if run is not None else {}),
        }
        try:
            observation = _observe(endpoint, run_deadline)
        except ConfigurationError as exc:
            result = {"status": "FAILED", "error": str(exc)}
        else:
            result = {"status": "TLS_VERIFIED", "observation": observation}
            if http is not None:
                result["httpPassed"] = _http_passed(observation["http"], http)
        finished = datetime.now(UTC)
        yield {
            **record, **result, "finishedAt": finished.isoformat(),
            "endElapsedMs": int((time.monotonic() - start) * 1000),
        }
        if run is not None:
            _require(finished <= closes, "approved run window closed during capture")
            if index == 0 and baseline_leaf_sha256 is not None:
                _require(
                    "observation" in result
                    and result["observation"]["leafDerSha256"] == baseline_leaf_sha256,
                    "first sample did not present the approved baseline certificate",
                )


def _read_observation_bytes(path, limit, label):
    try:
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
    except OSError:
        raise ConfigurationError(f"Internal HTTPS: cannot read {label}") from None
    _require(0 < len(raw) <= limit, f"{label} is empty or exceeds the size limit")
    return raw


def _continuity_records(raw):
    """Parse a bounded, unique-key JSON Lines log without changing its bytes."""
    try:
        lines = raw.splitlines()
        _require(3 <= len(lines) <= 1800, "continuity log has an invalid sample count")
        return [json.loads(line, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
                for line in lines]
    except (ValueError, RecursionError):
        raise ConfigurationError("Internal HTTPS: invalid continuity log") from None


def _load_cutover_evidence(path, expected_sha256):
    raw = _read_observation_bytes(path, _EVIDENCE_LIMIT, "cutover evidence")
    digest = hashlib.sha256(raw).hexdigest()
    _require(digest == expected_sha256, "cutover evidence SHA-256 does not match")
    artifact = _read_cutover_envelope(raw)
    _require(artifact is not None, "invalid cutover evidence fields")
    report, samples = _unpack_cutover_evidence(artifact)
    try:
        report_digest = canonical_digest(report)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ConfigurationError("Internal HTTPS: malformed cutover evidence report") from None
    return digest, samples, report_digest


def _read_cutover_envelope(raw):
    stripped = raw.lstrip()
    if not stripped.startswith((b"{", b"\xef\xbb\xbf")):
        return None
    try:
        artifact = json.loads(
            raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        _require(_EVIDENCE_SCHEMA.encode("ascii") not in raw, "malformed cutover evidence")
        return None
    if not isinstance(artifact, dict) or artifact.get("schema") != _EVIDENCE_SCHEMA:
        return None
    _require(len(raw) <= _EVIDENCE_LIMIT, "cutover evidence exceeds the size limit")
    return artifact


def _unpack_cutover_evidence(artifact):
    _require(_fields(artifact, {"schema", "report", "samplesBase64"})
             and isinstance(artifact["report"], dict), "invalid cutover evidence fields")
    try:
        samples = base64.b64decode(artifact["samplesBase64"], validate=True)
    except (ValueError, TypeError):
        raise ConfigurationError("Internal HTTPS: malformed cutover evidence") from None
    _require(0 < len(samples) <= _LOG_LIMIT, "embedded continuity log exceeds the size limit")
    return artifact["report"], samples


def cutover_evidence_run(raw, runs, *, require_trust_binding=False, objectives=None):
    """Extract and verify the embedded run binding without accepting the result as live proof."""
    artifact = _read_cutover_envelope(raw)
    if artifact is None:
        return None
    report, samples = _unpack_cutover_evidence(artifact)
    run = report.get("run")
    _require(
        _fields(run, {"runId", "subjectBindingSha256", "authorizationSha256",
                      "windowStart", "windowEnd"})
        and isinstance(run["runId"], str)
        and _fingerprint(run["subjectBindingSha256"]) and _fingerprint(run["authorizationSha256"])
        and run["runId"] in runs,
        "invalid cutover evidence run binding",
    )
    approval = approved_capture_digest(runs[run["runId"]])
    endpoint = report["endpoint"]
    _require(
        _fingerprint(approval) and isinstance(endpoint, dict)
        and type(endpoint.get("minimumRemainingSeconds")) is int
        and 1 <= endpoint["minimumRemainingSeconds"] <= 365 * 86400,
        "cutover evidence lacks an approved capture policy",
    )
    if "httpCheck" in endpoint:
        policy = endpoint["httpCheck"]
        _require(_fields(policy, {"path", "status", "bodySha256", "timeoutMs"})
                 and policy == http_sample_policy(
                     policy["path"], policy["status"], policy["bodySha256"], policy["timeoutMs"],
                 ), "invalid cutover HTTP policy")
    if objectives is not None:
        verify_cutover_objectives(
            endpoint, report["approvedMaximumGapSeconds"], objectives,
            runs[run["runId"]]["procedureRef"],
        )
    replayed = _review_samples(
        samples, endpoint, report["baselineLeafDerSha256"], report["replacementLeafDerSha256"],
        report["approvedMaximumGapSeconds"], run, approval,
        require_trust_binding=require_trust_binding,
    )
    _require(canonical_digest(report) == canonical_digest(replayed),
             "cutover evidence report differs from replay")
    return {
        "run": run, "startedAt": report["startedAt"], "finishedAt": report["finishedAt"],
        "passed": not replayed["failures"],
    }


def _save_cutover_evidence(path, samples, report):
    encoded = (json.dumps({
        "schema": _EVIDENCE_SCHEMA,
        "samplesBase64": base64.b64encode(samples).decode("ascii"),
        "report": report,
    }, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    _require(len(encoded) <= _EVIDENCE_LIMIT, "cutover evidence exceeds the size limit")
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        raise ConfigurationError("Internal HTTPS: cannot write a new evidence file") from None
    return hashlib.sha256(encoded).hexdigest()


def _sample_times(record, index, count, endpoint, previous, run):
    """Require one complete, consistent sampling window without clock regressions."""
    observation_field = "observation" if record.get("status") == "TLS_VERIFIED" else "error"
    required = {
        "schema", "sequence", "plannedSamples", "intervalSeconds", "startedAt", "finishedAt",
        "startElapsedMs", "endElapsedMs", "endpoint", "status", observation_field,
    }
    if run is not None:
        required.add("run")
    if "httpCheck" in endpoint and observation_field == "observation":
        required.add("httpPassed")
    _require(_fields(record, required), "continuity record has invalid fields")
    interval = record["intervalSeconds"]
    start, end = (record[key] for key in ("startElapsedMs", "endElapsedMs"))
    started, finished = (_time(record[key]) for key in ("startedAt", "finishedAt"))
    _require(
        record["schema"] == _SAMPLE_SCHEMA
        and type(record["plannedSamples"]) is int and record["plannedSamples"] == count
        and type(record["sequence"]) is int and record["sequence"] == index
        and record["endpoint"] == endpoint and record.get("run") == run
        and type(interval) is int and 1 <= interval <= 300 and (count - 1) * interval <= 14400
        and type(start) is int and type(end) is int and 0 <= start <= end
        and started <= finished,
        "inconsistent continuity sample sequence, endpoint, schedule, or time",
    )
    if previous is not None:
        _require(
            previous["intervalSeconds"] == interval and previous["endElapsedMs"] <= start
            and _time(previous["finishedAt"]) <= started,
            "inconsistent continuity cadence or regressing observation time",
        )
    return started, finished


def _sample_identity(record, endpoint, started, finished):
    if record["status"] == "FAILED":
        _require(
            isinstance(record["error"], str) and record["error"].startswith("Internal HTTPS:")
            and 0 < len(record["error"]) <= 160,
            "continuity log has an invalid failure record",
        )
        return None
    observation = record.get("observation")
    observed = _time(observation["observedAt"]) if isinstance(observation, dict) else None
    _require(
        record["status"] == "TLS_VERIFIED" and isinstance(observation, dict)
        and observation.get("schema") == "certweaver.internal-https-observation.v1"
        and all(observation.get(field) == value for field, value in endpoint.items())
        and started <= observed <= finished
        and _fingerprint(observation.get("leafDerSha256"))
        and _fingerprint(observation.get("publicKeySpkiSha256"))
        and observation.get("tlsVersion") in ("TLSv1.2", "TLSv1.3")
        and type(observation.get("serial")) is str
        and re.fullmatch(r"[0-9A-F]{1,40}", observation["serial"])
        and type(observation.get("remainingSeconds")) is int
        and _time(observation["notBefore"]) <= observed
        and observation["remainingSeconds"]
        == int((_time(observation["notAfter"]) - observed).total_seconds())
        and observation["remainingSeconds"] >= endpoint["minimumRemainingSeconds"],
        "continuity log has an invalid TLS observation",
    )
    chain = observation.get("verifiedChainDerSha256")
    if chain is not None:
        _require(
            isinstance(chain, list) and 2 <= len(chain) <= 32
            and all(_fingerprint(fingerprint) for fingerprint in chain)
            and len(set(chain)) == len(chain)
            and chain[0] == observation["leafDerSha256"]
            and chain[-1] == endpoint.get("trustedRootDerSha256"),
            "continuity log has an invalid verified certificate chain",
        )
    return observation["leafDerSha256"], observation["publicKeySpkiSha256"], observation["serial"]


def _review_sample_response(record, policy):
    observation = record["observation"].get("http")
    _require(_fields(observation, {"status", "bodySha256", "durationMs"}),
             "continuity log is missing the reviewed HTTP check")
    status, digest, duration = (observation[key] for key in ("status", "bodySha256", "durationMs"))
    _require(
        (status is None or type(status) is int and 100 <= status <= 599)
        and (digest is None or _fingerprint(digest))
        and type(duration) in (int, float) and math.isfinite(duration) and 0 <= duration <= 9000
        and duration <= record["endElapsedMs"] - record["startElapsedMs"] + 1
        and type(record.get("httpPassed")) is bool
        and record["httpPassed"] == _http_passed(observation, policy),
        "continuity log has an invalid HTTP observation",
    )
    return record["httpPassed"]


def verify_internal_https_continuity(
    profile, root_ca, records_path, *, dns_name, address, port, minimum_remaining_seconds,
    baseline_leaf_sha256, replacement_leaf_sha256, max_gap_seconds, http=None, run=None,
    approved_capture_digest=None, evidence_input=None, evidence_output=None,
    expected_evidence_sha256=None,
):
    """Check a captured cutover against the two independent issuance fingerprints."""
    _require(
        _fingerprint(baseline_leaf_sha256) and _fingerprint(replacement_leaf_sha256)
        and baseline_leaf_sha256 != replacement_leaf_sha256,
        "supply the distinct reviewed baseline and replacement leaf DER fingerprints",
    )
    _require(type(max_gap_seconds) is int and 1 <= max_gap_seconds <= 300,
             "require a maximum sampling gap of 1 to 300 seconds")
    _, endpoint = _endpoint_details(
        profile, root_ca, dns_name, address, port, minimum_remaining_seconds, http,
    )
    _require(
        (records_path is None) != (evidence_input is None)
        and not (evidence_input is not None and evidence_output is not None),
        "supply either raw records or cutover evidence",
    )
    if evidence_input is not None or evidence_output is not None:
        _require(run is not None, "cutover evidence requires the exact run plan")
    _require(
        _fingerprint(expected_evidence_sha256) if evidence_input is not None
        else expected_evidence_sha256 is None,
        "supply the controlled evidence SHA-256 when replaying cutover evidence",
    )
    if evidence_input is not None:
        evidence_digest, samples, stored_report_digest = _load_cutover_evidence(
            evidence_input, expected_evidence_sha256,
        )
    else:
        samples = _read_observation_bytes(records_path, _LOG_LIMIT, "continuity log")
    report = _review_samples(
        samples, endpoint, baseline_leaf_sha256, replacement_leaf_sha256,
        max_gap_seconds, run, approved_capture_digest,
    )
    if evidence_input is not None:
        _require(
            stored_report_digest == canonical_digest(report),
            "cutover evidence report does not match the replayed samples and inputs",
        )
        report["evidenceSha256"] = evidence_digest
    if evidence_output is not None:
        report["evidenceSha256"] = _save_cutover_evidence(evidence_output, samples, report)
    return report


def _review_samples(samples, endpoint, baseline_leaf_sha256, replacement_leaf_sha256,
                    max_gap_seconds, run, approved_capture_digest, *, require_trust_binding=False):
    _require(_fingerprint(baseline_leaf_sha256) and _fingerprint(replacement_leaf_sha256)
             and baseline_leaf_sha256 != replacement_leaf_sha256, "invalid issuance fingerprints")
    _require(type(max_gap_seconds) is int and 1 <= max_gap_seconds <= 300, "invalid sampling gap")
    records = _continuity_records(samples)
    http = endpoint.get("httpCheck")
    digest = hashlib.sha256(samples).hexdigest()
    identities = []
    http_failures = []
    http_durations = []
    gaps = []
    wall_gaps = []
    previous = None
    outside_window = []
    if run is not None:
        opened, closes = (_time(run[k]) for k in ("windowStart", "windowEnd"))
    for index, record in enumerate(records, start=1):
        _require(isinstance(record, dict), "continuity sample must be a JSON object")
        try:
            started, finished = _sample_times(record, index, len(records), endpoint, previous, run)
            if run is not None and not (opened <= started < closes and finished <= closes):
                outside_window.append(index)
            identity = _sample_identity(record, endpoint, started, finished)
            identities.append(identity)
            if http is not None and identity is not None:
                if not _review_sample_response(record, http):
                    http_failures.append(index)
                http_durations.append(record["observation"]["http"]["durationMs"])
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
            raise ConfigurationError("Internal HTTPS: malformed continuity sample") from None
        if previous is not None:
            gaps.extend(
                record[field] - previous[field] for field in ("startElapsedMs", "endElapsedMs")
            )
            wall_gaps.extend((
                started - _time(previous["startedAt"]),
                finished - _time(previous["finishedAt"]),
            ))
        else:
            gaps.append(record["startElapsedMs"])
        gaps.append(record["endElapsedMs"] - record["startElapsedMs"])
        wall_gaps.append(finished - started)
        previous = record

    baseline, replacement = (identities[0], identities[-1])
    failures = []
    if run is not None:
        interval = records[0]["intervalSeconds"]
        if max_gap_seconds < interval:
            failures.append("CAPTURE_NOT_BOUND_TO_RUN_PLAN")
        else:
            policy_inputs = (
                endpoint, len(records), interval, baseline_leaf_sha256, max_gap_seconds,
            )
            if (
                _capture_digest(*policy_inputs) != approved_capture_digest
                and (require_trust_binding
                     or _capture_digest(*policy_inputs, legacy=True) != approved_capture_digest)
            ):
                failures.append("CAPTURE_NOT_BOUND_TO_RUN_PLAN")
    if any(identity is None for identity in identities):
        failures.append("FAILED_TLS_SAMPLES")
    if http_failures:
        failures.append("FAILED_HTTP_SAMPLES")
    if outside_window:
        failures.append("SAMPLES_OUTSIDE_RUN_WINDOW")
    # Preserve the reported elapsed-clock metric in retained v1 review artifacts.
    maximum_elapsed_ms = max(gaps)
    if (maximum_elapsed_ms > max_gap_seconds * 1000
            or max(wall_gaps) > timedelta(seconds=max_gap_seconds)):
        failures.append("SAMPLING_GAP_EXCEEDED")
    stable_replacement = (
        baseline is not None and baseline[0] == baseline_leaf_sha256
        and replacement is not None and replacement[0] == replacement_leaf_sha256
        and identities[-2] == replacement
    )
    if not stable_replacement:
        failures.append("BASELINE_OR_STABLE_REPLACEMENT_MISSING")
    else:
        # The second sample in the final replacement-only sequence confirms adoption.
        last_other = next(i for i in reversed(range(len(identities)))
                          if identities[i] != replacement)
        confirmed_at = _time(records[last_other + 2]["observation"]["observedAt"])
        baseline_expiry = _time(records[0]["observation"]["notAfter"])
        safety_margin = timedelta(seconds=endpoint["minimumRemainingSeconds"])
        if baseline_expiry - confirmed_at < safety_margin:
            failures.append("REPLACEMENT_AFTER_BASELINE_SAFETY_MARGIN")
    if any(identity is not None and identity not in (baseline, replacement)
           for identity in identities):
        failures.append("UNEXPECTED_CERTIFICATE_IDENTITY")
    if baseline is not None and replacement is not None and (
        baseline[1] == replacement[1] or baseline[2] == replacement[2]
    ):
        failures.append("KEY_OR_SERIAL_DID_NOT_ROTATE")
    baseline_observation = records[0].get("observation")
    first_replacement = next(
        (i for i, item in enumerate(identities) if item and item[0] == replacement_leaf_sha256),
        None,
    )
    last_baseline = next(
        (i for i in reversed(range(len(identities)))
         if identities[i] and identities[i][0] == baseline_leaf_sha256),
        None,
    )
    first_replacement_observation = (
        records[first_replacement]["observation"] if first_replacement is not None else None
    )
    details = ("observedAt", "leafDerSha256", "publicKeySpkiSha256", "serial", "notAfter")
    return {
        "schema": "certweaver.internal-https-continuity-review.v1",
        "status": "SAMPLED_CONTINUITY_VERIFIED" if not failures else "FAILED",
        "logSha256": digest,
        "endpoint": endpoint,
        "startedAt": records[0]["startedAt"],
        "finishedAt": records[-1]["finishedAt"],
        "sampleCount": len(records),
        "elapsedMs": records[-1]["endElapsedMs"],
        "failedSampleSequences": [i for i, item in enumerate(identities, start=1) if item is None],
        "firstReplacementSequence": (
            first_replacement + 1 if first_replacement is not None else None
        ),
        "lastBaselineSequence": last_baseline + 1 if last_baseline is not None else None,
        "initialObservation": (
            {key: baseline_observation[key] for key in details}
            if baseline_observation is not None else None
        ),
        "firstReplacementObservation": (
            {key: first_replacement_observation[key] for key in details}
            if first_replacement_observation is not None else None
        ),
        "observedMaximumGapMs": maximum_elapsed_ms,
        "approvedMaximumGapSeconds": max_gap_seconds,
        "baselineLeafDerSha256": baseline_leaf_sha256,
        "replacementLeafDerSha256": replacement_leaf_sha256,
        "approvedCaptureSha256": approved_capture_digest if run is not None else None,
        "failures": failures,
        **({"run": run, "outOfWindowSampleSequences": outside_window} if run is not None else {}),
        **({"httpFailedSampleSequences": http_failures,
            "httpMaximumObservedDurationMs": max(http_durations, default=None)}
           if http is not None else {}),
    }
