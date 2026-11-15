"""Replay cert-manager negative issuance observations without connecting to a cluster."""

from __future__ import annotations

import base64
import re
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from .enterprise import _time, canonical_digest
from .errors import ConfigurationError
from .internal_https import _fields, _fingerprint, _label
from .internal_issuance import _CSR_PEM, _id, _json_record

_CASE_SCHEMA = "certweaver.internal-https-denial-case.v1"
_SNAPSHOT_SCHEMA = "certweaver.internal-https-denial-snapshots.v1"
_LABEL = "certweaver.io/denial-case"
_VARIANTS = {
    "unauthorized-identity", "wrong-issuer", "cross-tenant-name", "forbidden-name",
    "forbidden-usage", "excessive-duration", "unauthorized-ca-signing",
}
_SPEC_FIELDS = ("request", "issuerRef", "isCA", "duration", "usages")
_CASE_FIELDS = {
    "schema", "variant", "labelValue", "namespace", "requestName", "requester",
    "requestSpecSha256", "outcome", "windowOpensAt", "windowClosesAt", "observeThrough",
    "maxGapSeconds", "subjectSha256", "runId",
}


def _require(condition, message):
    if not condition:
        raise ConfigurationError(f"Internal HTTPS denial review: {message}")


def _review_case(case, now):
    _require(
        _fields(case, _CASE_FIELDS, {"denialReason"})
        and case["schema"] == _CASE_SCHEMA and case["variant"] in _VARIANTS
        and _label(case["labelValue"]) and _label(case["namespace"])
        and _label(case["requestName"]) and isinstance(case["requester"], str)
        and 0 < len(case["requester"].strip()) <= 256
        and _fingerprint(case["requestSpecSha256"]) and _fingerprint(case["subjectSha256"])
        and _id(case["runId"])
        and type(case["maxGapSeconds"]) is int and case["maxGapSeconds"] > 0,
        "invalid reviewed case fields",
    )
    reason = case.get("denialReason")
    _require(
        (case["outcome"] == "DENIED" and isinstance(reason, str) and 0 < len(reason.strip()) <= 128)
        or (case["outcome"] == "UNAPPROVED" and "denialReason" not in case),
        "reviewed outcome must specify a denial reason or require no approval decision",
    )
    opens, closes, through = (_time(case[key]) for key in (
        "windowOpensAt", "windowClosesAt", "observeThrough",
    ))
    _require(
        opens < through <= closes and through <= now, "invalid or incomplete observation window",
    )
    return opens, closes, through


def _snapshot_items(snapshot, case):
    api = snapshot["certificateRequests"]
    _require(
        api["apiVersion"] == "cert-manager.io/v1" and api["kind"] == "CertificateRequestList"
        and isinstance(api["metadata"]["resourceVersion"], str)
        and api["metadata"]["resourceVersion"] and not api["metadata"].get("continue")
        and isinstance(api["items"], list) and len(api["items"]) <= 1,
        "expected a complete API list for one case without a retry or replacement",
    )
    for item in api["items"]:
        metadata = item["metadata"]
        _require(
            item.get("apiVersion", api["apiVersion"]) == "cert-manager.io/v1"
            and item.get("kind", "CertificateRequest") == "CertificateRequest"
            and metadata["namespace"] == case["namespace"]
            and metadata["name"] == case["requestName"] and _id(metadata["uid"])
            and metadata["labels"].get(_LABEL) == case["labelValue"]
            and not metadata.get("deletionTimestamp"),
            "snapshot contains a different or deleted CertificateRequest",
        )
    return api["items"]


def _review_request(item, case):
    spec = item["spec"]
    _require(
        spec["username"] == case["requester"]
        and canonical_digest({key: spec.get(key) for key in _SPEC_FIELDS})
        == case["requestSpecSha256"],
        "requester or request spec differs from the reviewed case",
    )
    csr = base64.b64decode(spec["request"], validate=True)
    _require(re.fullmatch(_CSR_PEM, csr), "request must contain one public PEM CSR")
    _require(x509.load_pem_x509_csr(csr).is_signature_valid, "CSR signature is invalid")


def _denial(item, case, created, observed):
    status = item.get("status", {})
    records = status.get("conditions", [])
    conditions = {row["type"]: row for row in records}
    _require(
        len(conditions) == len(records) and "Approved" not in conditions
        and not status.get("certificate") and not status.get("ca"),
        "an approval, issued bytes or ambiguous conditions were observed",
    )
    denied = conditions.get("Denied")
    ready = conditions.get("Ready")
    _require(
        "InvalidRequest" not in conditions
        and (ready is None or (
            ready.get("status") == "False"
            and ready.get("reason") in ({"Pending", "Failed", "Denied"} if denied else {"Pending"})
        ))
        and (denied is not None or not status.get("failureTime")),
        "snapshot reports issuance, an invalid request or an unexplained failure",
    )
    if denied is None:
        return None
    moment = _time(denied["lastTransitionTime"])
    _require(
        case["outcome"] == "DENIED" and denied["status"] == "True"
        and denied["reason"] == case["denialReason"] and created <= moment <= observed,
        "denial outcome, reason or time differs from the reviewed case",
    )
    return moment


def review_internal_denial(
    case_path: Path, expected_sha256: str, snapshots_path: Path, *, now: datetime | None = None,
) -> dict:
    case, case_hash = _json_record(case_path, 32 * 1024, "reviewed negative-issuance case")
    _require(case_hash == expected_sha256, "case bytes differ from the approved SHA-256")
    evidence, snapshots_hash = _json_record(
        snapshots_path, 8 * 1024 * 1024, "negative-issuance snapshots",
    )
    try:
        now = now or datetime.now(UTC)
        opens, closes, through = _review_case(case, now)
        samples = evidence["snapshots"]
        _require(
            evidence["schema"] == _SNAPSHOT_SCHEMA and evidence["caseSha256"] == case_hash
            and isinstance(samples, list) and 3 <= len(samples) <= 1000,
            "expected a baseline and at least two snapshots bound to the reviewed case",
        )
        baseline = _time(samples[0]["observedAt"])
        _require(opens <= baseline < through and not _snapshot_items(samples[0], case),
                 "the first snapshot must establish an empty in-window baseline")
        last = baseline
        max_gap = 0.0
        identity = None
        denial = None
        for snapshot in samples[1:]:
            observed = _time(snapshot["observedAt"])
            interval = (observed - last).total_seconds()
            _require(0 < interval <= case["maxGapSeconds"] and observed <= min(now, closes),
                     "snapshot times exceed the approved window or maximum gap")
            found = _snapshot_items(snapshot, case)
            _require(len(found) == 1, "the tracked request is absent after the baseline")
            item = found[0]
            created = _time(item["metadata"]["creationTimestamp"])
            current = (item["metadata"]["uid"], created, canonical_digest(item["spec"]))
            if identity is None:
                _review_request(item, case)
                _require(baseline.replace(microsecond=0) <= created <= observed,
                         "request creation is outside the trace")
                identity = current
            else:
                _require(identity == current, "a retry or request identity change was observed")
            transition = _denial(item, case, created, observed)
            _require(
                denial is None or transition == denial,
                "the observed denial changed or disappeared",
            )
            denial = transition
            last = observed
            max_gap = max(max_gap, interval)
        _require(last >= through and (case["outcome"] != "DENIED" or denial is not None),
                 "the trace lacks the required final observation or denial")
        return {
            "schema": "certweaver.internal-https-denial-review.v1",
            "status": "NEGATIVE_REQUEST_OBSERVATIONS_REPLAYED",
            "caseSha256": case_hash,
            "snapshotsSha256": snapshots_hash,
            "subjectSha256": case["subjectSha256"],
            "runId": case["runId"],
            "variant": case["variant"],
            "namespace": case["namespace"],
            "requestName": case["requestName"],
            "requestUid": identity[0],
            "outcome": case["outcome"],
            "deniedAt": denial.isoformat() if denial else None,
            "baselineAt": baseline.isoformat(),
            "observedThrough": last.isoformat(),
            "observedMaximumGapSeconds": max_gap,
            "snapshotCount": len(samples),
        }
    except (
        AttributeError, KeyError, OverflowError, RecursionError, TypeError, ValueError,
        UnsupportedAlgorithm,
    ):
        raise ConfigurationError(
            "Internal HTTPS denial review: malformed case or snapshot"
        ) from None
