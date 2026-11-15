"""Check read-only assurance wire behavior with reviewer-seeded test records."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

from .assurance import (
    _RECORD_LIMIT,
    _SHA256,
    HttpsAssuranceBackend,
    _json,
    _reference,
    _trusted_file,
)
from .enterprise import ACTOR_REF
from .errors import ConfigurationError

_SCHEMA = "certweaver.assurance-probe.v1"
_DENIALS = ("revoked", "expired", "unknown")


def _digest(value):
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _evidence_input(record):
    return (
        isinstance(record, dict) and set(record) == {"location", "sha256"}
        and _reference(record["location"], 2048) and _digest(record["sha256"])
    )


def _parse_plan(raw):
    try:
        if len(raw) > _RECORD_LIMIT:
            raise ValueError
        plan = _json(raw)
        if set(plan) != {
            "schema", "approval", "alternatePurpose", "deniedApprovalRefs",
            "evidence", "restrictedEvidence",
        } or plan["schema"] != _SCHEMA:
            raise ValueError
        approval = plan["approval"]
        if (
            not isinstance(approval, dict)
            or set(approval) != {"reference", "purpose", "payloadSha256", "expectedActorRef"}
            or not _reference(approval["reference"], 2048)
            or not _reference(approval["purpose"], 256)
            or not _digest(approval["payloadSha256"])
            or not isinstance(approval["expectedActorRef"], str)
            or not ACTOR_REF.fullmatch(approval["expectedActorRef"])
            or not _reference(plan["alternatePurpose"], 256)
            or plan["alternatePurpose"] == approval["purpose"]
        ):
            raise ValueError
        denials = plan["deniedApprovalRefs"]
        if (
            not isinstance(denials, dict) or set(denials) != set(_DENIALS)
            or not all(_reference(ref, 2048) for ref in denials.values())
            or len({approval["reference"], *denials.values()}) != 4
            or not _evidence_input(plan["evidence"])
            or not _evidence_input(plan["restrictedEvidence"])
            or plan["evidence"]["location"] == plan["restrictedEvidence"]["location"]
        ):
            raise ValueError
        return plan
    except (ValueError, RecursionError):
        raise ConfigurationError("Invalid assurance probe plan") from None


def _different_digest(value):
    return ("1" if value[0] == "0" else "0") + value[1:]


def run_probe(backend: HttpsAssuranceBackend, raw_plan: bytes) -> dict:
    """Report sampled behavior without exposing records or granting credit."""
    plan = _parse_plan(raw_plan)
    started = datetime.now(UTC)
    checks = {}
    approval = dict(plan["approval"])
    actor = approval.pop("expectedActorRef")
    evidence = plan["evidence"]

    def approval_matches():
        resolved = backend.approval(
            approval["reference"], purpose=approval["purpose"],
            payload_sha256=approval["payloadSha256"], now=datetime.now(UTC),
        )
        return resolved is not None and resolved.actor_ref == actor

    def require_denial(name, response):
        status = response[0] if response is not None else None
        checks[name] = {"passed": status in {403, 404, 410}, "httpStatus": status}

    checks["current_approval"] = {"passed": approval_matches()}
    checks["approved_evidence"] = {"passed": backend.evidence(
        evidence["location"], sha256=evidence["sha256"],
    ) is not None}
    denied_approvals = {
        "wrong_purpose": {**approval, "purpose": plan["alternatePurpose"]},
        "wrong_payload": {
            **approval, "payloadSha256": _different_digest(approval["payloadSha256"]),
        },
        **{
            label: {**approval, "reference": plan["deniedApprovalRefs"][label]}
            for label in _DENIALS
        },
    }
    for name, payload in denied_approvals.items():
        require_denial(name, backend._request_approval(payload))
    for name, payload in {
        "wrong_evidence_digest": {**evidence, "sha256": _different_digest(evidence["sha256"])},
        "restricted_evidence": plan["restrictedEvidence"],
    }.items():
        require_denial(name, backend._request_evidence(payload))
    checks["current_approval_after_denials"] = {"passed": approval_matches()}
    return {
        "schema": "certweaver.assurance-probe-report.v1",
        "planSha256": hashlib.sha256(raw_plan).hexdigest(),
        "startedAt": started.isoformat(),
        "completedAt": datetime.now(UTC).isoformat(),
        "passed": all(check["passed"] for check in checks.values()),
        "checks": checks,
    }


def probe_authority(config: Path, plan: Path) -> dict:
    backend = HttpsAssuranceBackend(config)
    try:
        with _trusted_file(str(plan.absolute()), private=True).open("rb") as stream:
            raw = stream.read(_RECORD_LIMIT + 1)
    except (OSError, ValueError) as exc:
        raise ConfigurationError("Cannot safely read the assurance probe plan") from exc
    return run_probe(backend, raw)
