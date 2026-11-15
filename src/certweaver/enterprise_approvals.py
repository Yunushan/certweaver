"""Export exact authority bindings from an immutable assessment revision."""

from __future__ import annotations

from pathlib import Path

from .enterprise import (
    CATALOGUE_SHA256,
    EXECUTION_PURPOSE,
    _framework,
    audit_record_digest,
    evaluate_enterprise,
    gate_review_digest,
    read_document,
    review_digest,
    run_authorization_digest,
    scope_digest,
    staging_execution_digest,
    staging_execution_pins,
)
from .errors import ConfigurationError

APPROVAL_PHASES = ("scope", "execution", "review", "release")


def _binding(purpose, digest, pointer, reference):
    escaped = (str(part).replace("~", "~0").replace("/", "~1") for part in pointer)
    return {
        "purpose": purpose,
        "payloadSha256": digest,
        "referencePointer": "/" + "/".join(escaped),
        "referenceRecorded": bool(reference),
    }


def _scope_bindings(document, digest):
    yield _binding("scope", digest, ("subject", "scopeApprovalRef"),
                   document["subject"]["scopeApprovalRef"])
    for kind, prefix, field in (
        ("approvedObjectives", "objective", "ownerApprovalRef"),
        ("conditionalGateDecisions", "applicability", "reviewApprovalRef"),
    ):
        for identifier, record in sorted(document[kind].items()):
            yield _binding(f"{prefix}:{identifier}", digest, (kind, identifier, field),
                           record[field])


def _execution_bindings(document, digest):
    for run_id, record in sorted(document["verificationRuns"].items()):
        if record["subjectBindingSha256"] != digest:
            raise ConfigurationError("A recorded run is bound to a different scope")
        pointer = ("verificationRuns", run_id)
        package = record.get("stagingExecution")
        pins = staging_execution_pins(record)
        if package is not None:
            package_digest = staging_execution_digest(digest, package)
            if pins != [package_digest]:
                raise ConfigurationError("A recorded run has a mismatched staging package pin")
            yield _binding(EXECUTION_PURPOSE, package_digest,
                           (*pointer, "stagingExecution", "approvalRef"), package["approvalRef"])
        elif pins:
            raise ConfigurationError("A recorded staging package pin has no retained binding")
        yield _binding(f"run:{run_id}", run_authorization_digest(digest, run_id, record),
                       (*pointer, "authorizationRef"), record["authorizationRef"])


def _review_bindings(document, digest):
    for name, record in sorted(document["evidence"].items()):
        if not record["isSynthetic"]:
            yield _binding(f"evidence:{name}", digest, ("evidence", name, "reviewApprovalRef"),
                           record["reviewApprovalRef"])
    for name, record in sorted(document["controls"].items()):
        if level := record["maturityLevel"]:
            yield _binding(f"control:{name}:level:{level}", digest,
                           ("controls", name, "reviewerApprovalRef"), record["reviewerApprovalRef"])
    for name, record in sorted(document["gates"].items()):
        if record["checkedAt"] and record["rationale"]:
            yield _binding(f"gate:{name}", gate_review_digest(digest, name, record),
                           ("gates", name, "reviewApprovalRef"), record["reviewApprovalRef"])
    for kind in ("findings", "exceptions"):
        for index, record in enumerate(document[kind]):
            if record["state"] == "CLOSED":
                yield _binding(f"closure:{kind}:{record['id']}", digest,
                               (kind, index, "closureApprovalRef"), record["closureApprovalRef"])
    for index, record in enumerate(document["changeImpactReviews"]):
        yield _binding(f"change:{record['id']}", digest,
                       ("changeImpactReviews", index, "reviewApprovalRef"),
                       record["reviewApprovalRef"])
    for index, record in enumerate(document["auditTrail"]):
        yield _binding(f"audit:{record['id']}", audit_record_digest(digest, record),
                       ("auditTrail", index, "controlledRecordRef"), record["controlledRecordRef"])


def _release_bindings(document, digest):
    for role, record in sorted(document["approvals"].items()):
        yield _binding(f"release:{role}", digest, ("approvals", role, "approvalRecordRef"),
                       record["approvalRecordRef"] if record else None)


def approval_bindings(
    path: Path, phase: str, *, provenance_inputs: Path | None = None,
    source_checkout: Path | None = None, now=None,
) -> dict:
    """Build request coordinates. Approval state remains with the independent authority."""
    if phase not in APPROVAL_PHASES:
        raise ConfigurationError("Unknown approval phase")
    if phase != "release" and (provenance_inputs is not None or source_checkout is not None):
        raise ConfigurationError("Source and provenance inputs are used only for release bindings")
    _, validator = _framework()
    document = read_document(path)
    if document.get("catalogueSha256") != CATALOGUE_SHA256 or not validator.is_valid(document):
        raise ConfigurationError("Approval bindings require a valid assessment and its catalogue")
    if phase == "review":
        for kind in ("findings", "exceptions", "changeImpactReviews", "auditTrail"):
            ids = [record["id"] for record in document[kind]]
            if len(ids) != len(set(ids)):
                raise ConfigurationError(f"Approval bindings require unique IDs in {kind}")
    scope, review = scope_digest(document), review_digest(document)
    report = {
        "schema": "certweaver.enterprise-approval-bindings.v1",
        "status": "UNAPPROVED_BINDINGS",
        "phase": phase,
        "assessmentState": document["assessmentState"],
        "scopeSha256": scope,
        "reviewSha256": review,
        "bindings": [],
    }
    if phase == "scope":
        report["bindings"] = list(_scope_bindings(document, scope))
    elif phase == "execution":
        report["bindings"] = list(_execution_bindings(document, scope))
    elif phase == "review":
        report["bindings"] = list(_review_bindings(document, review))
    elif document["assessmentState"] != "FINAL":
        report.update(status="FINAL_ASSESSMENT_REQUIRED",
                      issue="Finalize the assessment revision before preparing release bindings")
    elif document["subject"]["assuranceClaim"] != "PRODUCTION_LAUNCH":
        report["bindings"] = list(_release_bindings(document, review))
    else:
        if provenance_inputs is None or source_checkout is None:
            report.update(status="RELEASE_PROOF_REQUIRED",
                          issue="Supply the exact source checkout and provenance inputs")
            return report
        scored = evaluate_enterprise(
            path, now=now, provenance_inputs=provenance_inputs, source_checkout=source_checkout,
        )
        if scored.subject_sha256 != scope or scored.review_sha256 != review:
            raise ConfigurationError("Assessment changed during release proof verification")
        if not scored.committed_source_verified or not scored.release_approval_sha256:
            report.update(
                status="RELEASE_PROOF_REQUIRED",
                issue="Verify committed source and signed provenance with enterprise-score",
            )
        else:
            report["artifactProvenanceSha256"] = scored.artifact_provenance_sha256
            report["bindings"] = list(_release_bindings(document, scored.release_approval_sha256))
    return report
