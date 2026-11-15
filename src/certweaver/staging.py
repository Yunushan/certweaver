"""Offline staging input preparation. Completeness never grants execution authority."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from .config import _get, required_deployment_secret_files, validate_config
from .enterprise import (
    ACTOR_REF,
    CATALOGUE_SHA256,
    EXECUTION_PURPOSE,
    MAX_DOCUMENT_BYTES,
    AssuranceBackend,
    _framework,
    _reject_constant,
    _time,
    _unique_object,
    canonical_digest,
    resolve_approval,
    review_digest,
    run_authorization_digest,
    scope_digest,
    staging_execution_digest,
    staging_execution_pins,
)
from .errors import ConfigurationError
from .installation import backend, options_for_host
from .internal_https import HttpsCapture, approved_capture_digest, verify_cutover_objectives
from .pki_binding import approved_pki_capture, verify_capture_binding
from .recovery import check_recovery_preflight, recovery_manifest_pins
from .registry import project_root
from .release_originals import RUNTIME_LOCK_PATH
from .render import inventory_from_config, playbook_for_mode
from .rke2_ha04 import approved_policy, policy_digest, verify_inventory_policy, verify_objectives
from .ssh_host_keys import snapshot_ssh_host_keys
from .staging_deployment import (
    deployment_digest,
    deployment_pins,
    ssh_host_key_pins,
)
from .staging_inventory import (
    RKE2_READINESS_ENTRYPOINT,
    describe_playbook_targets,
    verify_effective_inventory,
)
from .staging_source import compare_subject_source
from .step_ca_image import verify_step_ca_image

FORMAT_VERSION = "1.0.0"
RUN_PLAN_FIELDS = {
    "runId", "procedureRef", "operatorRef", "expectedOutcome", "windowStart",
    "windowEnd", "subjectBindingSha256",
}
REFERENCE_GROUPS = {
    "deployment": ["mode", "configurationRef", "inventoryRef", "renderedInventorySha256"],
    "access": [
        "controllerRef",
        "transportAccessRef",
        "privilegePolicyRef",
        "kubeconfigRef",
        "secretSystemRef",
        "independentRecoveryAccessRef",
    ],
    "topology": [
        "architectureRef",
        "hostBaselineRef",
        "networkDnsTimePolicyRef",
        "loadBalancerPolicyRef",
        "selinuxPolicyRef",
        "issuerPolicyRef",
        "backupTargetRef",
        "notificationTestDestinationRef",
    ],
    "execution": [
        "runbookRef",
        "faultLoadPlanRef",
        "recoveryPlanRef",
        "stopConditionsRef",
        "cleanupPlanRef",
        "windowStart",
        "windowEnd",
        "authorizationRef",
    ],
    "assurance": [
        "backendIntegrationRef",
        "approvalAuthorityPolicyRef",
        "evidenceStoreRef",
        "retentionPolicyRef",
        "originalEvidenceAccessRef",
        "redactionPolicyRef",
    ],
}
PLACEHOLDER = re.compile(r"^(todo|tbd|pending|unknown|none|null|changeme|replace[-_ ]?me)$", re.I)
_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _template() -> dict:
    _, validator = _framework()
    document = _read(project_root() / "docs/readiness/enterprise-assessment.template.json")
    if not validator.is_valid(document):
        raise ConfigurationError("Packaged assessment template is invalid")
    return document


def _read(path: Path) -> dict:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_DOCUMENT_BYTES + 1)
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise ValueError("oversized")
        value = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        if not isinstance(value, dict):
            raise ValueError("object required")
        return value
    except (OSError, ValueError, RecursionError) as error:
        # Never echo intake values, credential references, JSON payloads or parser diagnostics.
        raise ConfigurationError("Cannot read staging package JSON document") from error


def staging_inputs_template() -> dict:
    assessment = _template()
    return {
        "schemaVersion": FORMAT_VERSION,
        "catalogueSha256": CATALOGUE_SHA256,
        **{group: dict.fromkeys(fields) for group, fields in REFERENCE_GROUPS.items()},
        "authorities": {
            role: {"actorRef": None, "deputyRef": None} for role in assessment["approvals"]
        },
        "controlPlans": {
            identifier: {"independentReviewerRef": None, "procedureRef": None}
            for identifier in assessment["controls"]
        },
    }


def staging_inputs_schema() -> dict:
    """Emit the inspection schema; validation always uses this installed implementation."""
    reference = {"type": ["string", "null"], "minLength": 1, "maxLength": 2048}

    def shape(value: Any) -> dict:
        if isinstance(value, dict):
            return {
                "type": "object",
                "additionalProperties": False,
                "required": list(value),
                "properties": {name: shape(child) for name, child in value.items()},
            }
        return reference if value is None else {"const": value}

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **shape(staging_inputs_template()),
    }


def approval_checklist(assessment: dict) -> dict:
    """Planning purposes mirror the evaluator; these entries are never approvals."""
    catalogue, _ = _framework()
    scope = ["scope"]
    scope.extend("objective:" + name for name in assessment["approvedObjectives"])
    scope.extend("applicability:" + name for name in assessment["conditionalGateDecisions"])
    review = [
        f"control:{item['id']}:level:{level}"
        for item in catalogue["controls"]
        for level in range(1, 5)
    ]
    review.extend("gate:" + item["id"] for item in catalogue["releaseGates"])
    review.extend("release:" + role for role in assessment["approvals"])
    return {
        "status": "UNAPPROVED_PLANNING_REFERENCE",
        "catalogueSha256": CATALOGUE_SHA256,
        "scopePurposesBeforeObservation": scope,
        "executionPurposeBeforeObservation": EXECUTION_PURPOSE,
        "reviewPurposesAfterObservation": review,
        "finalAssurancePurposes": [
            purpose
            for purpose in review
            if not purpose.startswith("control:") or purpose.endswith(":4")
        ],
        "perRecordPurposes": [
            "run:RUN_ID",
            "evidence:EVIDENCE_ID",
            "closure:findings:ID",
            "closure:exceptions:ID",
            "change:ID",
            "audit:ID",
        ],
        "authorityRequirements": [
            "Authenticate canonical actor, domain role, exact purpose/payload and validity",
            "Inspect payload, cumulative criteria, original evidence and operating ownership",
            "Deny revoked, expired, mismatched, unauthorized or self-reviewed claims",
            "Authorize before execution; review evidence and controls after observation",
        ],
    }


def initialize_staging(destination: str | Path) -> Path:
    """Create an exclusive private package. Inputs are intentionally unset."""
    catalogue, _ = _framework()
    control_plan = {
        "schemaVersion": FORMAT_VERSION,
        "catalogueSha256": CATALOGUE_SHA256,
        "status": "UNAPPROVED_PLANNING_REFERENCE",
        "controls": catalogue["controls"],
        "releaseGates": catalogue["releaseGates"],
        "freshnessPolicies": catalogue["freshnessPolicies"],
    }
    documents = {
        "assessment.json": _template(),
        "enterprise-assessment.schema.json": _read(
            project_root() / "docs/readiness/enterprise-assessment.schema.json"
        ),
        "staging-inputs.json": staging_inputs_template(),
        "staging-inputs.schema.json": staging_inputs_schema(),
        "control-plan.json": control_plan,
        "approval-checklist.json": approval_checklist(_template()),
    }
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.mkdir(mode=0o700)  # Existing directories/symlinks fail; never overwrite operator input.
    for name, value in documents.items():
        descriptor = os.open(target / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.write("\n")
    return target.resolve()


def _present(value: Any) -> bool:
    return (
        isinstance(value, str) and bool(value.strip()) and not PLACEHOLDER.fullmatch(value.strip())
    )


def _without_locators(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _without_locators(child)
            for key, child in value.items()
            if not key.lower().endswith("approvalref") and key != "authorizationRef"
        }
    if isinstance(value, list):
        return [_without_locators(child) for child in value]
    return value


def check_staging(
    directory: str | Path,
    *,
    config_path: str | Path | None = None,
    inventory_path: str | Path | None = None,
    source_checkout: str | Path | None = None,
    artifact_files: Mapping[str, str | Path] | None = None,
    provenance_inputs: str | Path | None = None,
    run_plan_path: str | Path | None = None,
    recovery_manifest_path: str | Path | None = None,
    recovery_canary_path: str | Path | None = None,
    backend: AssuranceBackend | None = None,
    now: datetime | None = None,
    deployment_root: Path | None = None,
    ssh_known_hosts: str | Path | None = None,
    rke2_readiness: bool = False,
    ha04_policy_path: str | Path | None = None,
    rke2_readiness_config: str | Path | None = None,
    https_capture: HttpsCapture | None = None,
    pki_image_capture: dict | None = None,
    step_ca_oci_blobs: str | Path | None = None,
) -> dict:
    """Inspect staging files and optionally verify an existing execution decision."""
    moment = now if now is not None else datetime.now(UTC)
    if moment.utcoffset() is None:
        raise ConfigurationError("Staging check time must have a timezone")
    root = Path(directory)
    assessment = _read(root / "assessment.json")
    inputs = _read(root / "staging-inputs.json")
    run_plan = read_run_plan(run_plan_path) if run_plan_path is not None else None
    if ha04_policy_path is not None and run_plan is None:
        raise ConfigurationError("An HA-04 policy requires an individual staging run plan")
    if ha04_policy_path is not None and rke2_readiness:
        raise ConfigurationError("HA-04 fault observations require a dedicated run")
    if rke2_readiness_config is not None and (
        not (rke2_readiness or ha04_policy_path is not None) or config_path is None
    ):
        raise ConfigurationError(
            "A separate RKE2 readiness policy requires an activation or HA-04 plan"
        )
    if recovery_manifest_path is not None and run_plan is None:
        raise ConfigurationError("A recovery manifest requires an individual staging run plan")
    if (https_capture is not None or pki_image_capture is not None) and run_plan is None:
        raise ConfigurationError("A bound capture requires an individual staging run plan")
    if recovery_canary_path is not None and recovery_manifest_path is None:
        raise ConfigurationError("An original recovery canary requires its recovery manifest")
    if provenance_inputs is not None and artifact_files is not None:
        raise ConfigurationError("Provenance inputs already supply the exact artifact files")
    catalogue, assessment_validator = _framework()
    issues: list[dict[str, str]] = []

    def block(path: str, reason: str) -> None:
        issues.append({"path": path, "reason": reason})

    valid = True
    for name, document, validator in [
        ("assessment", assessment, assessment_validator),
        ("inputs", inputs, Draft202012Validator(staging_inputs_schema())),
    ]:
        for error in validator.iter_errors(document):
            # Report a field pointer and fixed reason, never jsonschema's value-bearing message.
            parts = [str(part).replace("~", "~0").replace("/", "~1") for part in error.path]
            block("/" + name + "/" + "/".join(parts), "Invalid document structure")
            valid = False
    result = {
        "schemaVersion": FORMAT_VERSION,
        "status": "INPUTS_INCOMPLETE",
        "inputsComplete": False,
        "executionAuthorized": False,
        "productionDecision": "NOT_APPROVED",
        "enterprisePointsAwarded": 0,
        "authorizationStatus": "UNVERIFIED_REQUIRES_CONTROLLED_BACKEND",
        "authorizationVerified": False,
        "executionWindowOpen": False,
        "issues": issues,
    }
    if not valid:
        return result

    subject = assessment["subject"]
    launch = subject["assuranceClaim"] == "PRODUCTION_LAUNCH"
    if rke2_readiness and not launch:
        block("/localPlaybook", "RKE2 readiness activation requires production-launch staging")
    if deployment_root is not None and (
        not launch or any(value is None for value in (
            run_plan, backend, source_checkout, config_path, inventory_path, provenance_inputs,
        ))
    ):
        raise ConfigurationError("Staged deployment requires complete production-launch inputs")
    baseline = _template()
    if assessment["catalogueSha256"] != CATALOGUE_SHA256:
        block("/assessment/catalogueSha256", "Frozen catalogue binding required")
    for field in baseline["subject"]:
        value = subject[field]
        if field == "workingTreePatchSha256":
            if value is not None:
                block("/assessment/subject/" + field, "Freeze a committed candidate")
        elif field != "declaredExclusions" and not value:
            block("/assessment/subject/" + field, "Required subject input is missing")
    for index, artifact in enumerate(subject["releaseArtifacts"]):
        if not _present(artifact["provenanceRef"]):
            block(
                f"/assessment/subject/releaseArtifacts/{index}/provenanceRef",
                "Candidate provenance locator required",
            )
    result["artifactBytesVerified"] = False
    result["artifactProvenanceVerified"] = False
    if artifact_files is not None:
        result["artifactBytesVerified"] = _check_artifacts(
            subject["releaseArtifacts"], artifact_files, block, result,
        )
    for name, objective in assessment["approvedObjectives"].items():
        for field, value in objective.items():
            if not _present(value):
                block(
                    f"/assessment/approvedObjectives/{name}/{field}",
                    "Required objective input is missing",
                )
        if _present(objective["target"]) and not re.search(r"\d", objective["target"]):
            block(
                f"/assessment/approvedObjectives/{name}/target",
                "Record quantitative targets; units, populations and windows need authority review",
            )
    for name, decision in assessment["conditionalGateDecisions"].items():
        if type(decision["active"]) is not bool:
            block(
                f"/assessment/conditionalGateDecisions/{name}/active",
                "Applicability decision required",
            )
        for field in ["rationale", "reviewApprovalRef"]:
            if not _present(decision[field]):
                block(
                    f"/assessment/conditionalGateDecisions/{name}/{field}",
                    "Applicability rationale and review locator required",
                )
    for group, fields in REFERENCE_GROUPS.items():
        for field in fields:
            if not _present(inputs[group][field]):
                block(f"/inputs/{group}/{field}", "Required staging input is missing")
    for role, record in inputs["authorities"].items():
        for field, value in record.items():
            if not _present(value):
                block(
                    f"/inputs/authorities/{role}/{field}", "Authority and deputy locators required"
                )
        if role == "changeAuthority" and any(
            _present(value) and ACTOR_REF.fullmatch(value) is None for value in record.values()
        ):
            block(f"/inputs/authorities/{role}", "Use canonical change authority actor IDs")
        if _present(record["actorRef"]) and record["actorRef"] == record["deputyRef"]:
            block(f"/inputs/authorities/{role}", "Primary and deputy must be distinct")
    for identifier in baseline["controls"]:
        control = assessment["controls"][identifier]
        plan = inputs["controlPlans"][identifier]
        for field in ["accountableOwnerRef", "implementationAuthorRef", "verifierRef"]:
            if not _present(control[field]):
                block(f"/assessment/controls/{identifier}/{field}", "Control assignment required")
        for field, value in plan.items():
            if not _present(value):
                block(
                    f"/inputs/controlPlans/{identifier}/{field}",
                    "Independent reviewer and procedure required",
                )
        reviewer = plan["independentReviewerRef"]
        if _present(reviewer) and reviewer in {
            control["accountableOwnerRef"],
            control["implementationAuthorRef"],
            control["verifierRef"],
        }:
            block(
                f"/inputs/controlPlans/{identifier}/independentReviewerRef",
                "Independent reviewer must differ from owner, implementer and verifier",
            )
        expected = next(item for item in catalogue["controls"] if item["id"] == identifier)
        actual = {key: item["criterion"] for key, item in control["criteriaResults"].items()}
        criteria = {
            f"AC-{index:02}": text for index, text in enumerate(expected["acceptanceCriteria"], 1)
        }
        if actual != criteria:
            block(
                f"/assessment/controls/{identifier}/criteriaResults",
                "Frozen criteria cannot be changed",
            )
    try:
        start, end = [_time(inputs["execution"][key]) for key in ["windowStart", "windowEnd"]]
        if end <= start or end <= moment:
            raise ValueError("window")
    except (AttributeError, TypeError, ValueError, OverflowError):
        block(
            "/inputs/execution", "Unexpired timezone-aware window with positive duration required"
        )
    expected_inventory = None
    if config_path is None:
        block("/localConfig", "Supply --config for explicit local configuration verification")
    else:
        expected_inventory = _check_config(
            Path(config_path), subject, inputs, block, result,
            require_secret_files=deployment_root is not None and not rke2_readiness,
            readiness_path=(
                Path(rke2_readiness_config) if rke2_readiness_config is not None else None
            ),
            step_ca_oci_blobs=Path(step_ca_oci_blobs) if step_ca_oci_blobs is not None else None,
        )
    if inventory_path is None:
        block("/localInventory", "Supply --inventory for explicit local target verification")
    else:
        _check_inventory(
            Path(inventory_path), expected_inventory, block, result, verify_effective=launch,
            deployment_root=deployment_root,
        )
    mode = inputs["deployment"]["mode"]
    functional_policy = expected_inventory is not None and (
        "certweaver_haproxy_api_readiness" in expected_inventory["all"]["vars"]
    )
    if rke2_readiness and (mode != "rke2-ha" or not functional_policy):
        block("/localConfig", "Activation requires an approved RKE2 apiReadiness policy")
    if ssh_known_hosts is not None or (deployment_root is not None and mode != "windows"):
        if not launch or mode == "windows" or expected_inventory is None or ssh_known_hosts is None:
            block("/localSshKnownHosts", "Supply the reviewed SSH known_hosts file for deployment")
        else:
            try:
                hosts = expected_inventory["all"]["children"]["pki_linux"]["hosts"]
                snapshot = deployment_root / "known_hosts" if deployment_root is not None else None
                result["sshKnownHostsSha256"] = snapshot_ssh_host_keys(
                    Path(ssh_known_hosts), hosts, snapshot,
                )
            except ConfigurationError as exc:
                block("/localSshKnownHosts", str(exc))
    result["sourceVerified"] = False
    runtime_lock = None
    if source_checkout is None:
        if launch:
            block("/localSource", "Supply --source-checkout to verify committed launch source")
    else:
        mode = inputs["deployment"]["mode"]
        blobs = {RUNTIME_LOCK_PATH: b""} if launch and provenance_inputs is not None else {}
        entrypoint = None
        if launch and not issues and "effectiveInventorySha256" in result:
            entrypoint = (
                RKE2_READINESS_ENTRYPOINT if rke2_readiness
                else f"playbooks/{playbook_for_mode(mode)}"
            )
            blobs[entrypoint] = b""
        try:
            observed, mismatches = compare_subject_source(
                Path(source_checkout), subject, requested_blobs=blobs or None,
                deployment_root=deployment_root if entrypoint else None,
            )
        except ConfigurationError:
            block("/localSource", "Cannot verify the exact subject commit in the local checkout")
        else:
            result["sourceFingerprints"] = observed
            result["sourceVerified"] = not mismatches
            for key in mismatches:
                block(f"/assessment/subject/{key}", "Committed source fingerprint mismatch")
            if not mismatches:
                runtime_lock = blobs.get(RUNTIME_LOCK_PATH)
                if entrypoint is not None:
                    _check_playbook_targets(
                        mode, blobs[entrypoint], expected_inventory, block, result,
                        rke2_readiness=rke2_readiness,
                    )
    if provenance_inputs is not None:
        _check_provenance(
            subject, Path(provenance_inputs), block, result, runtime_lock=runtime_lock,
        )
    result["scopeSha256"] = scope_digest(assessment)
    result["reviewSha256"] = review_digest(assessment)
    result["inputPackageSha256"] = canonical_digest(
        _without_locators(
            {
                "assessment": assessment,
                "inputs": inputs,
            }
        )
    )
    result["controlCount"] = len(baseline["controls"])
    result["objectiveCount"] = len(baseline["approvedObjectives"])
    result["conditionalDecisionCount"] = len(baseline["conditionalGateDecisions"])
    qualification = result.get("verifiedQualification")
    if launch and not qualification:
        if provenance_inputs is None:
            block("/localProvenance", "Verify release attestations and the signed qualification "
                  "receipt with --provenance-inputs before preparing the launch approval")
        elif result["artifactProvenanceVerified"]:
            block("/localProvenance/qualification", "A verified signed qualification receipt is "
                  "required for a production launch")
        result["authorizationStatus"] = "LAUNCH_PROVENANCE_REQUIRED"
    qualification_expiry = _time(qualification["freshnessExpiresAt"]) if qualification else None
    if not issues and qualification_expiry and max(start, moment) >= qualification_expiry:
        block("/localProvenance", "Qualification receipt expires before staging execution opens")
    result["inputsComplete"] = not issues
    if not issues:
        if deployment_root is not None:
            result["deploymentEntrypoint"] = result["playbookTargeting"]["entrypoint"]
        result["status"] = "INPUTS_COMPLETE_AUTHORIZATION_UNVERIFIED"
        result["executionWindowOpen"] = start <= moment < end
        package_binding = {
            "approvalRef": inputs["execution"]["authorizationRef"],
            "inputPackageSha256": result["inputPackageSha256"],
            "inventoryFileSha256": result["localInventorySha256"],
            "changeAuthority": inputs["authorities"]["changeAuthority"],
        }
        if "artifactProvenanceSha256" in result:
            package_binding["artifactProvenanceSha256"] = result["artifactProvenanceSha256"]
        if "effectiveInventorySha256" in result:
            package_binding["effectiveInventorySha256"] = result["effectiveInventorySha256"]
        if "playbookTargetingSha256" in result:
            package_binding["playbookTargetingSha256"] = result["playbookTargetingSha256"]
        if qualification_expiry is not None:
            package_binding["qualificationValidUntil"] = qualification_expiry.isoformat()
        result["executionAuthorizationSha256"] = staging_execution_digest(
            result["scopeSha256"], package_binding,
        )
        if launch:
            result["stagingDeploySha256"] = deployment_digest(
                result["executionAuthorizationSha256"], result["playbookTargeting"]["entrypoint"],
                retain_targets=True,
            )
        if run_plan is not None:
            result["run"] = _check_run_plan(
                run_plan, inputs, result, moment, start, end,
                require_package_pin=launch, require_deployment_pin=deployment_root is not None,
                require_ssh_host_keys=launch and mode != "windows",
                pki_image_capture=pki_image_capture,
            )
            if https_capture is not None:
                _check_https_cutover_run(result["run"], run_plan, https_capture, assessment)
            _check_ha04_run(
                result["run"], run_plan, ha04_policy_path, expected_inventory,
                result.get("localConfigSha256"), assessment["approvedObjectives"],
            )
            _check_recovery_run(
                result["run"], run_plan, inputs, assessment, expected_inventory,
                recovery_manifest_path, recovery_canary_path, moment,
            )
        run = result.get("run")
        if (
            run and qualification_expiry and run["status"] != "PLAN_INVALID"
            and _time(run["windowEnd"]) > qualification_expiry
        ):
            run.clear()
            run.update(
                status="PLAN_INVALID", authorizationVerified=False, windowOpen=False,
                issue="Qualification receipt does not cover the planned run window",
            )
        run_valid = run is None or run["status"] != "PLAN_INVALID"
        decision_time = datetime.now(UTC) if now is None and qualification_expiry else moment
        if (
            backend is not None and run_valid
            and (qualification_expiry is None or decision_time < qualification_expiry)
        ):
            execution_approved_at = _check_execution_approval(
                assessment, inputs, backend, decision_time, start, end, result
            )
            if run is not None:
                _check_run_approval(
                    run, run_plan, inputs, backend, execution_approved_at, decision_time,
                )
                if run["authorizationVerified"] and "stagingExecutionSha256" in run:
                    run["stagingExecution"] = package_binding
        current = now if now is not None else datetime.now(UTC)
        result["executionWindowOpen"] = start <= current < end
        if run is not None and run_valid:
            run_start, run_end = (_time(run_plan[k]) for k in ("windowStart", "windowEnd"))
            run["windowOpen"] = run_start <= current < run_end and (
                "recovery" not in run or current <= _time(run["recovery"]["canaryRpoDeadline"])
            )
        if qualification_expiry and current >= qualification_expiry:
            result.update(
                status="INPUTS_INCOMPLETE", authorizationVerified=False, executionWindowOpen=False,
                inputsComplete=False, authorizationStatus="QUALIFICATION_EXPIRED",
            )
            result.pop("executionAuthorizationSha256")
            result.pop("stagingDeploySha256", None)
            if run is not None:
                run.clear()
                run.update(status="PLAN_INVALID", authorizationVerified=False, windowOpen=False,
                           issue="Qualification receipt expired during preflight")
            block("/localProvenance", "Qualification receipt expired during preflight")
    return result


def _check_provenance(subject, path, block, result, *, runtime_lock):
    from .staging_provenance import verify_staging_provenance

    try:
        report = verify_staging_provenance(subject, path, runtime_lock=runtime_lock)
    except ConfigurationError as exc:
        block("/localProvenance", str(exc))
        return
    result.update(
        artifactProvenanceVerified=True,
        artifactBytesVerified=True,
        verifiedArtifactByteCount=len(report["artifacts"]),
        artifactProvenanceSha256=canonical_digest(report),
    )
    if "verifiedHostedRun" in report:
        result["verifiedHostedRun"] = report["verifiedHostedRun"]
        result["artifactProvenanceReport"] = report
    if "qualification" in report:
        result["verifiedQualification"] = report["qualification"]


def _artifact_digest(path: Path, copy=None, *, maximum_bytes=None) -> str:
    listed = path.lstat()
    if not stat.S_ISREG(listed.st_mode) or listed.st_size == 0:
        raise ValueError("Expected a nonempty regular artifact file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not os.path.samestat(listed, before):
            raise ValueError("Artifact changed before verification")
        if maximum_bytes is not None and before.st_size > maximum_bytes:
            raise ValueError("Artifact exceeds the verification size limit")
        remaining = before.st_size
        while remaining:
            block = stream.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError("Artifact was truncated")
            digest.update(block)
            if copy is not None:
                copy.write(block)
            remaining -= len(block)
        extra = stream.read(1)
        after = os.fstat(stream.fileno())
        final = path.lstat()
        if (
            extra or not stat.S_ISREG(final.st_mode)
            or not os.path.samestat(before, after) or not os.path.samestat(before, final)
            or any(
                (item.st_size, item.st_mtime_ns) != (before.st_size, before.st_mtime_ns)
                for item in (listed, after, final)
            )
            # Windows can report different ctime values by path and by open handle.
            or listed.st_ctime_ns != final.st_ctime_ns
            or before.st_ctime_ns != after.st_ctime_ns
            or (os.name != "nt" and listed.st_ctime_ns != before.st_ctime_ns)
        ):
            raise ValueError("Artifact changed during verification")
    return digest.hexdigest()


def _check_artifacts(artifacts, files, block, result):
    ids = {item["artifactId"] for item in artifacts}
    result["verifiedArtifactByteCount"] = 0
    if not artifacts or len(ids) != len(artifacts) or ids != files.keys():
        block("/localArtifacts", "Supply one local file for every unique subject artifact ID")
        return False

    for index, artifact in enumerate(artifacts):
        pointer = f"/assessment/subject/releaseArtifacts/{index}/sha256"
        try:
            digest = _artifact_digest(Path(files[artifact["artifactId"]]))
        except (OSError, ValueError, TypeError):
            block(pointer, "Cannot verify the supplied local artifact file")
            continue
        if digest != artifact["sha256"]:
            block(pointer, "Local artifact digest mismatch")
        else:
            result["verifiedArtifactByteCount"] += 1
    return result["verifiedArtifactByteCount"] == len(artifacts)


def _check_execution_approval(assessment, inputs, backend, moment, start, end, result):
    review = resolve_approval(
        backend,
        inputs["execution"]["authorizationRef"],
        purpose=EXECUTION_PURPOSE,
        payload_sha256=result["executionAuthorizationSha256"],
        now=moment,
    )
    authority = inputs["authorities"]["changeAuthority"]
    if (
        review is None
        or review.actor_ref not in (authority["actorRef"], authority["deputyRef"])
        or review.approved_at > start
        or review.expires_at < end
    ):
        result["authorizationStatus"] = "EXECUTION_DECISION_DENIED"
        return

    decisions = {"scope": assessment["subject"]["scopeApprovalRef"]}
    decisions.update({
        f"objective:{key}": value["ownerApprovalRef"]
        for key, value in assessment["approvedObjectives"].items()
    })
    decisions.update({
        f"applicability:{cid}": value["reviewApprovalRef"]
        for cid, value in assessment["conditionalGateDecisions"].items()
    })
    service_owner = inputs["authorities"]["serviceOwner"]
    for purpose, reference in decisions.items():
        prerequisite = resolve_approval(
            backend, reference, purpose=purpose, payload_sha256=result["scopeSha256"], now=moment
        )
        if (
            prerequisite is None
            or (purpose == "scope" and prerequisite.actor_ref not in (
                service_owner["actorRef"], service_owner["deputyRef"],
            ))
            or prerequisite.approved_at > review.approved_at
            or prerequisite.expires_at < end
        ):
            result["authorizationStatus"] = "PREREQUISITE_DECISION_DENIED"
            return
    result["authorizationVerified"] = True
    result["authorizationStatus"] = "EXECUTION_DECISION_VERIFIED"
    result["status"] = "INPUTS_COMPLETE_AUTHORIZATION_VERIFIED"
    return review.approved_at


def read_run_plan(path):
    return _read(Path(path))


def run_plan_binding(plan):
    """Return the evaluator-compatible observation identity for a structurally valid plan."""
    if (
        not RUN_PLAN_FIELDS <= plan.keys() <= RUN_PLAN_FIELDS | {"authorizationRef"}
        or any(not isinstance(plan[k], str) or not _present(plan[k]) for k in RUN_PLAN_FIELDS)
        or _RUN_ID.fullmatch(plan["runId"]) is None
        or ACTOR_REF.fullmatch(plan["operatorRef"]) is None
        or re.fullmatch(r"[a-f0-9]{64}", plan["subjectBindingSha256"]) is None
        or ("authorizationRef" in plan and (
            not isinstance(plan["authorizationRef"], str) or not _present(plan["authorizationRef"])
        ))
    ):
        raise ConfigurationError("Invalid staging run plan")
    try:
        run_start, run_end = (_time(plan[k]) for k in ("windowStart", "windowEnd"))
    except (ValueError, OverflowError):
        raise ConfigurationError("Invalid staging run window") from None
    if run_start >= run_end:
        raise ConfigurationError("Invalid staging run window")
    scope = plan["subjectBindingSha256"]
    return {
        "runId": plan["runId"],
        "subjectBindingSha256": scope,
        "authorizationSha256": run_authorization_digest(scope, plan["runId"], plan),
        "windowStart": plan["windowStart"],
        "windowEnd": plan["windowEnd"],
    }


def _check_run_plan(
    plan, inputs, package, moment, start, end, *, require_package_pin, require_deployment_pin,
    require_ssh_host_keys=False, pki_image_capture=None,
):
    report = {"status": "PLAN_INVALID", "authorizationVerified": False, "windowOpen": False}
    try:
        binding = run_plan_binding(plan)
        capture = approved_capture_digest(plan)
        faults = approved_policy(plan)
        pki_pin = approved_pki_capture(plan)
        if pki_image_capture is not None:
            verify_capture_binding(pki_image_capture, plan, binding)
            if pki_image_capture["configSha256"] != package.get("localConfigSha256"):
                raise ConfigurationError(
                    "PKI capture configuration differs from the staging package"
                )
    except ConfigurationError as exc:
        report["issue"] = str(exc)
        return report
    run_start, run_end = (_time(binding[k]) for k in ("windowStart", "windowEnd"))
    procedures = {row["procedureRef"] for row in inputs["controlPlans"].values()}
    if (
        not start <= run_start < run_end <= end or run_end <= moment
        or binding["subjectBindingSha256"] != package["scopeSha256"]
        or plan["procedureRef"] not in procedures
    ):
        return report
    if faults is not None and (
        inputs.get("deployment", {}).get("mode") != "rke2-ha"
        or plan["procedureRef"] != inputs["controlPlans"]["HA-04"]["procedureRef"]
        or capture is not None or pki_pin is not None or recovery_manifest_pins(plan)
    ):
        report["issue"] = "RKE2 fault evidence requires a dedicated reviewed HA-04 run"
        return report
    if pki_pin is not None and (
        inputs["deployment"]["mode"] != "rke2-ha"
        or plan["procedureRef"] != inputs["controlPlans"]["PKI-14"]["procedureRef"]
        or capture is not None or recovery_manifest_pins(plan)
        or require_deployment_pin or deployment_pins(plan)
    ):
        report["issue"] = "PKI image capture requires a dedicated reviewed RKE2 HA PKI-14 run"
        return report
    pins = staging_execution_pins(plan)
    package_digest = package["executionAuthorizationSha256"]
    if (require_package_pin or pins or pki_pin is not None) and pins != [package_digest]:
        report["issue"] = (
            "Run plan requires exactly one stagingExecutionSha256 pin matching the checked package"
        )
        return report
    deploy_pins = deployment_pins(plan)
    activation = package.get("playbookTargeting", {}).get("entrypoint") == RKE2_READINESS_ENTRYPOINT
    if activation and plan["procedureRef"] != inputs["controlPlans"]["HA-04"]["procedureRef"]:
        report["issue"] = "Readiness activation requires the reviewed HA-04 procedure"
        return report
    if require_deployment_pin or deploy_pins or activation:
        if (capture is not None or faults is not None or pki_pin is not None
                or recovery_manifest_pins(plan)):
            report["issue"] = "Full deployment requires a dedicated installation run"
            return report
        if deploy_pins != [package.get("stagingDeploySha256")]:
            report["issue"] = (
                "Run requires exactly one stagingDeploySha256 pin matching the deployment plan"
            )
            return report
        if require_ssh_host_keys and (
            not package.get("sshKnownHostsSha256")
            or ssh_host_key_pins(plan) != [package["sshKnownHostsSha256"]]
        ):
            report["issue"] = (
                "Run requires exactly one stagingSshKnownHostsSha256 pin matching the SSH file"
            )
            return report
        report["deploymentPlanVerified"] = True

    report.update(
        **binding,
        status="PLAN_VALID_AUTHORIZATION_UNVERIFIED", windowOpen=run_start <= moment < run_end,
        authorizationPurpose=f"run:{plan['runId']}",
    )
    if pins:
        report["stagingExecutionSha256"] = package_digest
    return report


def _check_https_cutover_run(report, plan, capture, assessment):
    if report["status"] == "PLAN_INVALID":
        return
    try:
        if approved_capture_digest(plan) != capture.sha256:
            raise ConfigurationError("The run plan does not bind this HTTPS capture")
        if assessment["subject"]["assuranceClaim"] == "PRODUCTION_LAUNCH":
            verify_cutover_objectives(
                capture.endpoint, capture.maximum_gap_seconds,
                assessment["approvedObjectives"], plan["procedureRef"],
            )
    except ConfigurationError as exc:
        report.clear()
        report.update(status="PLAN_INVALID", authorizationVerified=False, windowOpen=False,
                      issue=str(exc))


def _check_ha04_run(report, plan, path, inventory, config_sha256, objectives):
    if report["status"] == "PLAN_INVALID":
        return
    fault_pin = approved_policy(plan)
    if fault_pin is None and path is None:
        return
    try:
        if fault_pin is None or path is None:
            raise ConfigurationError("Supply the exact reviewed HA-04 policy file")
        policy = _read(Path(path))
        if policy_digest(policy) != fault_pin:
            raise ConfigurationError("HA-04 policy differs from the run plan pin")
        verify_inventory_policy(policy, inventory, config_sha256)
        verify_objectives(policy, objectives)
    except (ConfigurationError, KeyError, TypeError, AttributeError, ValueError) as exc:
        report.clear()
        report.update(
            status="PLAN_INVALID", authorizationVerified=False, windowOpen=False,
            issue=str(exc) if isinstance(exc, ConfigurationError) else "Malformed HA-04 policy",
        )


def _check_recovery_run(report, plan, inputs, assessment, inventory, path, canary_path, moment):
    if report["status"] == "PLAN_INVALID" or (
        path is None and not recovery_manifest_pins(plan)
    ):
        return
    recovery_procedure = inputs["controlPlans"]["DR-08"]["procedureRef"]
    try:
        if (
            inputs["deployment"]["mode"] != "rke2-ha" or path is None or canary_path is None
            or plan["procedureRef"] != recovery_procedure
        ):
            raise ConfigurationError(
                "An RKE2 recovery run requires its exact manifest, original canary and "
                "the planned DR-08 procedure"
            )
        report["recovery"] = check_recovery_preflight(
            Path(path), Path(canary_path), plan, assessment["subject"],
            assessment["approvedObjectives"],
            inventory["all"]["vars"].get("certweaver_rke2_version"), moment,
        )
    except ConfigurationError as exc:
        report.clear()
        report.update(status="PLAN_INVALID", authorizationVerified=False, windowOpen=False,
                      issue=str(exc))


def _check_run_approval(report, plan, inputs, backend, execution_approved_at, moment):
    if execution_approved_at is None:
        report["status"] = "STAGING_DECISION_REQUIRED"
        return
    approval = resolve_approval(
        backend, plan.get("authorizationRef"), purpose=report["authorizationPurpose"],
        payload_sha256=report["authorizationSha256"], now=moment,
    )
    change = inputs["authorities"]["changeAuthority"]
    if (
        approval is None
        or approval.actor_ref not in (change["actorRef"], change["deputyRef"])
        or approval.actor_ref == plan["operatorRef"]
        or not execution_approved_at <= approval.approved_at <= _time(plan["windowStart"])
        or approval.expires_at < _time(plan["windowEnd"])
    ):
        report["status"] = "RUN_DECISION_DENIED"
    else:
        report.update(status="RUN_DECISION_VERIFIED", authorizationVerified=True)


class _StagingYAMLLoader(yaml.SafeLoader):
    """Parse explicitly reviewed mappings without YAML indirection or Ansible expressions."""

    def compose_node(self, parent, index):
        event = self.peek_event()
        if event.anchor is not None or event.tag is not None:
            raise ValueError("YAML anchors, aliases and explicit tags are forbidden")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            raise ValueError("Expected a YAML mapping")
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError("Duplicate or non-string YAML key")
            result[key] = self.construct_object(value_node, deep=deep)
        return result

    def construct_scalar(self, node):
        value = super().construct_scalar(node)
        if any(marker in value for marker in ("{{", "{%", "{#")):
            raise ValueError("Ansible template expressions are forbidden")
        return value


class _PlaybookYAMLLoader(_StagingYAMLLoader):
    """Reject ambiguous YAML keys while retaining ordinary task expressions as text."""

    def construct_scalar(self, node):
        return yaml.SafeLoader.construct_scalar(self, node)


def _read_staging_yaml(path: Path) -> tuple[bytes, dict]:
    with path.open("rb") as stream:
        raw = stream.read(MAX_DOCUMENT_BYTES + 1)
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ValueError("YAML document exceeds its size bound")
    value = yaml.load(raw, Loader=_StagingYAMLLoader)
    if not isinstance(value, dict):
        raise ValueError("Expected a YAML mapping")
    # A YAML timestamp, binary value, or other non-JSON scalar cannot be bound by the evaluator.
    canonical_digest(value)
    return raw, value


def _check_config(
    path: Path, subject: dict, inputs: dict, block: Any, result: dict,
    *, require_secret_files: bool, readiness_path: Path | None = None,
    step_ca_oci_blobs: Path | None = None,
) -> dict | None:
    try:
        raw, config = _read_staging_yaml(path)
        config["__source_path__"] = str(path.resolve())
        if not validate_config(config, for_deployment=True).ok:
            raise ValueError("invalid")
        fingerprint = hashlib.sha256(raw).hexdigest()
        result["localConfigSha256"] = fingerprint
        if fingerprint != subject["configSha256"]:
            block("/assessment/subject/configSha256", "Local configuration digest mismatch")
        if _get(config, "spec.mode") != inputs["deployment"]["mode"]:
            block("/inputs/deployment/mode", "Configuration mode mismatch")
        if _get(config, "metadata.name") != subject["deploymentProfileId"]:
            block("/assessment/subject/deploymentProfileId", "Configuration profile name mismatch")
        if set(_get(config, "spec.adapters.enabled", [])) != set(subject["selectedAdapters"]):
            block("/assessment/subject/selectedAdapters", "Configuration adapter scope mismatch")
        if (
            _get(config, "spec.mode") == "rke2-ha"
            and "step-ca" in _get(config, "spec.adapters.enabled", [])
        ):
            bootstrap = _get(config, "spec.platform.nodes")[0]["name"]
            options = options_for_host(_get(config, "spec.adapters.options.step-ca", {}), bootstrap)
            if backend("step-ca", "rke2-ha", options) == "kubernetes" and options.get("existingCA"):
                try:
                    selection = verify_step_ca_image(
                        _get(config, "spec.adapters.versions.step_ca_image"), step_ca_oci_blobs,
                        required=subject["assuranceClaim"] == "PRODUCTION_LAUNCH",
                    )
                except ConfigurationError as exc:
                    block("/localConfig/spec.adapters.versions.step_ca_image", str(exc))
                else:
                    if selection is not None:
                        result["stepCaImageSelection"] = selection
        if require_secret_files:
            for name, secret in required_deployment_secret_files(config).items():
                if secret is None or not secret.is_file():
                    block("/localConfig/secretFiles", f"Required {name} file is missing")
        inventory = inventory_from_config(config)
        groups = inventory["all"]["children"]
        reserved = {name.lower() for name in groups} | {"all", "ungrouped", "localhost"}
        for group in groups.values():
            for name in group["hosts"]:
                if (
                    len(name) > 253 or name.lower() in reserved
                    or not all(_HOST_LABEL.fullmatch(label) for label in name.split("."))
                ):
                    block("/localConfig", "Staging requires literal, nonreserved inventory aliases")
                    return None
        inventory_hash = canonical_digest(inventory)
        result["renderedInventorySha256"] = inventory_hash
        if inputs["deployment"]["renderedInventorySha256"] != inventory_hash:
            block(
                "/inputs/deployment/renderedInventorySha256", "Rendered inventory digest mismatch"
            )
    except (OSError, ValueError, TypeError, KeyError, ConfigurationError,
            RecursionError, yaml.YAMLError):
        block("/localConfig", "Local configuration cannot be validated")
        return None
    if readiness_path is None:
        return inventory
    try:
        inventory = inventory_from_config(rke2_readiness_overlay(config, readiness_path))
        result["readinessInventorySha256"] = canonical_digest(inventory)
    except ConfigurationError:
        block("/inputs/deployment/readiness", "Separate RKE2 readiness policy cannot be validated")
        return None
    return inventory


def rke2_readiness_overlay(config: dict, path: Path) -> dict:
    """Render the operational overlay without redefining the frozen staging profile."""
    platform = config["spec"]["platform"]
    lb = platform.get("loadBalancer", {})
    policy = _read(path)
    if not isinstance(policy, dict) or "apiReadiness" in lb:
        raise ConfigurationError("Expected one separate readiness policy on a baseline profile")
    dns = platform.get("vip", {}).get("dnsName")
    if not isinstance(dns, str) or not dns or policy.get("serverName") != dns:
        raise ConfigurationError("The separate readiness policy must use the frozen VIP DNS SAN")
    spec = {**config["spec"], "platform": {
        **platform, "loadBalancer": {**lb, "apiReadiness": policy},
    }}
    readiness = {**config, "spec": spec}
    validate_config(readiness, for_deployment=True).require_ok()
    return readiness


def _inventory_order(inventory: dict) -> dict:
    def group_order(group):
        children = group.get("children", {})
        return {"hosts": list(group.get("hosts", {})), "children": [
            (name, group_order(child)) for name, child in children.items()
        ]}

    return group_order(inventory["all"])


def _check_inventory(
    path: Path, expected: dict | None, block: Any, result: dict, *, verify_effective: bool,
    deployment_root: Path | None = None,
) -> None:
    try:
        if path.suffix not in {".yml", ".yaml"} or path.is_symlink() or not path.is_file():
            raise ValueError("Expected a static YAML inventory file")
        for directory in {path.parent.resolve(), (project_root() / "playbooks").resolve()}:
            for source in ("group_vars", "host_vars"):
                candidate = directory / source
                if candidate.exists() or candidate.is_symlink():
                    block("/localInventory", "Ansible variable overlays are outside the inventory")
                    return
        raw, inventory = _read_staging_yaml(path)
        result["localInventorySha256"] = hashlib.sha256(raw).hexdigest()
        plan_digest = result.get("readinessInventorySha256", result.get("renderedInventorySha256"))
        if expected is None or canonical_digest(inventory) != plan_digest:
            block(
                "/localInventory",
                "Inventory does not match configuration-derived targets/variables",
            )
        elif _inventory_order(inventory) != _inventory_order(expected):
            block("/localInventory", "Inventory host or group order differs from the rendered plan")
        elif verify_effective:
            digest, core_version = verify_effective_inventory(raw, expected)
            result.update(effectiveInventorySha256=digest, ansibleCoreVersion=core_version)
            if deployment_root is not None:
                descriptor = os.open(
                    deployment_root / "inventory.yml",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600,
                )
                with os.fdopen(descriptor, "wb") as snapshot:
                    snapshot.write(raw)
    except ConfigurationError as exc:
        block("/localInventory/effective", str(exc))
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError):
        block("/localInventory", "Local inventory cannot be validated")


def _check_playbook_targets(mode, payload, inventory, block, result, *, rke2_readiness=False):
    try:
        # Parse committed play declarations, with no Ansible plugin or task execution.
        plays = yaml.load(payload, Loader=_PlaybookYAMLLoader)
        plan = describe_playbook_targets(mode, plays, inventory, rke2_readiness=rke2_readiness)
        result.update(playbookTargeting=plan, playbookTargetingSha256=canonical_digest(plan))
    except ConfigurationError as exc:
        block("/localPlaybook", str(exc))
    except (TypeError, ValueError, RecursionError, yaml.YAMLError):
        block("/localPlaybook", "Cannot parse the committed deployment playbook")
