"""Enterprise v1 assessment evaluation; trust is supplied outside the assessment.

Editable names, URLs, hashes and PASS flags are claims. A trusted backend must
authenticate authorization and evidence semantics before they can earn credit.
The CLI evaluates decisions supplied by a separately configured authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

from jsonschema import Draft202012Validator, FormatChecker

from .errors import ConfigurationError
from .registry import project_root

CATALOGUE_SHA256 = "01edeb1c958ac83727b1d1a229300f3e5e2cc5e52b8f0bb33f05ce31e9abb224"
SCHEMA_SHA256 = "30bca39377ab396a46e8b90d161edcfaad13e479baab7abd769767567a3aaa5d"
EVALUATOR_VERSION = "1.27.0"
EXECUTION_PURPOSE = "staging:execution"
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
ACTOR_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,255}")
WINDOWS = {
    "policy90": timedelta(days=90),
    "ci7": timedelta(days=7),
    "security24": timedelta(hours=24),
    "live30": timedelta(days=30),
    # v1 has no evidence-method discriminator: apply the tighter limit.
    "mixed7_30": timedelta(days=7),
    "review30": timedelta(days=30),
    "providerStanding": timedelta(days=365),
}


def canonical_digest(value: Any) -> str:
    """SHA-256 of UTF-8, sorted keys, compact JSON, no NaN or ASCII escaping."""
    data = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON numeric constant: {value}")


def read_document(path: Path) -> dict:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_DOCUMENT_BYTES + 1)
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise ValueError("Assessment exceeds the 16 MiB size limit")
        result = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        if not isinstance(result, dict):
            raise ValueError("Assessment must be a JSON object")
        return result
    except (OSError, ValueError, RecursionError) as exc:
        raise ConfigurationError(f"Cannot read enterprise assessment: {exc}") from exc


def _time(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None or "T" not in value:
        raise ValueError("An ISO timestamp with timezone is required")
    return result.astimezone(UTC)


_formats = FormatChecker()


@_formats.checks("date-time", raises=(ValueError, TypeError))
def _valid_time(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    _time(value)
    return True


@lru_cache(maxsize=1)
def _framework() -> tuple[dict, Draft202012Validator]:
    root = project_root() / "docs" / "readiness"
    raw = (root / "enterprise-controls.v1.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != CATALOGUE_SHA256:
        raise ConfigurationError("Enterprise catalogue differs from the frozen v1 digest")
    catalogue = json.loads(raw)
    schema_path = root / "enterprise-assessment.schema.json"
    if hashlib.sha256(schema_path.read_bytes()).hexdigest() != SCHEMA_SHA256:
        raise ConfigurationError("Enterprise schema differs from the frozen v1 digest")
    schema = read_document(schema_path)
    Draft202012Validator.check_schema(schema)
    return catalogue, Draft202012Validator(schema, format_checker=_formats)


def _without_approval_refs(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: _without_approval_refs(v)
            for k, v in value.items()
            if not k.lower().endswith("approvalref")
        }
    if isinstance(value, list):
        return [_without_approval_refs(v) for v in value]
    return value


def scope_digest(document: dict) -> str:
    """Pre-test scope binding; approval references are excluded to avoid cycles."""
    return canonical_digest(
        _without_approval_refs(
            {
                key: document[key]
                for key in (
                    "frameworkId",
                    "frameworkVersion",
                    "catalogueSha256",
                    "subject",
                    "approvedObjectives",
                    "conditionalGateDecisions",
                )
            }
        )
    )


def review_digest(document: dict) -> str:
    """Bind approvals to claims, evidence and registers, excluding derived summaries.

    Approval records live in the trusted system. Their references are locators,
    not signed content; changing a locator never changes what must be approved.
    """
    return canonical_digest(
        _without_approval_refs(
            {
                key: value
                for key, value in document.items()
                if key not in {"$schema", "results", "gates", "approvals", "auditTrail"}
            }
        )
    )


def run_authorization_digest(scope_sha256: str, run_id: str, run: dict) -> str:
    """Bind authorization to a procedure, operator, expected outcome and execution window."""
    fields = ("procedureRef", "operatorRef", "expectedOutcome", "windowStart", "windowEnd")
    return canonical_digest({
        "scopeSha256": scope_sha256,
        "runId": run_id,
        **{key: run[key] for key in fields},
    })


def release_approval_digest(review_sha256: str, provenance_sha256: str) -> str:
    """Bind launch approval to the assessed revision and independently verified provenance."""
    return canonical_digest({
        "reviewSha256": review_sha256, "artifactProvenanceSha256": provenance_sha256,
    })


def staging_execution_pins(run: dict) -> list[str]:
    prefix = "stagingExecutionSha256="
    return [line.strip().removeprefix(prefix) for line in run["expectedOutcome"].splitlines()
            if line.strip().startswith(prefix)]


def staging_execution_digest(scope_sha256: str, package: dict) -> str:
    """Bind the scope and the checked package, inventory and release provenance."""
    return canonical_digest({
        "purpose": EXECUTION_PURPOSE,
        "scopeSha256": scope_sha256,
        "inputPackageSha256": package["inputPackageSha256"],
        "inventoryFileSha256": package["inventoryFileSha256"],
        **{key: package[key] for key in (
            "artifactProvenanceSha256", "qualificationValidUntil", "changeAuthority",
            "effectiveInventorySha256", "playbookTargetingSha256",
        ) if key in package},
    })


def audit_record_digest(review_sha256: str, record: dict) -> str:
    """Bind an audit decision to the exact event and the reviewed assessment."""
    return canonical_digest({
        "reviewSha256": review_sha256,
        "event": {key: value for key, value in record.items() if key != "controlledRecordRef"},
    })


def gate_review_digest(review_sha256: str, gate_id: str, gate: dict) -> str:
    """Bind a category review to the exact check time and decision rationale."""
    return canonical_digest({
        "reviewSha256": review_sha256,
        "gateId": gate_id,
        "checkedAt": gate["checkedAt"],
        "rationale": gate["rationale"],
    })


def initialize_enterprise(path: str | Path) -> Path:
    """Copy an unassessed template without overwriting any existing result."""
    _framework()
    target = Path(path)
    raw = (project_root() / "docs/readiness/enterprise-assessment.template.json").read_bytes()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as stream:
        stream.write(raw)
    return target.resolve()


@dataclass(frozen=True)
class Approval:
    actor_ref: str
    approved_at: datetime
    expires_at: datetime


class AssuranceBackend(Protocol):
    """Implemented by a controlled, independently configured integration.

    Never construct this from the assessment. Resolve current approval state,
    identity, role/authority, revocation and exact purpose/payload binding in the
    authenticated system. Return None on any uncertainty. For control purposes,
    approve only after inspecting all cumulative maturity requirements and real
    methods/outcomes (static checks cannot stand in for live qualification).
    """

    def approval(
        self, reference: str, *, purpose: str, payload_sha256: str, now: datetime
    ) -> Approval | None: ...

    def evidence(self, uri: str, *, sha256: str) -> bytes | None:
        """Fetch only authorized controlled locations; enforce network/access limits."""
        ...


def resolve_approval(
    backend: AssuranceBackend | None,
    reference: str | None,
    *,
    purpose: str,
    payload_sha256: str,
    now: datetime,
) -> Approval | None:
    """Resolve current decision state and check validity at the supplied time."""
    if not reference or backend is None:
        return None
    try:
        decision = backend.approval(
            reference, purpose=purpose, payload_sha256=payload_sha256, now=now
        )
        if (
            decision is not None
            and decision.actor_ref.strip()
            and decision.approved_at.utcoffset() is not None
            and decision.expires_at.utcoffset() is not None
            and decision.approved_at <= now < decision.expires_at
        ):
            return decision
    except Exception:  # An unavailable authority or malformed response denies credit.
        return None
    return None


@dataclass(frozen=True)
class ControlDecision:
    control_id: str
    category: str
    claimed_level: int | None
    earned_level: int
    state: str
    owner: str | None
    evidence_refs: tuple[str, ...]
    reviewer_approval_ref: str | None
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class EnterpriseAssessment:
    evaluator_version: str
    catalogue_sha256: str
    evaluated_at: str
    subject_sha256: str | None
    review_sha256: str | None
    verified_points: float
    maximum: int
    assessed_controls: int
    category_scores: dict[str, float]
    gates: dict[str, str]
    production_decision: str
    controls: tuple[ControlDecision, ...]
    errors: tuple[str, ...]
    artifact_provenance_sha256: str | None = None
    release_approval_sha256: str | None = None
    committed_source_verified: bool = False

    @property
    def complete(self) -> bool:
        return (
            not self.errors
            and self.verified_points == 100
            and self.production_decision == "APPROVED"
            and all(status == "PASS" for status in self.gates.values())
        )

    def to_dict(self) -> dict:
        return {**asdict(self), "complete": self.complete}


def _recovery_run(record: dict) -> bool:
    from .recovery import recovery_manifest_pins

    return bool(recovery_manifest_pins(record))


class _Evaluation:
    def __init__(
        self, document: dict, root: Path, now: datetime, backend: AssuranceBackend | None
    ) -> None:
        self.doc, self.root, self.now, self.backend = document, root.resolve(), now, backend
        self.subject = scope_digest(document)
        self.review = review_digest(document)
        self.errors: list[str] = []
        self.evidence_errors: dict[str, list[str]] = {}
        self.evidence_review_times: dict[str, datetime] = {}
        self.evidence_runs: dict[str, str] = {}
        self.recovery_evidence: set[str] = set()
        self.cutover_evidence: set[str] = set()
        self.ha04_evidence: set[str] = set()
        self.pki_image_evidence: set[str] = set()
        self.deployment_transcripts: dict[str, tuple[str, int]] = {}
        self.deployment_ssh_files: dict[str, tuple[str, int]] = {}
        self.deployment_target_files: dict[str, set[tuple[str, int]]] = {}
        self.evidence_bytes: dict[str, int] = {}
        self.control_review_times: dict[str, datetime] = {}
        self.pre_run_review_at: datetime | None = None
        self.run_approvals: dict[str, Approval | None] = {}
        self.staging_package_errors: dict[str, str | None] = {}

    def approval(
        self,
        reference: str | None,
        purpose: str,
        *,
        scope: bool = False,
        payload_sha256: str | None = None,
        after: datetime | None = None,
        author: str | None = None,
        valid_at: datetime | None = None,
    ) -> Approval | None:
        result = resolve_approval(
            self.backend,
            reference,
            purpose=purpose,
            payload_sha256=payload_sha256 or (self.subject if scope else self.review),
            now=self.now if valid_at is None else valid_at,
        )
        if result is None or (after is not None and result.approved_at < after):
            return None
        return None if result.actor_ref == author else result

    def evidence(self, ref: str) -> list[str]:
        if ref in self.evidence_errors:
            return self.evidence_errors[ref]
        errors: list[str] = []
        self.evidence_errors[ref] = errors
        record = self.doc["evidence"].get(ref)
        if record is None:
            errors.append(f"Unresolved evidence: {ref}")
            return errors
        observed, collected, expires = (
            _time(record[k]) for k in ("observedAt", "collectedAt", "expiresAt")
        )
        if not observed <= collected <= self.now < expires:
            errors.append(f"Invalid evidence chronology/expiry: {ref}")
        if self.now - observed > WINDOWS[record["freshnessPolicy"]]:
            errors.append(f"Stale evidence: {ref}")
        if record["subjectBindingSha256"] != self.subject:
            errors.append(f"Wrong evidence subject: {ref}")
        if record["isSynthetic"]:
            errors.append(f"Synthetic evidence cannot prove enterprise readiness: {ref}")
        try:
            if record["locationKind"] == "BUNDLE_RELATIVE":
                name = record["location"]
                relative = PurePosixPath(name)
                if (
                    relative.is_absolute()
                    or ".." in relative.parts
                    or "\\" in name
                    or ":" in name
                    or not relative.parts
                ):
                    raise ValueError("unsafe evidence path")
                path = self.root / name
                if not path.resolve(strict=True).is_relative_to(self.root) or not path.is_file():
                    raise ValueError("evidence is outside bundle or not a regular file")
                # Reject links even if they currently point inside the bundle.
                if any(p.is_symlink() for p in [path, *path.parents] if p != self.root):
                    raise ValueError("linked evidence path")
                with path.open("rb") as stream:
                    raw = stream.read(MAX_EVIDENCE_BYTES + 1)
            else:
                raw = (
                    self.backend.evidence(record["location"], sha256=record["sha256"])
                    if self.backend
                    else None
                )
            if (
                not isinstance(raw, bytes)
                or not raw
                or len(raw) > MAX_EVIDENCE_BYTES
                or hashlib.sha256(raw).hexdigest() != record["sha256"]
            ):
                raise ValueError("evidence missing, empty, too large or digest mismatch")
            self._check_replayable_evidence(raw, ref, observed)
            self.evidence_bytes[ref] = len(raw)
        except Exception:
            errors.append(f"Evidence content verification failed: {ref}")
        review = self.approval(
            record["reviewApprovalRef"], f"evidence:{ref}",
            after=collected, author=record["collectorRef"],
        )
        if review is None:
            errors.append(f"Evidence lacks authenticated independent review: {ref}")
        elif not errors:
            self.evidence_review_times[ref] = review.approved_at
        return errors

    def _check_replayable_evidence(self, raw: bytes, ref: str, observed: datetime) -> None:
        from .internal_https import cutover_evidence_run
        from .pki_runtime import pki_evidence_run
        from .recovery import recovery_evidence_run, verify_recovery_objectives
        from .rke2_ha04 import evidence_run
        from .staging_deployment import deployment_evidence_run

        runs = self.doc["verificationRuns"]
        launch = self.doc["subject"]["assuranceClaim"] == "PRODUCTION_LAUNCH"
        recovery = recovery_evidence_run(raw, runs, now=self.now)
        deployment = deployment_evidence_run(raw, runs) if recovery is None else None
        ha04 = evidence_run(
            raw, runs, self.doc["subject"]["configSha256"],
            objectives=self.doc["approvedObjectives"],
            require_bound=launch,
        )
        pki = pki_evidence_run(raw, runs, self.doc["subject"]["configSha256"])
        artifact = recovery or deployment or ha04 or pki or cutover_evidence_run(
            raw, runs, require_trust_binding=launch,
            objectives=self.doc["approvedObjectives"] if launch else None,
        )
        if artifact is None:
            return
        run = artifact["run"]
        run_id = run["runId"]
        planned = runs.get(run_id)
        started = _time(artifact["startedAt"])
        if (
            planned is None
            or run["subjectBindingSha256"] != self.subject
            or ref not in planned["evidenceRefs"]
            or observed != _time(artifact["finishedAt"])
            or run["authorizationSha256"] != run_authorization_digest(self.subject, run_id, planned)
            or run["windowStart"] != planned["windowStart"]
            or run["windowEnd"] != planned["windowEnd"]
            or not _time(planned["startedAt"]) <= started <= observed
            or observed > _time(planned["finishedAt"])
            or planned["result"] != "PASS" or not artifact["passed"]
        ):
            raise ValueError("replayed evidence does not match the assessment run")
        if recovery is not None:
            if self.doc["evidence"][ref]["controlIds"] != ["DR-08"]:
                raise ValueError("recovery replay evidence supports only DR-08")
            if not recovery["integrityRunBound"] and launch:
                raise ValueError("launch recovery requires a run-bound snapshot integrity receipt")
            if recovery["sourceIdentity"] != self.doc["subject"]["deploymentProfileId"]:
                raise ValueError("recovery replay evidence is from another deployment")
            verify_recovery_objectives(
                recovery, self.doc["approvedObjectives"], planned["procedureRef"],
            )
            self.recovery_evidence.add(ref)
        elif deployment is not None:
            if not set(self.doc["evidence"][ref]["controlIds"]) <= {"CFG-07", "EVD-01", "EVD-02"}:
                raise ValueError("deployment receipt is limited to targeting and evidence controls")
            self.deployment_transcripts[ref] = (
                deployment["transcriptSha256"], deployment["transcriptBytes"],
            )
            if "sshKnownHostsSha256" in deployment:
                self.deployment_ssh_files[ref] = (
                    deployment["sshKnownHostsSha256"], deployment["sshKnownHostsBytes"],
                )
            if "inventoryFileBytes" in deployment:
                self.deployment_target_files[ref] = {
                    (deployment["inventoryFileSha256"], deployment["inventoryFileBytes"]),
                    (deployment["playbookTargetingSha256"], deployment["playbookTargetingBytes"]),
                }
        elif ha04 is not None:
            if self.doc["evidence"][ref]["controlIds"] != ["HA-04"]:
                raise ValueError("RKE2 fault replay evidence supports only HA-04")
            self.ha04_evidence.add(ref)
        elif pki is not None:
            evidence = self.doc["evidence"][ref]
            if (
                evidence["controlIds"] != ["PKI-14"]
                or evidence["collectorRef"] != planned["operatorRef"]
                or evidence["procedureRef"] != planned["procedureRef"]
            ):
                raise ValueError("PKI image evidence differs from the approved PKI-14 run scope")
            run_start, run_end = (_time(planned[key]) for key in ("startedAt", "finishedAt"))
            window_start, window_end = (_time(planned[key]) for key in ("windowStart", "windowEnd"))
            if (
                not window_start <= run_start <= run_end <= min(self.now, window_end)
                or not staging_execution_pins(planned)
                or self._run_authorization_errors(run_id, planned, run_start, window_start,
                                                  window_end)
            ):
                raise ValueError("PKI image evidence lacks authenticated staging run authorization")
            self.pki_image_evidence.add(ref)
        else:
            self.cutover_evidence.add(ref)
        self.evidence_runs[ref] = run_id

    def _staging_package_error(self, record, run_approval, window_end):
        launch = self.doc["subject"]["assuranceClaim"] == "PRODUCTION_LAUNCH"
        package = record.get("stagingExecution")
        pins = staging_execution_pins(record)
        if not (launch or package is not None or pins):
            return None
        if package is None or (launch and "artifactProvenanceSha256" not in package):
            return "Run lacks a staging package approval binding"
        if launch and "effectiveInventorySha256" not in package:
            return "Run lacks the verified effective Ansible inventory digest"
        if launch and "playbookTargetingSha256" not in package:
            return "Run lacks the committed playbook targeting digest"
        deadline = package.get("qualificationValidUntil")
        if launch and deadline is None:
            return "Run lacks the signed qualification deadline"
        if deadline is not None and (
            "artifactProvenanceSha256" not in package or _time(deadline) < window_end
        ):
            return "Signed qualification does not cover the approved run window"
        digest = staging_execution_digest(self.subject, package)
        if pins != [digest]:
            return "Run pin does not match the staged package approval"
        if run_approval is None:
            return "Run cannot establish the package-to-run approval order"
        authority = package.get("changeAuthority")
        if launch and authority is None:
            return "Run lacks the approved change authority assignment"
        if authority is not None:
            approvers = {authority["actorRef"], authority["deputyRef"]}
            if len(approvers) != 2 or run_approval.actor_ref not in approvers:
                return "Run decision was issued outside the approved change authority"
        package_approval = self.approval(
            package["approvalRef"], EXECUTION_PURPOSE, payload_sha256=digest,
            valid_at=run_approval.approved_at,
        )
        if (
            package_approval is None or package_approval.expires_at < window_end
            or self.pre_run_review_at is None
            or self.pre_run_review_at > package_approval.approved_at
        ):
            return "Run lacks prior authenticated staging package approval"
        if authority is not None and package_approval.actor_ref not in approvers:
            return "Package decision was issued outside the approved change authority"
        return None

    def _run_authorization_errors(self, ref, record, start, window_start, window_end):
        errors = []
        if ref not in self.run_approvals:
            self.run_approvals[ref] = self.approval(
                record["authorizationRef"], f"run:{ref}",
                payload_sha256=run_authorization_digest(self.subject, ref, record),
                valid_at=window_start,
                author=record["operatorRef"],
            )
        authorization = self.run_approvals[ref]
        if (
            authorization is None
            or authorization.approved_at > window_start
            or authorization.expires_at < window_end
        ):
            errors.append(f"Run lacks prior authenticated authorization: {ref}")
        if self.pre_run_review_at is None or self.pre_run_review_at > start:
            errors.append(f"Run lacks timely scope, objective and applicability reviews: {ref}")
        elif authorization is not None and self.pre_run_review_at > authorization.approved_at:
            errors.append(f"Run was authorized before its prerequisite reviews: {ref}")
        if ref not in self.staging_package_errors:
            self.staging_package_errors[ref] = self._staging_package_error(
                record, authorization, window_end,
            )
        if package_error := self.staging_package_errors[ref]:
            errors.append(f"{package_error}: {ref}")
        return errors

    def run(self, ref: str, control_id: str | None = None) -> list[str]:
        from .internal_https import approved_capture_digest
        from .pki_binding import approved_pki_capture
        from .rke2_ha04 import approved_policy
        from .staging_deployment import deployment_pins

        record = self.doc["verificationRuns"].get(ref)
        if record is None:
            return [f"Unresolved verification run: {ref}"]
        errors = []
        try:
            capture_required = approved_capture_digest(record) is not None
        except ConfigurationError:
            capture_required = False
            errors.append(f"Invalid HTTPS capture policy pin: {ref}")
        try:
            fault_required = approved_policy(record) is not None
        except ConfigurationError:
            fault_required = False
            errors.append(f"Invalid RKE2 backend fault policy pin: {ref}")
        try:
            pki_required = approved_pki_capture(record) is not None
        except ConfigurationError:
            pki_required = False
            errors.append(f"Invalid PKI image capture policy pin: {ref}")
        if pki_required and (
            control_id not in (None, "PKI-14") or capture_required or fault_required
            or _recovery_run(record) or deployment_pins(record)
            or not staging_execution_pins(record)
        ):
            errors.append(f"PKI image capture requires a dedicated staging PKI-14 run: {ref}")
        start, finish = _time(record["startedAt"]), _time(record["finishedAt"])
        window_start, window_end = _time(record["windowStart"]), _time(record["windowEnd"])
        if record["result"] != "PASS":
            errors.append(f"Verification run did not pass: {ref}")
        if not start <= finish <= self.now:
            errors.append(f"Invalid verification chronology: {ref}")
        if not window_start <= start <= finish <= window_end or window_start >= window_end:
            errors.append(f"Verification run falls outside its approved window: {ref}")
        if record["subjectBindingSha256"] != self.subject:
            errors.append(f"Wrong verification subject: {ref}")
        errors.extend(self._run_authorization_errors(ref, record, start, window_start, window_end))
        covered = False
        replayed_recovery = False
        replayed_cutover = False
        replayed_ha04 = False
        replayed_pki = False
        deployment_transcripts = set()
        deployment_ssh_files = set()
        deployment_target_files = set()
        reviewed_artifacts = set()
        for evidence_ref in record["evidenceRefs"]:
            evidence_errors = self.evidence(evidence_ref)
            errors.extend(evidence_errors)
            evidence = self.doc["evidence"].get(evidence_ref)
            bound_run = self.evidence_runs.get(evidence_ref)
            if bound_run is not None and bound_run != ref:
                errors.append(f"Run-bound evidence does not support the claimed run: {ref}")
                continue
            if evidence and (
                evidence["procedureRef"] != record["procedureRef"]
                or not start <= _time(evidence["observedAt"]) <= finish
            ):
                errors.append(f"Run/evidence procedure or chronology mismatch: {ref}")
            elif evidence and not evidence_errors:
                if evidence_ref in self.deployment_transcripts:
                    deployment_transcripts.add(self.deployment_transcripts[evidence_ref])
                    if evidence_ref in self.deployment_ssh_files:
                        deployment_ssh_files.add(self.deployment_ssh_files[evidence_ref])
                    deployment_target_files.update(
                        self.deployment_target_files.get(evidence_ref, ())
                    )
                else:
                    reviewed_artifacts.add((evidence["sha256"], self.evidence_bytes[evidence_ref]))
                replayed_cutover |= evidence_ref in self.cutover_evidence
                replayed_ha04 |= evidence_ref in self.ha04_evidence
                replayed_pki |= evidence_ref in self.pki_image_evidence
                if control_id in evidence["controlIds"]:
                    covered = True
                    replayed_recovery |= evidence_ref in self.recovery_evidence
        # A run may collect different observations for different controls. Every
        # observation must remain valid, but only one must cover this control.
        if control_id is not None and not covered:
            errors.append(f"Verification run lacks evidence for control: {ref}/{control_id}")
        if control_id == "DR-08" and _recovery_run(record) and not replayed_recovery:
            errors.append(f"Recovery run lacks replayed RTO/RPO evidence: {ref}")
        if fault_required and not replayed_ha04:
            errors.append(f"RKE2 backend fault run lacks replayed HA-04 evidence: {ref}")
        if capture_required and not replayed_cutover:
            errors.append(f"HTTPS run lacks replayed cutover evidence: {ref}")
        if pki_required and not replayed_pki:
            errors.append(f"PKI run lacks replayed image and issuer evidence: {ref}")
        if deployment_pins(record) and (
            not deployment_transcripts or not deployment_transcripts <= reviewed_artifacts
        ):
            errors.append(
                f"Deployment run lacks its replayed receipt and reviewed transcript: {ref}"
            )
        if not deployment_ssh_files <= reviewed_artifacts:
            errors.append(
                f"Deployment run lacks its independently reviewed SSH host-key file: {ref}"
            )
        if not deployment_target_files <= reviewed_artifacts:
            errors.append(
                f"Deployment run lacks independently reviewed inventory or targeting bytes: {ref}"
            )
        return errors

    def control(self, catalogue: dict, scope_approval: Approval | None) -> ControlDecision:
        from .rke2_ha04 import has_approved_budgets

        cid = catalogue["id"]
        record = self.doc["controls"][cid]
        errors: list[str] = []
        level = record["maturityLevel"] or 0
        failed = record["state"] == "FAILED" or any(
            c["status"] == "FAIL" for c in record["criteriaResults"].values()
        )
        if failed:
            errors.append(
                "An observed acceptance failure earns zero until corrected and reverified"
            )
        if level:
            if scope_approval is None:
                errors.append("Scope/objectives/applicability lack authenticated pre-test approval")
            for field in ("accountableOwnerRef", "implementationAuthorRef"):
                if not record[field] or not record[field].strip():
                    errors.append(f"Missing {field}")
            if record["subjectBindingSha256"] != self.subject:
                errors.append("Control subject does not match frozen scope")
            if not record["evidenceRefs"]:
                errors.append("No cumulative maturity evidence")
            latest_evidence_review = None
            for ref in record["evidenceRefs"]:
                errors.extend(self.evidence(ref))
                evidence = self.doc["evidence"].get(ref)
                evidence_reviewed = self.evidence_review_times.get(ref)
                if evidence_reviewed and (
                    latest_evidence_review is None or evidence_reviewed > latest_evidence_review
                ):
                    latest_evidence_review = evidence_reviewed
                if evidence and (
                    cid not in evidence["controlIds"]
                    or (
                        scope_approval
                        and scope_approval.approved_at > _time(evidence["observedAt"])
                    )
                ):
                    errors.append(f"Evidence coverage/pre-test scope approval mismatch: {ref}")
                if (
                    evidence
                    and self.now - _time(evidence["observedAt"])
                    > WINDOWS[catalogue["freshnessPolicy"]]
                ):
                    errors.append(f"Evidence exceeds control freshness limit: {ref}")
            # A trusted domain decision is needed even for approved definition or
            # implementation credit; existence of a file proves neither.
            review = self.approval(
                record["reviewerApprovalRef"],
                f"control:{cid}:level:{level}",
                author=record["implementationAuthorRef"],
            )
            if review is None or review.actor_ref in {
                record["accountableOwnerRef"], record["verifierRef"],
            }:
                errors.append("No authenticated independent cumulative maturity review")
            elif latest_evidence_review and review.approved_at < latest_evidence_review:
                errors.append("Control review predates authenticated evidence review")
            if level >= 3:
                require_ha04 = cid == "HA-04" and (
                    has_approved_budgets(self.doc["approvedObjectives"])
                    or self.ha04_evidence.intersection(record["evidenceRefs"])
                )
                if not record["verificationRunRefs"]:
                    errors.append("No executed verification runs")
                for ref in record["verificationRunRefs"]:
                    errors.extend(self.run(ref, cid))
                for criterion in record["criteriaResults"].values():
                    if criterion["status"] != "PASS" or not criterion["observedResult"]:
                        errors.append("Not every acceptance criterion has an observed pass")
                    if not criterion["evidenceRefs"] or not set(criterion["evidenceRefs"]) <= set(
                        record["evidenceRefs"]
                    ):
                        errors.append("Criterion evidence is absent from control evidence")
                    if criterion["verificationRef"] not in record["verificationRunRefs"]:
                        errors.append("Criterion run is absent from control verification")
                    elif not set(criterion["evidenceRefs"]) <= set(
                        self.doc["verificationRuns"]
                        .get(criterion["verificationRef"], {})
                        .get("evidenceRefs", [])
                    ):
                        errors.append("Criterion evidence is absent from its verification run")
                    if (
                        cid == "DR-08"
                        and _recovery_run(self.doc["verificationRuns"].get(
                            criterion["verificationRef"], {}
                        ))
                        and not self.recovery_evidence.intersection(criterion["evidenceRefs"])
                    ):
                        errors.append("Recovery criterion lacks replayed RTO/RPO evidence")
                    if require_ha04 and not any(
                        ref in self.ha04_evidence
                        and self.evidence_runs[ref] == criterion["verificationRef"]
                        for ref in criterion["evidenceRefs"]
                    ):
                        errors.append("HA-04 criterion lacks replayed fault evidence")
                    if cid == "PKI-14" and criterion["evidenceRefs"] and all(
                        ref in self.pki_image_evidence for ref in criterion["evidenceRefs"]
                    ):
                        errors.append("PKI-14 requires evidence beyond image and issuer identity")
                if not record["verifiedAt"]:
                    errors.append("Missing verification timestamp")
                elif not _time(record["verifiedAt"]) <= self.now:
                    errors.append("Future verification timestamp")
                else:
                    verified = _time(record["verifiedAt"])
                    if review and review.approved_at < verified:
                        errors.append("Control review predates verification")
                    if any(
                        _time(self.doc["evidence"][ref]["collectedAt"]) > verified
                        for ref in record["evidenceRefs"] if ref in self.doc["evidence"]
                    ):
                        errors.append("Control verified before referenced evidence was collected")
                    if self.now - verified > WINDOWS[catalogue["freshnessPolicy"]]:
                        errors.append("Control verification is stale")
                    for ref in record["verificationRunRefs"]:
                        run = self.doc["verificationRuns"].get(ref)
                        if run and _time(run["finishedAt"]) > verified:
                            errors.append("Control verified before run completion")
            if level == 4:
                times = [record[k] for k in ("verifiedAt", "reviewedAt", "nextReviewDueAt")]
                if not all(times):
                    errors.append("Missing control assurance timestamps")
                else:
                    verified, reviewed, due = map(_time, times)
                    if not verified <= reviewed <= self.now < due:
                        errors.append("Invalid control review chronology/expiry")
                    if self.now - reviewed > timedelta(days=30):
                        errors.append("Independent review is stale")
                    if review and review.approved_at < reviewed:
                        errors.append("Review predates assurance")
        if record["state"] == "BLOCKED" and not record["blockedReason"]:
            errors.append("Blocked control has no reason")
        for finding in self.doc["findings"]:
            if cid in finding["controlIds"] and finding["state"] != "CLOSED":
                errors.append(f"Unresolved finding: {finding['id']}")
        for exception in self.doc["exceptions"]:
            if cid in exception["controlIds"] and exception["state"] != "CLOSED":
                errors.append(f"Unresolved criterion exception: {exception['id']}")
        known_findings = {f["id"] for f in self.doc["findings"]}
        if not set(record["findingRefs"]) <= known_findings:
            errors.append("Unresolved finding reference")
        if record["exceptionRef"] and record["exceptionRef"] not in {
            e["id"] for e in self.doc["exceptions"]
        }:
            errors.append("Unresolved exception reference")
        if level == 4 and not errors and review is not None:
            self.control_review_times[cid] = review.approved_at
        return ControlDecision(
            cid,
            catalogue["category"],
            record["maturityLevel"],
            0 if errors or failed else level,
            record["state"],
            record["accountableOwnerRef"],
            tuple(record["evidenceRefs"]),
            record["reviewerApprovalRef"],
            tuple(dict.fromkeys(errors)),
        )


def evaluate_enterprise(
    path: str | Path, *, now: datetime | None = None, backend: AssuranceBackend | None = None,
    provenance_inputs: str | Path | None = None, source_checkout: str | Path | None = None,
) -> EnterpriseAssessment:
    """Recompute, never edit, a v1 assessment. Missing trust always denies credit."""
    moment = now or datetime.now(UTC)
    if moment.tzinfo is None:
        raise ConfigurationError("Evaluation time must have a timezone")
    moment = moment.astimezone(UTC)
    catalogue, validator = _framework()
    document = read_document(Path(path))
    errors = [
        "/".join(map(str, e.absolute_path)) + ": " + e.message
        for e in validator.iter_errors(document)
    ]
    categories = {c["id"]: 0.0 for c in catalogue["categories"]}
    gates = {g["id"]: "UNKNOWN" for g in catalogue["releaseGates"]}
    if errors:
        return EnterpriseAssessment(
            EVALUATOR_VERSION,
            CATALOGUE_SHA256,
            moment.isoformat(),
            None,
            None,
            0,
            100,
            0,
            categories,
            gates,
            "NOT_APPROVED",
            (),
            tuple(errors),
        )
    evaluation = _Evaluation(document, Path(path).parent, moment, backend)
    subject = document["subject"]
    launch = subject["assuranceClaim"] == "PRODUCTION_LAUNCH"
    source_verified = False
    runtime_lock = None
    if source_checkout is not None:
        from .release_originals import RUNTIME_LOCK_PATH
        from .staging_source import compare_subject_source

        blobs = {RUNTIME_LOCK_PATH: b""} if launch and provenance_inputs is not None else None
        try:
            _, mismatches = compare_subject_source(
                Path(source_checkout), subject, requested_blobs=blobs,
            )
        except ConfigurationError as exc:
            errors.append(f"Release source verification failed: {exc}")
        else:
            source_verified = not mismatches
            if source_verified and blobs is not None:
                runtime_lock = blobs[RUNTIME_LOCK_PATH]
            for key in mismatches:
                errors.append(f"Committed release source fingerprint mismatch: {key}")
    provenance_digest = None
    release_digest = None
    qualification_finish, qualification_deadline = None, None
    if provenance_inputs is not None:
        from .staging_provenance import verify_staging_provenance

        try:
            report = verify_staging_provenance(
                subject, Path(provenance_inputs), now=now, runtime_lock=runtime_lock,
            )
            qualification = report.get("qualification")
            if launch and qualification is None:
                raise ConfigurationError(
                    "Production launch requires a signed qualification receipt"
                )
            if qualification is not None:
                qualification_finish = _time(qualification["finishedAt"])
                qualification_deadline = _time(qualification["freshnessExpiresAt"])
            provenance_digest = canonical_digest(report)
            if launch:
                release_digest = release_approval_digest(evaluation.review, provenance_digest)
        except ConfigurationError as exc:
            errors.append(f"Release provenance verification failed: {exc}")
    scope_approval = evaluation.approval(
        document["subject"]["scopeApprovalRef"], "scope", scope=True
    )
    objective_approvals = {
        key: evaluation.approval(value["ownerApprovalRef"], f"objective:{key}", scope=True)
        for key, value in document["approvedObjectives"].items()
    }
    applicability_approvals = {
        cid: evaluation.approval(record["reviewApprovalRef"], f"applicability:{cid}", scope=True)
        if type(record["active"]) is bool and record["rationale"] else None
        for cid, record in document["conditionalGateDecisions"].items()
    }
    pre_run_approvals = [
        scope_approval, *objective_approvals.values(), *applicability_approvals.values()
    ]
    if all(approval is not None for approval in pre_run_approvals):
        evaluation.pre_run_review_at = max(
            approval.approved_at for approval in pre_run_approvals if approval is not None
        )
    decisions = tuple(
        evaluation.control(control, scope_approval) for control in catalogue["controls"]
    )
    by_id = {c.control_id: c for c in decisions}
    for control in decisions:
        categories[control.category] += control.earned_level / 4
    points = sum(c.earned_level for c in decisions) / 4
    gate_approvals = []
    for gate in catalogue["releaseGates"]:
        required = list(gate["mandatoryControlIds"])
        unknown = False
        for cid in gate["conditionalControlIds"]:
            decision = document["conditionalGateDecisions"][cid]
            if applicability_approvals[cid] is None:
                unknown = True
            elif decision["active"]:
                required.append(cid)
        failed = any(
            by_id[cid].state in {"FAILED", "STALE"} or by_id[cid].limitations for cid in required
        )
        gates[gate["id"]] = (
            "FAIL"
            if failed
            else (
                "UNKNOWN"
                if unknown or any(by_id[c].earned_level != 4 for c in required)
                else "PASS"
            )
        )
        stored = document["gates"][gate["id"]]
        if gates[gate["id"]] == "PASS":
            checked = _time(stored["checkedAt"]) if stored["checkedAt"] else None
            latest_required_review = max(evaluation.control_review_times[cid] for cid in required)
            approval = evaluation.approval(
                stored["reviewApprovalRef"], f"gate:{gate['id']}", after=checked,
                payload_sha256=gate_review_digest(evaluation.review, gate["id"], stored),
            )
            if (
                checked is None
                or checked < latest_required_review
                or checked > moment
                or not stored["rationale"]
                or approval is None
            ):
                gates[gate["id"]] = "UNKNOWN"
            else:
                gate_approvals.append(approval)
        if stored["status"] != gates[gate["id"]]:
            errors.append(f"Stored gate status differs from recomputed decision: {gate['id']}")
    # Inspect unused records too: hiding a failed/changed record by removing its
    # reference must not silently turn a previously failed assessment green.
    for ref in document["evidence"]:
        errors.extend(evaluation.evidence(ref))
    for ref, run in document["verificationRuns"].items():
        covered = {
            cid
            for evidence_ref in run["evidenceRefs"]
            for cid in document["evidence"].get(evidence_ref, {}).get("controlIds", [])
        }
        if not covered:
            errors.append(f"Verification run has no resolvable coverage: {ref}")
        errors.extend(evaluation.run(ref))
    for kind in ("findings", "exceptions", "changeImpactReviews", "auditTrail"):
        records = document[kind]
        ids = [r["id"] for r in records]
        if len(ids) != len(set(ids)):
            errors.append(f"Duplicate IDs in {kind}")
    # Closure needs real inspectable evidence and an authenticated disposition.
    for kind in ("findings", "exceptions"):
        for record in document[kind]:
            if record["state"] == "CLOSED":
                for ref in record["closureEvidenceRefs"]:
                    errors.extend(evaluation.evidence(ref))
                if not evaluation.approval(
                    record["closureApprovalRef"],
                    f"closure:{kind}:{record['id']}",
                    after=_time(record["closedAt"]),
                ):
                    errors.append(f"Unauthenticated closure: {record['id']}")
            elif kind == "exceptions" or record["severity"] in {"P0", "P1"}:
                errors.append(f"Unresolved {kind}: {record['id']}")
    for record in document["changeImpactReviews"]:
        affected, unaffected = (
            set(record["affectedControlIds"]),
            set(record["unaffectedControlIds"]),
        )
        if (
            affected & unaffected
            or affected | unaffected != set(by_id)
            or record["currentSubjectSha256"] != evaluation.subject
            or record["previousSubjectSha256"] == evaluation.subject
        ):
            errors.append(f"Invalid change-impact scope/coverage: {record['id']}")
        for ref in record["evidenceRefs"]:
            errors.extend(evaluation.evidence(ref))
        if not evaluation.approval(
            record["reviewApprovalRef"], f"change:{record['id']}", after=_time(record["reviewedAt"])
        ):
            errors.append(f"Unauthenticated change-impact review: {record['id']}")
    for record in document["auditTrail"]:
        approval = evaluation.approval(
            record["controlledRecordRef"], f"audit:{record['id']}",
            payload_sha256=audit_record_digest(evaluation.review, record),
            after=_time(record["at"]),
        )
        if (
            _time(record["at"]) > moment
            or record["subjectBindingSha256"] != evaluation.subject
            or approval is None
            or approval.actor_ref != record["actorRef"]
        ):
            errors.append(f"Unverified audit record: {record['id']}")
    immutable = (
        isinstance(subject["gitCommit"], str)
        and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", subject["gitCommit"])
        and subject["workingTreePatchSha256"] is None
    )
    # A numeric 100 or approval is a final claim, never a summary-only shortcut.
    final = points == 100 and all(v == "PASS" for v in gates.values()) and not errors
    if final:
        if not immutable or document["assessmentState"] != "FINAL":
            errors.append("Final assurance requires an immutable committed FINAL subject")
        for key in (
            "configSha256",
            "deploymentResourcesSha256",
            "pipelineDefinitionSha256",
            "packagingDefinitionSha256",
        ):
            if not re.fullmatch(r"[a-f0-9]{64}", subject[key] or ""):
                errors.append(f"Invalid final subject digest: {key}")
        artifact_ids = [a["artifactId"] for a in subject["releaseArtifacts"]]
        if len(artifact_ids) != len(set(artifact_ids)):
            errors.append("Duplicate release artifact identity")
        for artifact in subject["releaseArtifacts"]:
            if (
                not re.fullmatch(r"[a-f0-9]{64}", artifact["sha256"])
                or not artifact["provenanceRef"]
            ):
                errors.append(f"Incomplete release artifact identity: {artifact['artifactId']}")
        if launch and release_digest is None:
            errors.append(
                "Final production launch requires independently verified release provenance"
            )
        if launch and not source_verified:
            errors.append("Final production launch requires verification of the committed source")
        latest_control_review = max(evaluation.control_review_times.values())
        latest_review = max(latest_control_review, *(a.approved_at for a in gate_approvals))
        if launch and qualification_finish is not None:
            latest_review = max(latest_review, qualification_finish)
        owners = {c["accountableOwnerRef"] for c in document["controls"].values()}
        implementers = {c["implementationAuthorRef"] for c in document["controls"].values()}
        verifiers = {c["verifierRef"] for c in document["controls"].values()}
        release_time = (now or datetime.now(UTC)) if launch else moment
        payload = release_digest if launch else evaluation.review
        if payload is not None and (not launch or source_verified):
            for role, record in document["approvals"].items():
                approval = evaluation.approval(
                    record["approvalRecordRef"] if record else None,
                    f"release:{role}",
                    after=latest_review,
                    payload_sha256=payload,
                    valid_at=release_time,
                )
                if (
                    approval is None
                    or record["actorRef"] != approval.actor_ref
                    or record["subjectBindingSha256"] != evaluation.subject
                    or _time(record["approvedAt"]) != approval.approved_at
                ):
                    errors.append(f"Missing/mismatched authenticated release approval: {role}")
                if (
                    role == "independentAssessor"
                    and approval
                    and approval.actor_ref in (owners | implementers | verifiers)
                ):
                    errors.append("Release assessor was a control owner, implementer or verifier")
        if len({r["actorRef"] for r in document["approvals"].values() if r}) < 2:
            errors.append("Release lacks separation of duties")
    if qualification_deadline is not None and (now or datetime.now(UTC)) >= qualification_deadline:
        errors.append("Signed qualification expired during assessment")
        provenance_digest = None
        release_digest = None
    stored = document["results"]
    if stored["verifiedPoints"] != points:
        errors.append(
            f"Stored verifiedPoints {stored['verifiedPoints']} differs from computed {points}"
        )
    if stored["assessmentScore"] is not None and stored["assessmentScore"] != points:
        errors.append("Stored assessmentScore differs from computed credit")
    expected_counts = {
        "assessedControls": sum(c.state != "NOT_ASSESSED" for c in decisions),
        "unassessedControls": sum(c.state == "NOT_ASSESSED" for c in decisions),
        "assuredControls": sum(c.earned_level == 4 for c in decisions),
        "failedControls": sum(c.state == "FAILED" for c in decisions),
        "blockedControls": sum(c.state == "BLOCKED" for c in decisions),
        "staleControls": sum(c.state == "STALE" for c in decisions),
    }
    for key, value in expected_counts.items():
        if stored[key] != value:
            errors.append(f"Stored {key} differs from computed count {value}")
    if points == 100 and not all(v == "PASS" for v in gates.values()):
        errors.append("100 requires every independently reviewed category gate to pass")
    computed_verdict = (
        "FAIL"
        if "FAIL" in gates.values()
        else ("UNKNOWN" if "UNKNOWN" in gates.values() else "PASS")
    )
    if stored["gateVerdict"] != computed_verdict:
        errors.append("Stored gateVerdict differs from computed gates")
    approved = final and not errors and stored["productionDecision"] == "APPROVED"
    if errors:
        # A corrupt assessment envelope cannot grant credit. Keep the original
        # claims and specific per-control limitations in the reproducible export.
        decisions = tuple(
            replace(
                c,
                earned_level=0,
                limitations=(
                    *c.limitations,
                    "Assessment integrity/authorization errors prevent accepting credit",
                ),
            )
            for c in decisions
        )
        points = 0
        categories = {key: 0.0 for key in categories}
        gates = {key: "FAIL" for key in gates}
    return EnterpriseAssessment(
        EVALUATOR_VERSION,
        CATALOGUE_SHA256,
        moment.isoformat(),
        evaluation.subject,
        evaluation.review,
        points,
        100,
        sum(c.state != "NOT_ASSESSED" for c in decisions),
        categories,
        gates,
        "APPROVED" if approved else "NOT_APPROVED",
        decisions,
        tuple(dict.fromkeys(errors)),
        provenance_digest,
        release_digest,
        source_verified,
    )
