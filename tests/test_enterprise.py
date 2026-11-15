"""Evaluator fixtures exercise logic only; they are not deployment evidence."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_pki_runtime import evidence_files as evidence_files
from test_pki_runtime import issuer_scope as issuer_scope

from certweaver import cli, enterprise
from certweaver.enterprise import (
    Approval,
    audit_record_digest,
    canonical_digest,
    gate_review_digest,
    release_approval_digest,
    review_digest,
    run_authorization_digest,
    scope_digest,
)
from certweaver.errors import ConfigurationError
from certweaver.internal_https import _capture_digest, _review_samples
from certweaver.pki_binding import BOUND_OBSERVATION, REPLAYABLE_OBSERVATION, capture_policy
from certweaver.recovery import review_rke2_recovery
from certweaver.registry import project_root
from certweaver.staging import run_plan_binding
from certweaver.staging_deployment import SCHEMA as DEPLOYMENT_RECEIPT_SCHEMA
from certweaver.staging_deployment import TARGET_RECEIPT_SCHEMA, deployment_digest

NOW = datetime(2026, 11, 3, 12, tzinfo=UTC)
FIXTURE_PROVENANCE_INPUTS = Path("synthetic-consumer-inputs.json")
FIXTURE_SOURCE_CHECKOUT = Path("synthetic-source-checkout")
evaluate_engine = enterprise.evaluate_enterprise


def stamp(minutes: int = 0) -> str:
    return (NOW + timedelta(minutes=minutes)).isoformat()


def fixture_provenance_report():
    return {
        "status": "ARTIFACT_PROVENANCE_VERIFIED",
        "qualification": {"finishedAt": stamp(-45), "freshnessExpiresAt": stamp(60)},
    }


@pytest.fixture
def release_provenance_fixture(monkeypatch):
    report = fixture_provenance_report()

    def verify(subject, path, *, now, runtime_lock):
        assert subject["assuranceClaim"] == "PRODUCTION_LAUNCH"
        assert path == FIXTURE_PROVENANCE_INPUTS
        return report

    monkeypatch.setattr("certweaver.staging_provenance.verify_staging_provenance", verify)
    return report


@pytest.fixture
def release_source_fixture(monkeypatch):
    def verify(checkout, subject, *, requested_blobs):
        assert checkout == FIXTURE_SOURCE_CHECKOUT
        assert subject["assuranceClaim"] == "PRODUCTION_LAUNCH"
        if requested_blobs is not None:
            assert list(requested_blobs) == ["ci/python-runtime.lock"]
            requested_blobs["ci/python-runtime.lock"] = b"committed test lock"
        return {}, ()

    monkeypatch.setattr("certweaver.staging_source.compare_subject_source", verify)


@pytest.fixture(autouse=True)
def _use_release_fixtures(release_provenance_fixture, release_source_fixture):
    pass


def evaluate_enterprise(path, *, now=None, backend=None):
    """Use a simulated independent consumer proof in evaluator logic tests."""
    provenance = None
    if isinstance(backend, FixtureAuthority) and backend.production_launch:
        provenance = FIXTURE_PROVENANCE_INPUTS
    return evaluate_engine(
        path, now=now, backend=backend,
        provenance_inputs=provenance,
        source_checkout=FIXTURE_SOURCE_CHECKOUT if provenance is not None else None,
    )


def template() -> dict:
    return json.loads(
        (project_root() / "docs/readiness/enterprise-assessment.template.json").read_text(
            encoding="utf-8"
        )
    )


class FixtureAuthority:
    """In-memory authority double, NEVER a production approval integration."""

    def __init__(self, document: dict) -> None:
        self.scope, self.review = scope_digest(document), review_digest(document)
        self.production_launch = document["subject"]["assuranceClaim"] == "PRODUCTION_LAUNCH"
        self.bindings = {
            f"run:{ref}": run_authorization_digest(self.scope, ref, record)
            for ref, record in document["verificationRuns"].items()
        }
        self.packages = {
            package["approvalRef"]: enterprise.staging_execution_digest(self.scope, package)
            for record in document["verificationRuns"].values()
            if (package := record.get("stagingExecution")) is not None
        }
        self.bindings.update({
            f"audit:{item['id']}": audit_record_digest(self.review, item)
            for item in document["auditTrail"]
        })
        self.bindings.update({
            f"gate:{ref}": gate_review_digest(self.review, ref, record)
            for ref, record in document["gates"].items()
        })
        self.approval_times = {}
        self.approval_expiries = {}
        self.approval_actors = {}
        self.deny: str | None = None
        self.actor: str | None = None
        self.expired = False
        self.offline = False
        self.remote = b"unit-test-only observation\n"
        self.release_provenance_sha256 = canonical_digest(fixture_provenance_report())

    def approval(self, reference, *, purpose, payload_sha256, now):
        if self.offline:
            raise OSError("fixture authority unavailable")
        pre_test = purpose in {"scope", enterprise.EXECUTION_PURPOSE} or purpose.startswith(
            ("run:", "applicability:", "objective:")
        )
        expected = (
            self.packages.get(reference) if purpose == enterprise.EXECUTION_PURPOSE else
            self.bindings.get(purpose, self.scope if pre_test else self.review)
        )
        if self.production_launch and purpose.startswith("release:"):
            expected = release_approval_digest(self.review, self.release_provenance_sha256)
        if payload_sha256 != expected or self.deny == purpose:
            return None
        actor = self.actor or self.approval_actors.get(purpose) or (
            purpose.removeprefix("release:")
            if purpose.startswith("release:")
            else "fixture-reviewer"
        )
        return Approval(
            actor,
            self.approval_times.get(purpose, NOW - timedelta(minutes=240 if pre_test else 30)),
            self.approval_expiries.get(
                purpose, NOW + timedelta(minutes=-1 if self.expired else 1440),
            ),
        )

    def evidence(self, uri, *, sha256):
        if self.offline:
            raise OSError("fixture evidence unavailable")
        return self.remote


def save(tmp_path: Path, document: dict) -> Path:
    path = tmp_path / "assessment.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def complete_fixture(tmp_path: Path, *, renewal_objective: dict | None = None) -> dict:
    """Build a logic fixture, not a passing assessment of CertWeaver."""
    document = template()
    document["assessmentState"] = "FINAL"
    subject = document["subject"]
    for field, value in subject.items():
        if value is None and field != "workingTreePatchSha256":
            subject[field] = "fixture-only"
    subject["assuranceClaim"] = "PRODUCTION_LAUNCH"
    subject["gitCommit"] = "a" * 40
    for field in (
        "configSha256",
        "deploymentResourcesSha256",
        "pipelineDefinitionSha256",
        "packagingDefinitionSha256",
    ):
        subject[field] = "b" * 64
    for field in ("targetEnvironments", "compatibilityMatrixRefs", "issuerPaths"):
        subject[field] = ["fixture-only"]
    subject["releaseArtifacts"] = [
        {
            "artifactId": "fixture-wheel",
            "kind": "wheel",
            "location": "fixture-only",
            "sha256": "c" * 64,
            "provenanceRef": "fixture-provenance",
        }
    ]
    for objective in document["approvedObjectives"].values():
        objective.update(
            target="1",
            unitAndWindow="fixture unit/window",
            measurementRef="fixture-procedure",
            ownerApprovalRef="fixture-approval",
        )
    if renewal_objective is not None:
        document["approvedObjectives"]["renewalSafetyByCertificateClass"].update(renewal_objective)
    for decision in document["conditionalGateDecisions"].values():
        decision.update(active=True, rationale="fixture activated", reviewApprovalRef="fixture")
    binding = scope_digest(document)
    raw = b"unit-test-only observation\n"
    (tmp_path / "observation.txt").write_bytes(raw)
    document["evidence"]["fixture-evidence"] = {
        "controlIds": list(document["controls"]),
        "procedureRef": "fixture-procedure",
        "subjectBindingSha256": binding,
        "observedAt": stamp(-120),
        "collectedAt": stamp(-90),
        "collectorRef": "fixture-operator",
        "location": "observation.txt",
        "locationKind": "BUNDLE_RELATIVE",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "classification": "PUBLIC_SANITIZED",
        "retentionPolicyRef": "fixture-policy",
        "expectedOutcome": "fixture expected",
        "actualOutcome": "fixture observed",
        "methodAndToolVersions": "fixture only",
        "limitations": "not live production evidence",
        "isSynthetic": False,
        "reviewApprovalRef": "fixture-review",
        "freshnessPolicy": "security24",
        "expiresAt": stamp(1440),
        "changeOrCiRunRef": "fixture",
    }
    document["verificationRuns"]["fixture-run"] = {
        "procedureRef": "fixture-procedure",
        "subjectBindingSha256": binding,
        "operatorRef": "fixture-operator",
        "authorizationRef": "fixture-authorization",
        "windowStart": stamp(-190),
        "windowEnd": stamp(-90),
        "startedAt": stamp(-180),
        "finishedAt": stamp(-100),
        "expectedOutcome": "fixture",
        "actualOutcome": "fixture",
        "result": "PASS",
        "evidenceRefs": ["fixture-evidence"],
        "stopAndCleanupResult": "fixture cleaned",
    }
    package = {
        "approvalRef": "fixture-package-approval", "inputPackageSha256": "e" * 64,
        "inventoryFileSha256": "e" * 64, "artifactProvenanceSha256": "e" * 64,
        "effectiveInventorySha256": "e" * 64,
        "playbookTargetingSha256": "e" * 64,
        "qualificationValidUntil": stamp(-90),
        "changeAuthority": {"actorRef": "fixture-reviewer", "deputyRef": "fixture-deputy"},
    }
    run = document["verificationRuns"]["fixture-run"]
    run["stagingExecution"] = package
    run["expectedOutcome"] += "\nstagingExecutionSha256=" + enterprise.staging_execution_digest(
        binding, package,
    )
    for record in document["controls"].values():
        record.update(
            state="ASSURED",
            maturityLevel=4,
            accountableOwnerRef="fixture-owner",
            implementationAuthorRef="fixture-author",
            verifierRef="fixture-operator",
            reviewerApprovalRef="fixture-review",
            verifiedAt=stamp(-80),
            reviewedAt=stamp(-60),
            nextReviewDueAt=stamp(1440),
            subjectBindingSha256=binding,
            evidenceRefs=["fixture-evidence"],
            verificationRunRefs=["fixture-run"],
        )
        for criterion in record["criteriaResults"].values():
            criterion.update(
                status="PASS",
                observedResult="fixture-only outcome",
                evidenceRefs=["fixture-evidence"],
                verificationRef="fixture-run",
            )
    for gate in document["gates"].values():
        gate.update(
            status="PASS",
            reviewApprovalRef="fixture-review",
            checkedAt=stamp(-30),
            rationale="fixture-only",
        )
    for role in document["approvals"]:
        document["approvals"][role] = {
            "actorRef": role,
            "trustedSystemRef": "unit-test-double-only",
            "approvalRecordRef": "fixture",
            "approvedAt": stamp(-30),
            "subjectBindingSha256": binding,
        }
    document["results"].update(
        assessmentScore=100,
        verifiedPoints=100,
        assessedControls=100,
        unassessedControls=0,
        assuredControls=100,
        gateVerdict="PASS",
        productionDecision="APPROVED",
    )
    return document


def test_template_is_unassessed_and_initialization_does_not_overwrite(tmp_path):
    path = enterprise.initialize_enterprise(tmp_path / "new" / "assessment.json")
    result = evaluate_enterprise(path, now=NOW)
    assert result.verified_points == result.assessed_controls == 0
    assert not result.complete and result.errors == ()
    assert set(result.gates.values()) == {"UNKNOWN"}
    assert len(result.controls) == 100
    with pytest.raises(FileExistsError):
        enterprise.initialize_enterprise(path)


def test_complete_logic_fixture_requires_external_authority(tmp_path):
    document = complete_fixture(tmp_path)
    path = save(tmp_path, document)
    result = evaluate_enterprise(path, now=NOW, backend=FixtureAuthority(document))
    assert result.complete, result.errors or result.controls[0].limitations
    assert result.verified_points == 100
    assert sum(result.category_scores.values()) == 100
    assert result.to_dict()["complete"] is True
    assert result.artifact_provenance_sha256 == FixtureAuthority(document).release_provenance_sha256
    assert not evaluate_enterprise(path, now=NOW).complete
    assert evaluate_enterprise(path, now=NOW).verified_points == 0


@pytest.mark.parametrize("scenario", [
    "omitted", "bad-signature", "no-receipt", "expired", "substituted-report", "predated-receipt",
    "wrong-review-digest", "missing-source", "wrong-source", "valid",
])
def test_final_production_approval_is_bound_to_verified_provenance(
    tmp_path, monkeypatch, release_provenance_fixture, scenario,
):
    document = complete_fixture(tmp_path)
    path = save(tmp_path, document)
    backend = FixtureAuthority(document)
    report = release_provenance_fixture
    if scenario == "no-receipt":
        del report["qualification"]
    elif scenario == "expired":
        report["qualification"]["freshnessExpiresAt"] = stamp()
    elif scenario == "substituted-report":
        report["signerDigest"] = "b" * 40
    elif scenario == "predated-receipt":
        report["qualification"]["finishedAt"] = stamp(-15)
    elif scenario == "wrong-review-digest":
        backend.review = "d" * 64
    elif scenario == "wrong-source":
        monkeypatch.setattr(
            "certweaver.staging_source.compare_subject_source",
            lambda *_, **__: ({}, ("pipelineDefinitionSha256",)),
        )
    elif scenario == "bad-signature":
        def unverified(*args, **kwargs):
            raise ConfigurationError("Attestation verification failed for qualification receipt")

        monkeypatch.setattr("certweaver.staging_provenance.verify_staging_provenance", unverified)
    if scenario in {"expired", "predated-receipt"}:
        backend.release_provenance_sha256 = canonical_digest(report)

    result = evaluate_engine(
        path, now=NOW, backend=backend,
        provenance_inputs=None if scenario == "omitted" else FIXTURE_PROVENANCE_INPUTS,
        source_checkout=None if scenario == "missing-source" else FIXTURE_SOURCE_CHECKOUT,
    )
    if scenario == "valid":
        assert result.complete and result.verified_points == 100
        assert result.committed_source_verified
        assert result.release_approval_sha256 == release_approval_digest(
            result.review_sha256, result.artifact_provenance_sha256,
        )
    else:
        assert not result.complete and result.verified_points == 0
        if scenario in {"omitted", "bad-signature", "no-receipt", "expired"}:
            assert result.artifact_provenance_sha256 is None
            assert result.release_approval_sha256 is None
        assert any({
            "omitted": "independently verified release provenance",
            "bad-signature": "Attestation verification failed",
            "no-receipt": "requires a signed qualification receipt",
            "expired": "expired during assessment",
            "substituted-report": "Missing/mismatched authenticated release approval",
            "predated-receipt": "Missing/mismatched authenticated release approval",
            "wrong-review-digest": "Stored verifiedPoints",
            "missing-source": "requires verification of the committed source",
            "wrong-source": "Committed release source fingerprint mismatch",
        }[scenario] in error for error in result.errors)


def control_specific_run_fixture(tmp_path):
    document = complete_fixture(tmp_path)
    common = document["evidence"].pop("fixture-evidence")
    for cid, control in document["controls"].items():
        ref = f"evidence-{cid}"
        location = f"{cid.lower()}.txt"
        raw = f"unit-test-only observation for {cid}\n".encode()
        (tmp_path / location).write_bytes(raw)
        document["evidence"][ref] = {
            **common,
            "controlIds": [cid],
            "location": location,
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        control["evidenceRefs"] = [ref]
        for criterion in control["criteriaResults"].values():
            criterion["evidenceRefs"] = [ref]
    document["verificationRuns"]["fixture-run"]["evidenceRefs"] = list(document["evidence"])
    return document


def test_shared_run_accepts_distinct_control_specific_evidence(tmp_path):
    document = control_specific_run_fixture(tmp_path)
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert result.complete, result.errors or result.controls[0].limitations
    assert result.verified_points == 100
    assert all(control.earned_level == 4 for control in result.controls)


@pytest.mark.parametrize("scenario", [
    "exact", "other-run", "operator-changed", "report-rebound", "wrong-observed-time",
    "starts-before-run", "failed-report", "failed-sample", "unlinked", "controlled-uri",
    "forged-http", "reused-key", "missing-policy", "relaxed-gap", "generic-attachment",
    "duplicate-policy", "malformed-policy", "mixed-run-evidence",
    "wrong-authority", "wrong-namespace", "wrong-certificate", "wrong-chain", "wrong-protocol",
    "legacy-policy", "without-chain-api", "understated-wall-gap", "understated-wall-duration",
    "late-confirmation-after-overlap", "confirmation-on-margin",
    "weaker-margin", "wider-gap", "tighter-capture", "wrong-objective-procedure",
    "wrong-objective-units", "wrong-objective-dns", "duplicate-objective", "no-service-target",
    "longer-owner-gap",
])
def test_cutover_evidence_requires_its_exact_run(tmp_path, scenario):
    margin = {"weaker-margin": 121, "tighter-capture": 90}.get(scenario, 120)
    gap = {"wider-gap": 1, "tighter-capture": 3, "longer-owner-gap": 600}.get(scenario, 2)
    dns = "other.example" if scenario == "wrong-objective-dns" else "service.example"
    target = f"services/reports {dns} minimumRemainingSeconds={margin} maximumGapSeconds={gap}"
    if scenario == "duplicate-objective":
        target += "\n" + target
    if scenario == "no-service-target":
        target = "120"
    procedure = "other" if scenario == "wrong-objective-procedure" else "fixture-procedure"
    document = complete_fixture(tmp_path, renewal_objective={
        "target": target,
        "unitAndWindow": "milliseconds" if scenario == "wrong-objective-units" else "seconds",
        "measurementRef": procedure,
    })
    record = document["evidence"]["fixture-evidence"]
    run = document["verificationRuns"]["fixture-run"]
    body = "7" * 64
    endpoint = {
        "profileSha256": "8" * 64, "dnsName": "service.example", "address": "192.0.2.3",
        "port": 443, "minimumRemainingSeconds": 120,
        "namespace": "services", "certificateName": "reports",
        "trustedRootDerSha256": "e" * 64,
        "httpCheck": {"path": "/health", "status": 200, "bodySha256": body, "timeoutMs": 500},
    }
    baseline, replacement = "3" * 64, "4" * 64
    overlap = scenario in {"late-confirmation-after-overlap", "confirmation-on-margin"}
    count = 6 if overlap else 3
    policy = _capture_digest(endpoint, count, 1, baseline, 2, legacy=scenario == "legacy-policy")
    if scenario != "missing-policy":
        run["expectedOutcome"] += f"\nhttpsCaptureSha256={policy}"
    if scenario == "duplicate-policy":
        run["expectedOutcome"] += f"\nhttpsCaptureSha256={policy}"
    elif scenario == "malformed-policy":
        run["expectedOutcome"] = "fixture expected\nhttpsCaptureSha256=malformed"
    binding = {
        "runId": "fixture-run",
        "subjectBindingSha256": scope_digest(document),
        "authorizationSha256": run_authorization_digest(
            scope_digest(document), "fixture-run", run,
        ),
        "windowStart": run["windowStart"],
        "windowEnd": run["windowEnd"],
    }
    finish = datetime.fromisoformat(record["observedAt"])
    start = finish - timedelta(seconds=count)
    if scenario == "starts-before-run":
        run["startedAt"] = (start + timedelta(seconds=1)).isoformat()
    samples = [{
        "schema": "certweaver.internal-https-continuity-sample.v1",
        "run": binding, "sequence": i + 1, "plannedSamples": count, "intervalSeconds": 1,
        "endpoint": endpoint, "startElapsedMs": i * 1000, "endElapsedMs": (i + 1) * 1000,
        "startedAt": (start + timedelta(seconds=i)).isoformat(),
        "finishedAt": (start + timedelta(seconds=i + 1)).isoformat(),
        "status": "TLS_VERIFIED", "httpPassed": True,
        "observation": {
            **endpoint, "schema": "certweaver.internal-https-observation.v1",
            "observedAt": (start + timedelta(seconds=i)).isoformat(),
            "leafDerSha256": baseline if i == 0 else replacement,
            "publicKeySpkiSha256": ("5" if i == 0 else "6") * 64,
            "tlsVersion": "TLSv1.3",
            "verifiedChainDerSha256": (
                None if scenario == "without-chain-api"
                else [baseline if i == 0 else replacement, "e" * 64]
            ),
            "serial": "1" if i == 0 else "2",
            "notBefore": (start - timedelta(hours=1)).isoformat(),
            "notAfter": (start + timedelta(hours=1)).isoformat(),
            "remainingSeconds": 3600 - i,
            "http": {"status": 200, "bodySha256": body, "durationMs": 10},
        },
    } for i in range(count)]
    if overlap:
        # The replacement appears early, but a later baseline sample resets confirmation.
        # A second fresh sample in the final replacement-only sequence is at second 4.
        baseline_lifetime = 123 if scenario == "late-confirmation-after-overlap" else 124
        samples[2]["observation"] = {
            **samples[0]["observation"], "observedAt": samples[2]["startedAt"],
        }
        for i in (0, 2):
            samples[i]["observation"].update(
                notAfter=(start + timedelta(seconds=baseline_lifetime)).isoformat(),
                remainingSeconds=baseline_lifetime - i,
            )
    if scenario in {"understated-wall-gap", "understated-wall-duration"}:
        # Keep elapsed counters short and every UTC stamp inside the authorized window.
        for i, sample in enumerate(samples):
            if scenario == "understated-wall-gap" and i == 0:
                displacement = timedelta(seconds=-4)
                for field in ("startedAt", "finishedAt"):
                    sample[field] = (
                        datetime.fromisoformat(sample[field]) + displacement
                    ).isoformat()
                observation = sample["observation"]
                observation["observedAt"] = sample["startedAt"]
                observation["remainingSeconds"] += 4
            elif scenario == "understated-wall-duration" and i == 0:
                sample["startedAt"] = (start - timedelta(seconds=4)).isoformat()
    raw = "".join(json.dumps(item) + "\n" for item in samples).encode("utf-8")
    report = _review_samples(raw, endpoint, baseline, replacement, 2, binding, policy)
    if overlap:
        assert report["firstReplacementSequence"] == 2
        assert report["lastBaselineSequence"] == 3
        assert report["failures"] == (
            ["REPLACEMENT_AFTER_BASELINE_SAFETY_MARGIN"]
            if scenario == "late-confirmation-after-overlap" else []
        )
    if scenario in {"understated-wall-gap", "understated-wall-duration"}:
        assert report["observedMaximumGapMs"] == 1000
        assert report["failures"] == ["SAMPLING_GAP_EXCEEDED"]
    report["run"] = dict(binding)
    if scenario == "failed-report":
        report.update(status="FAILED", failures=["FAILED_TLS_SAMPLES"])
    elif scenario == "failed-sample":
        samples[1]["status"] = "FAILED"
    elif scenario == "forged-http":
        samples[1]["observation"]["http"]["status"] = 503
    elif scenario == "reused-key":
        for item in samples[1:]:
            item["observation"]["publicKeySpkiSha256"] = "5" * 64
    elif scenario == "relaxed-gap":
        report["approvedMaximumGapSeconds"] = 3
    changed_endpoint = {
        "wrong-authority": ("trustedRootDerSha256", "b" * 64),
        "wrong-namespace": ("namespace", "another-namespace"),
        "wrong-certificate": ("certificateName", "another-certificate"),
    }
    if scenario in changed_endpoint:
        field, value = changed_endpoint[scenario]
        endpoint[field] = value
        for sample in samples:
            sample["observation"][field] = value
            if field == "trustedRootDerSha256":
                sample["observation"]["verifiedChainDerSha256"][-1] = value
    elif scenario == "wrong-chain":
        samples[1]["observation"]["verifiedChainDerSha256"][-1] = "9" * 64
    elif scenario == "wrong-protocol":
        samples[1]["observation"]["tlsVersion"] = "TLSv1.1"
    if scenario == "other-run":
        document["verificationRuns"]["overlapping-run"] = dict(run)
        for control in document["controls"].values():
            control["verificationRunRefs"] = ["overlapping-run"]
    elif scenario == "operator-changed":
        run["operatorRef"] = "fixture-other-operator"
    elif scenario == "report-rebound":
        report["run"]["authorizationSha256"] = "e" * 64
    elif scenario == "wrong-observed-time":
        record["observedAt"] = stamp(-119)
    elif scenario == "unlinked":
        run["evidenceRefs"] = ["unrelated"]
    raw = "".join(json.dumps(item) + "\n" for item in samples).encode("utf-8")
    report["logSha256"] = hashlib.sha256(raw).hexdigest()
    artifact = json.dumps({
        "schema": "certweaver.internal-https-cutover-evidence.v1",
        "report": report, "samplesBase64": base64.b64encode(raw).decode("ascii"),
    }).encode("utf-8")
    if scenario == "generic-attachment":
        artifact = b"fixture generic evidence differs from a replayable cutover"
    record["sha256"] = hashlib.sha256(artifact).hexdigest()
    if scenario == "controlled-uri":
        record.update(location="controlled:cutover", locationKind="CONTROLLED_URI")
    else:
        (tmp_path / record["location"]).write_bytes(artifact)
    if scenario == "mixed-run-evidence":
        (tmp_path / "supplemental.log").write_bytes(b"independent issuance record")
        document["evidence"]["supplemental"] = {
            **record, "location": "supplemental.log",
            "sha256": hashlib.sha256(b"independent issuance record").hexdigest(),
            "controlIds": ["PKI-05"],
        }
        run["evidenceRefs"].append("supplemental")
        control = document["controls"]["PKI-05"]
        control["evidenceRefs"] = ["supplemental"]
        for criterion in control["criteriaResults"].values():
            criterion["evidenceRefs"] = ["supplemental"]
    backend = FixtureAuthority(document)
    backend.remote = artifact
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=backend)
    if scenario in {"exact", "controlled-uri", "mixed-run-evidence", "without-chain-api",
                    "confirmation-on-margin", "tighter-capture", "longer-owner-gap"}:
        assert result.complete, result.errors
        assert result.verified_points == 100
    else:
        assert not result.complete
        assert result.verified_points == 0
        expected = {
            "other-run": "Run-bound evidence does not support the claimed run: overlapping-run",
            "generic-attachment": "HTTPS run lacks replayed cutover evidence: fixture-run",
            "duplicate-policy": "Invalid HTTPS capture policy pin: fixture-run",
            "malformed-policy": "Invalid HTTPS capture policy pin: fixture-run",
        }.get(scenario, "Evidence content verification failed: fixture-evidence")
        assert expected in result.errors


@pytest.mark.parametrize("case", [
    "exact", "controlled-uri", "generic", "legacy", "other-run", "other-operator",
    "wrong-control", "wrong-procedure", "wrong-config", "wrong-api", "wrong-time",
    "wrong-policy-bytes", "wrong-profile", "wrong-root", "wrong-image",
    "wrong-challenge", "mixed-run", "no-lifecycle", "no-review", "no-run-approval",
    "no-run-approval-level-two", "escaped-schema",
])
def test_enterprise_replays_pki_capture_within_approved_run(tmp_path, issuer_scope, case):
    document = complete_fixture(tmp_path)
    scope = scope_digest(document)
    inherited = document["verificationRuns"]["fixture-run"]
    policy, observations, write, profile_path, root_path = issuer_scope
    run_id = policy["runId"]
    config_hash = document["subject"]["configSha256"]
    policy["configSha256"] = "d" * 64 if case == "wrong-config" else config_hash
    policy["subjectSha256"] = observations["subjectSha256"] = scope
    policy_path, digest, _, _, _ = write()
    capture = capture_policy(policy, digest, "https://api.example.test:6443", "c" * 64)
    plan = {
        "runId": run_id, **{key: inherited[key] for key in (
            "operatorRef", "procedureRef", "subjectBindingSha256", "windowStart", "windowEnd",
        )},
        "expectedOutcome": (
            f"{inherited['expectedOutcome']}\npkiImageCaptureSha256={canonical_digest(capture)}"
        ),
    }
    run = {**inherited, **{key: value for key, value in plan.items() if key != "runId"},
           "evidenceRefs": ["fixture-evidence", "pki-observation"]}
    document["verificationRuns"][run_id] = run
    record = document["controls"]["PKI-14"]
    record["evidenceRefs"] = ["fixture-evidence", "pki-observation"]
    record["verificationRunRefs"] = [run_id]
    for criterion in record["criteriaResults"].values():
        criterion.update(evidenceRefs=record["evidenceRefs"].copy(), verificationRef=run_id)
    if case == "no-run-approval-level-two":
        record.update(state="IMPLEMENTED", maturityLevel=2, verificationRunRefs=[])
        document["assessmentState"] = "DRAFT"
        document["results"].update(
            assessmentScore=None, verifiedPoints=0, productionDecision="NOT_APPROVED",
        )

    envelope = {
        "schema": REPLAYABLE_OBSERVATION, "run": run_plan_binding(plan),
        "startedAt": stamp(-125), "finishedAt": stamp(-120), "capture": capture,
        "observations": observations, "replayInputs": {
            "policyBase64": base64.b64encode(policy_path.read_bytes()).decode("ascii"),
            "issuerProfile": json.loads(profile_path.read_bytes()),
            "issuerRootBase64": base64.b64encode(root_path.read_bytes()).decode("ascii"),
        },
    }
    evidence = {
        **document["evidence"]["fixture-evidence"], "controlIds": ["PKI-14"],
        "location": "pki.json", "classification": "INTERNAL",
    }
    document["evidence"]["pki-observation"] = evidence
    if case == "legacy":
        envelope.pop("replayInputs")
        envelope["schema"] = BOUND_OBSERVATION
    elif case == "other-run":
        document["verificationRuns"]["overlapping-pki"] = {**run}
        record["verificationRunRefs"] = ["overlapping-pki"]
        for criterion in record["criteriaResults"].values():
            criterion["verificationRef"] = "overlapping-pki"
    elif case == "other-operator":
        evidence["collectorRef"] = "unapproved-collector"
    elif case == "wrong-control":
        evidence["controlIds"] = ["PKI-05", "PKI-14"]
    elif case == "wrong-procedure":
        evidence["procedureRef"] = "unrelated-pki-procedure"
    elif case in {"wrong-api", "escaped-schema"}:
        capture["apiOrigin"] = "https://other.example.test"
    elif case == "wrong-time":
        envelope["finishedAt"] = stamp(-119)
    elif case == "wrong-policy-bytes":
        envelope["replayInputs"]["policyBase64"] = base64.b64encode(
            policy_path.read_bytes() + b"\n"
        ).decode("ascii")
    elif case == "wrong-profile":
        envelope["replayInputs"]["issuerProfile"]["services"][0]["dnsName"] = "other.example.test"
    elif case == "wrong-root":
        bad_root = base64.b64encode(b"wrong PEM").decode("ascii")
        envelope["replayInputs"]["issuerRootBase64"] = bad_root
    elif case == "wrong-image":
        observations["pods"]["controller"]["items"][0]["status"]["containerStatuses"][0][
            "imageID"
        ] = "sha256:" + "f" * 64
    elif case == "wrong-challenge":
        observations["issuerScope"]["challenges"]["items"][0]["status"]["presented"] = False
    elif case == "mixed-run":
        run["expectedOutcome"] += "\nhttpsCaptureSha256=" + "c" * 64
        mixed_plan = {**plan, "expectedOutcome": run["expectedOutcome"]}
        envelope["run"] = run_plan_binding(mixed_plan)
    elif case == "no-lifecycle":
        for criterion in record["criteriaResults"].values():
            criterion["evidenceRefs"] = ["pki-observation"]
    raw = json.dumps(envelope).encode("utf-8")
    if case == "generic":
        raw = b"general lifecycle log without a replayable capture"
    if case == "escaped-schema":
        raw = raw.replace(REPLAYABLE_OBSERVATION.encode(),
                          b"certweaver.\\u0070ki-runtime-image-observation.v3")
    if case == "controlled-uri":
        evidence.update(location="controlled:pki", locationKind="CONTROLLED_URI",
                        classification="RESTRICTED_REFERENCE")
    else:
        (tmp_path / "pki.json").write_bytes(raw)
    evidence["sha256"] = hashlib.sha256(raw).hexdigest()
    authority = FixtureAuthority(document)
    authority.remote = raw
    if case == "no-review":
        authority.deny = "evidence:pki-observation"
    elif case in {"no-run-approval", "no-run-approval-level-two"}:
        authority.deny = f"run:{run_id}"
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=authority)
    assert result.controls, result.errors
    decision = next(control for control in result.controls if control.control_id == "PKI-14")
    if case in {"exact", "controlled-uri"}:
        assert result.complete and result.verified_points == 100, result.errors
    else:
        assert decision.earned_level == 0 and not result.complete
        error = {
            "generic": f"PKI run lacks replayed image and issuer evidence: {run_id}",
            "other-run": "Run-bound evidence does not support the claimed run: overlapping-pki",
            "mixed-run": f"PKI image capture requires a dedicated staging PKI-14 run: {run_id}",
            "no-lifecycle": "PKI-14 requires evidence beyond image and issuer identity",
            "no-review": "Evidence lacks authenticated independent review: pki-observation",
        }.get(case, "Evidence content verification failed: pki-observation")
        assert error in decision.limitations


@pytest.mark.parametrize("scenario", [
    "exact", "missing-receipt", "missing-transcript", "substituted-transcript",
    "changed-inventory", "late", "failed", "different-entrypoint",
    "wrong-control", "malformed", "exact-ssh", "missing-ssh-file", "changed-ssh-file",
    "wrong-ssh-digest", "wrong-ssh-size", "missing-ssh-receipt",
    "target-exact", "target-missing-inventory", "target-missing-plan", "target-subst-plan",
    "target-incorrect-size", "target-legacy-receipt",
])
def test_approved_deployment_requires_bound_receipt_and_transcript(tmp_path, scenario):
    document = complete_fixture(tmp_path)
    run = document["verificationRuns"]["fixture-run"]
    scope = run["subjectBindingSha256"]
    package = run["stagingExecution"]
    original_execution = enterprise.staging_execution_digest(scope, package)
    target_bound = scenario.startswith("target-")
    inventory = b"all: {hosts: {example: {}}}\n"
    targeting = b'{"entrypoint":"playbooks/rke2-ha.yml","plays":[]}'
    if target_bound:
        package.update(
            inventoryFileSha256=hashlib.sha256(inventory).hexdigest(),
            playbookTargetingSha256=hashlib.sha256(targeting).hexdigest(),
        )
    execution = enterprise.staging_execution_digest(scope, package)
    entry = "playbooks/rke2-ha.yml"
    if target_bound:
        run["expectedOutcome"] = run["expectedOutcome"].replace(original_execution, execution)
    pinned = deployment_digest(execution, entry, retain_targets=target_bound)
    run["expectedOutcome"] += f"\nstagingDeploySha256={pinned}"
    sample = b"synthetic Ansible transcript\n"
    keys = b"# Restricted fixture host keys\n"
    ssh_digest = hashlib.sha256(keys).hexdigest()
    ssh_bound = "ssh" in scenario
    if ssh_bound:
        run["expectedOutcome"] += f"\nstagingSshKnownHostsSha256={ssh_digest}"
    receipt = {
        "schema": DEPLOYMENT_RECEIPT_SCHEMA,
        "run": {
            "runId": "fixture-run",
            "subjectBindingSha256": scope,
            "authorizationSha256": run_authorization_digest(scope, "fixture-run", run),
            "windowStart": run["windowStart"], "windowEnd": run["windowEnd"],
        },
        "entrypoint": entry,
        "stagingDeploymentSha256": pinned,
        "stagingExecutionSha256": execution,
        "inventoryFileSha256": package["inventoryFileSha256"],
        "playbookTargetingSha256": package["playbookTargetingSha256"],
        "ansibleCoreVersion": "2.21.5",
        "startedAt": stamp(-175),
        "finishedAt": stamp(-120),
        "status": "ANSIBLE_EXITED_ZERO",
        "returnCode": 0,
        "transcriptSha256": hashlib.sha256(sample).hexdigest(),
        "transcriptBytes": len(sample),
    }
    if target_bound and scenario != "target-legacy-receipt":
        receipt.update(
            schema=TARGET_RECEIPT_SCHEMA, inventoryFileBytes=len(inventory),
            playbookTargetingBytes=len(targeting) + (scenario == "target-incorrect-size"),
        )
    if ssh_bound and scenario != "missing-ssh-receipt":
        receipt.update(sshKnownHostsSha256=ssh_digest, sshKnownHostsBytes=len(keys))
    if scenario == "wrong-ssh-digest":
        receipt["sshKnownHostsSha256"] = "f" * 64
    if scenario == "wrong-ssh-size":
        receipt["sshKnownHostsBytes"] += 1
    if scenario == "changed-inventory":
        receipt["inventoryFileSha256"] = "f" * 64
    if scenario == "late":
        receipt["finishedAt"] = stamp(-85)
    if scenario == "failed":
        receipt.update(status="ANSIBLE_FAILED", returnCode=1)
    if scenario == "different-entrypoint":
        receipt["entrypoint"] = "playbooks/k3s-ha.yml"

    records = document["evidence"]
    original = records["fixture-evidence"]
    supplemental = {}
    if scenario != "missing-receipt":
        raw = json.dumps(receipt).encode()
        supplemental["receipt"] = raw[:-2] if scenario == "malformed" else raw
    if scenario != "missing-transcript":
        supplemental["transcript"] = (
            b"replacement" if scenario == "substituted-transcript" else sample
        )
    if ssh_bound and scenario != "missing-ssh-file":
        supplemental["known-hosts"] = b"replacement" if scenario == "changed-ssh-file" else keys
    if target_bound and scenario != "target-missing-inventory":
        supplemental["raw-inventory"] = inventory
    if target_bound and scenario != "target-missing-plan":
        supplemental["targeting"] = b"replacement" if scenario == "target-subst-plan" else targeting
    for ref, raw in supplemental.items():
        name = f"{ref}.data"
        (tmp_path / name).write_bytes(raw)
        records[ref] = {
            **original, "controlIds": ["CFG-07"], "location": name,
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        run["evidenceRefs"].append(ref)
    if scenario == "wrong-control":
        records["receipt"]["controlIds"] = ["GOV-01"]

    result = evaluate_enterprise(save(tmp_path, document), now=NOW,
                                 backend=FixtureAuthority(document))
    if scenario in {"exact", "exact-ssh", "target-exact"}:
        assert result.complete, result.errors
    else:
        assert not result.complete and result.verified_points == 0
        expected = (
            "lacks its independently reviewed SSH host-key file"
            if scenario in {"missing-ssh-file", "changed-ssh-file", "wrong-ssh-size"}
            else "lacks its replayed receipt and reviewed transcript"
        )
        if target_bound and scenario != "target-legacy-receipt":
            expected = "lacks independently reviewed inventory or targeting bytes"
        assert any(expected in error for error in result.errors), result.errors


@pytest.mark.parametrize("scenario", [
    "exact", "changed-report", "claimed-for-another-control", "changed-manifest-pin",
    "rto-missed", "mismatched-objective", "missing-artifact", "unbound-criterion", "wrong-source",
    "legacy-receipt", "foreign-receipt",
])
def test_dr08_replays_bound_evidence(tmp_path, scenario):
    document = complete_fixture(tmp_path)
    objectives = document["approvedObjectives"]
    for name, target in (("recoveryTimeObjective", "180"), ("recoveryPointObjective", "180")):
        objectives[name].update(target=target, unitAndWindow="seconds; rehearsal")
    if scenario == "mismatched-objective":
        objectives["recoveryPointObjective"]["target"] = "60"
    binding = scope_digest(document)
    for section in ("controls", "evidence", "verificationRuns", "approvals"):
        for entry in document[section].values():
            entry["subjectBindingSha256"] = binding
    run = document["verificationRuns"]["fixture-run"]
    run["expectedOutcome"] = "fixture\nstagingExecutionSha256=" + (
        enterprise.staging_execution_digest(binding, run["stagingExecution"])
    )
    canary = {"id": "fixture", "writtenAt": stamp(-125), "value": "fixture-only"}
    manifest = {
        "schema": "certweaver.rke2-recovery-manifest.v1", "subjectBindingSha256": binding,
        "sourceIdentity": ("another-deployment" if scenario == "wrong-source"
                           else document["subject"]["deploymentProfileId"]),
        "replacementIdentity": "replacement-01",
        "snapshot": {
            "sha256": "a" * 64, "bytes": 10, "version": "v1.36.5+rke2r1",
            "objectIdentity": "fixture:backup-01", "createdAt": stamp(-124),
        },
        "recoveryStartDefinition": "Isolation starts the rehearsal",
        "rtoSeconds": 180, "rpoSeconds": 180,
        "canary": {"id": "fixture", "sha256": canonical_digest(canary)},
    }

    def save_input(name, payload):
        path = tmp_path / (name + ".json")
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    manifest_path, sha = save_input("manifest", manifest)
    run["expectedOutcome"] += f"\nrke2RecoveryManifestSha256={sha}"
    plan = {**{k: run[k] for k in (
        "procedureRef", "subjectBindingSha256", "operatorRef", "expectedOutcome",
        "windowStart", "windowEnd",
    )}, "runId": "fixture-run"}
    evidence = document["evidence"]
    recovery = {**evidence["fixture-evidence"], "controlIds": ["DR-08"]}
    if scenario == "claimed-for-another-control":
        recovery["controlIds"].append("DR-07")
    if scenario == "rto-missed":
        recovery["observedAt"] = stamp(-118)
    timeline, _ = save_input("timeline", {
        "schema": "certweaver.rke2-recovery-timeline.v1", "manifestSha256": sha,
        "replacementIdentity": manifest["replacementIdentity"],
        "rke2Version": manifest["snapshot"]["version"], "recoveryStartedAt": stamp(-123),
        "independentAccessAt": stamp(-123), "replacementReadyAt": stamp(-122),
        "backupRetrievedAt": stamp(-122), "restoreCompletedAt": stamp(-121),
        "quorumHealthyAt": stamp(-121), "consumerAcceptedAt": recovery["observedAt"],
    })
    receipt_record = {
        "schema": "certweaver.rke2-backup-integrity.v2", "manifestSha256": sha,
        "subjectBindingSha256": binding, "snapshotSha256": "a" * 64, "snapshotBytes": 10,
        "rke2Version": manifest["snapshot"]["version"],
        "status": "SNAPSHOT_BYTES_MATCH", "checkedAt": stamp(-122),
        "run": run_plan_binding(plan),
    }
    receipt, receipt_digest = save_input("receipt", receipt_record)
    canary_path, _ = save_input("canary", canary)
    artifact = tmp_path / "recovery-observed.json"
    report = review_rke2_recovery(
        manifest_path, sha, timeline, receipt, canary_path, receipt_sha256=receipt_digest,
        now=NOW, run_plan=plan, evidence_output=artifact,
    )
    raw = artifact.read_bytes()
    assert report["evidenceSha256"] == hashlib.sha256(raw).hexdigest()
    if scenario in {"changed-report", "legacy-receipt", "foreign-receipt"}:
        forged = json.loads(raw)
        if scenario == "changed-report":
            forged["report"]["rtoObservedSeconds"] = 1
        else:
            if scenario == "legacy-receipt":
                forged["schema"] = "certweaver.rke2-recovery-evidence.v1"
                receipt_record["schema"] = "certweaver.rke2-backup-integrity.v1"
                del receipt_record["run"]
            else:
                receipt_record["run"] = run_plan_binding({**plan, "runId": "another-run"})
            changed_receipt = json.dumps(receipt_record).encode()
            forged["inputsBase64"]["integrity"] = base64.b64encode(changed_receipt).decode()
            forged["report"]["integrityReceiptSha256"] = hashlib.sha256(changed_receipt).hexdigest()
        raw = json.dumps(forged).encode()
        artifact.write_bytes(raw)
    if scenario == "changed-manifest-pin":
        run["expectedOutcome"] = f"rke2RecoveryManifestSha256={'c' * 64}"
    if scenario != "missing-artifact":
        recovery.update(location=artifact.name, sha256=hashlib.sha256(raw).hexdigest())
        evidence["recovery"] = recovery
        run["evidenceRefs"].append("recovery")
        control = document["controls"]["DR-08"]
        control["evidenceRefs"].append("recovery")
        if scenario != "unbound-criterion":
            for criterion in control["criteriaResults"].values():
                criterion["evidenceRefs"].append("recovery")
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    dr08 = next(control for control in result.controls if control.control_id == "DR-08")
    if scenario == "exact":
        assert dr08.earned_level == 4, (dr08.limitations, result.errors)
        assert result.complete
    else:
        assert dr08.earned_level == 0, dr08.limitations
        assert not result.complete


@pytest.mark.parametrize("attack", ["missing-coverage", "wrong-control", "criterion-cross-control"])
def test_shared_run_requires_control_and_criterion_specific_coverage(tmp_path, attack):
    document = control_specific_run_fixture(tmp_path)
    if attack == "missing-coverage":
        document["verificationRuns"]["fixture-run"]["evidenceRefs"].remove("evidence-GOV-01")
    elif attack == "wrong-control":
        document["evidence"]["evidence-GOV-01"]["controlIds"] = ["GOV-02"]
    else:
        document["controls"]["GOV-01"]["criteriaResults"]["AC-01"]["evidenceRefs"] = [
            "evidence-GOV-02"
        ]
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert not result.complete
    assert result.verified_points == 0
    control = next(control for control in result.controls if control.control_id == "GOV-01")
    expected = (
        "Criterion evidence is absent from control evidence"
        if attack == "criterion-cross-control"
        else "Verification run lacks evidence for control: fixture-run/GOV-01"
    )
    assert expected in control.limitations


@pytest.mark.parametrize("unused_run", [False, True], ids=["shared-run", "unused-run"])
@pytest.mark.parametrize("attack", ["procedure", "chronology", "content", "unresolved"])
def test_shared_run_checks_all_evidence_even_for_other_controls(tmp_path, unused_run, attack):
    document = control_specific_run_fixture(tmp_path)
    run = document["verificationRuns"]["fixture-run"]
    if unused_run:
        document["verificationRuns"]["unused-run"] = {
            **run,
            "evidenceRefs": ["evidence-GOV-01", "evidence-GOV-02"],
        }
        run["evidenceRefs"].remove("evidence-GOV-02")
        # GOV-02 retains its own valid run; the malformed record is referenced
        # only by the otherwise unused run inspected by the integrity sweep.
        document["evidence"]["valid-GOV-02"] = dict(document["evidence"]["evidence-GOV-02"])
        run["evidenceRefs"].append("valid-GOV-02")
        document["controls"]["GOV-02"]["evidenceRefs"] = ["valid-GOV-02"]
        for criterion in document["controls"]["GOV-02"]["criteriaResults"].values():
            criterion["evidenceRefs"] = ["valid-GOV-02"]
        run = document["verificationRuns"]["unused-run"]
    evidence = document["evidence"]["evidence-GOV-02"]
    if attack == "procedure":
        evidence["procedureRef"] = "different-procedure"
    elif attack == "chronology":
        evidence["observedAt"] = stamp(-99)
    elif attack == "content":
        evidence["sha256"] = "d" * 64
    else:
        run["evidenceRefs"].append("unresolved-evidence")
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert not result.complete
    assert result.production_decision == "NOT_APPROVED"
    assert result.verified_points == 0
    ref = "unused-run" if unused_run else "fixture-run"
    expected = {
        "procedure": f"Run/evidence procedure or chronology mismatch: {ref}",
        "chronology": f"Run/evidence procedure or chronology mismatch: {ref}",
        "content": "Evidence content verification failed: evidence-GOV-02",
        "unresolved": "Unresolved evidence: unresolved-evidence",
    }[attack]
    assert expected in result.errors


@pytest.mark.parametrize("level,state", [(1, "DEFINED"), (2, "IMPLEMENTED"), (3, "VERIFIED")])
def test_cumulative_partial_credit_is_exact_without_approving_release(tmp_path, level, state):
    document = complete_fixture(tmp_path)
    for record in document["controls"].values():
        record.update(state=state, maturityLevel=level)
    document["assessmentState"] = "DRAFT"
    document["results"].update(
        assessmentScore=25 * level,
        verifiedPoints=25 * level,
        assuredControls=0,
        gateVerdict="UNKNOWN",
        productionDecision="NOT_APPROVED",
    )
    for gate in document["gates"].values():
        gate["status"] = "UNKNOWN"
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert result.verified_points == 25 * level, result.controls[0].limitations
    assert not result.complete
    assert set(result.gates.values()) == {"UNKNOWN"}


@pytest.mark.parametrize(
    "attack",
    [
        "missing-control",
        "unknown-control",
        "weight",
        "denominator",
        "level",
        "criterion-text",
        "criterion-missing",
        "failed-criterion",
        "unknown-criterion",
        "unresolved-evidence",
        "unresolved-run",
        "criterion-run",
        "criterion-evidence",
        "run-failed",
        "run-subject",
        "evidence-subject",
        "control-subject",
        "synthetic",
        "tamper",
        "empty",
        "missing-file",
        "escape",
        "absolute",
        "windows-path",
        "backslash",
        "future-observation",
        "stale",
        "expired-evidence",
        "collect-before-observe",
        "verify-before-run",
        "review-before-verify",
        "expired-review",
        "future-review",
        "bad-date",
        "naive-date",
        "unresolved-finding",
        "unresolved-exception",
        "unknown-applicability",
        "dirty-subject",
        "commit",
        "subject-digest",
        "artifact-digest",
        "artifact-provenance",
        "duplicate-artifact",
        "forged-total",
        "gate-membership",
    ],
)
def test_adversarial_assessment_cannot_complete(tmp_path, attack):
    document = complete_fixture(tmp_path)
    control = document["controls"]["GOV-01"]
    evidence = document["evidence"]["fixture-evidence"]
    run = document["verificationRuns"]["fixture-run"]
    criterion = control["criteriaResults"]["AC-01"]
    if attack == "missing-control":
        del document["controls"]["GOV-01"]
    elif attack == "unknown-control":
        document["controls"]["FAKE-01"] = control.copy()
    elif attack == "weight":
        control["weight"] = 2
    elif attack == "denominator":
        document["results"]["maximum"] = 99
    elif attack == "level":
        control["maturityLevel"] = 5
    elif attack == "criterion-text":
        criterion["criterion"] = "easier acceptance"
    elif attack == "criterion-missing":
        del control["criteriaResults"]["AC-01"]
    elif attack == "failed-criterion":
        criterion["status"] = "FAIL"
    elif attack == "unknown-criterion":
        criterion["status"] = "UNKNOWN"
    elif attack == "unresolved-evidence":
        control["evidenceRefs"] = ["missing"]
    elif attack == "unresolved-run":
        control["verificationRunRefs"] = ["missing"]
    elif attack == "criterion-run":
        criterion["verificationRef"] = "missing"
    elif attack == "criterion-evidence":
        criterion["evidenceRefs"] = ["missing"]
    elif attack == "run-failed":
        run["result"] = "FAIL"
    elif attack == "run-subject":
        run["subjectBindingSha256"] = "d" * 64
    elif attack == "evidence-subject":
        evidence["subjectBindingSha256"] = "d" * 64
    elif attack == "control-subject":
        control["subjectBindingSha256"] = "d" * 64
    elif attack == "synthetic":
        evidence["isSynthetic"] = True
    elif attack == "tamper":
        (tmp_path / "observation.txt").write_bytes(b"changed")
    elif attack == "empty":
        (tmp_path / "observation.txt").write_bytes(b"")
    elif attack == "missing-file":
        (tmp_path / "observation.txt").unlink()
    elif attack == "escape":
        evidence["location"] = "../observation.txt"
    elif attack == "absolute":
        evidence["location"] = "/etc/passwd"
    elif attack == "windows-path":
        evidence["location"] = "C:/Windows/win.ini"
    elif attack == "backslash":
        evidence["location"] = "..\\observation.txt"
    elif attack == "future-observation":
        evidence["observedAt"] = stamp(1)
    elif attack == "stale":
        evidence["observedAt"] = stamp(-1500)
    elif attack == "expired-evidence":
        evidence["expiresAt"] = stamp(-1)
    elif attack == "collect-before-observe":
        evidence["collectedAt"] = stamp(-121)
    elif attack == "verify-before-run":
        control["verifiedAt"] = stamp(-101)
    elif attack == "review-before-verify":
        control["reviewedAt"] = stamp(-81)
    elif attack == "expired-review":
        control["nextReviewDueAt"] = stamp(-1)
    elif attack == "future-review":
        control["reviewedAt"] = stamp(1)
    elif attack == "bad-date":
        evidence["observedAt"] = "2026-02-30T12:00:00Z"
    elif attack == "naive-date":
        evidence["observedAt"] = "2026-11-03T12:00:00"
    elif attack == "unresolved-finding":
        control["findingRefs"] = ["missing"]
    elif attack == "unresolved-exception":
        control["exceptionRef"] = "missing"
    elif attack == "unknown-applicability":
        document["conditionalGateDecisions"]["PKI-10"]["active"] = None
    elif attack == "dirty-subject":
        document["subject"]["workingTreePatchSha256"] = "d" * 64
    elif attack == "commit":
        document["subject"]["gitCommit"] = "main"
    elif attack == "subject-digest":
        document["subject"]["configSha256"] = "not-a-digest"
    elif attack == "artifact-digest":
        document["subject"]["releaseArtifacts"][0]["sha256"] = "invalid"
    elif attack == "artifact-provenance":
        document["subject"]["releaseArtifacts"][0]["provenanceRef"] = None
    elif attack == "duplicate-artifact":
        document["subject"]["releaseArtifacts"] *= 2
    elif attack == "forged-total":
        document["results"]["verifiedPoints"] = 99.75
    elif attack == "gate-membership":
        document["gates"]["G-01"]["mandatoryControlIds"] = []
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert not result.complete
    assert result.production_decision == "NOT_APPROVED"


@pytest.mark.parametrize(
    "failure",
    [
        "offline",
        "expired",
        "author",
        "owner",
        "verifier",
        "scope",
        "evidence",
        "control",
        "run",
        "gate",
        "applicability",
        "release",
        "objective",
    ],
)
def test_authority_failure_or_invalid_identity_denies_completion(tmp_path, failure):
    document = complete_fixture(tmp_path)
    backend = FixtureAuthority(document)
    if failure == "offline":
        backend.offline = True
    elif failure == "expired":
        backend.expired = True
    elif failure == "author":
        backend.actor = "fixture-author"
    elif failure == "owner":
        backend.actor = document["controls"]["GOV-01"]["accountableOwnerRef"]
    elif failure == "verifier":
        backend.actor = "fixture-operator"
    else:
        backend.deny = {
            "scope": "scope",
            "evidence": "evidence:fixture-evidence",
            "control": "control:GOV-01:level:4",
            "run": "run:fixture-run",
            "gate": "gate:G-01",
            "applicability": "applicability:PKI-10",
            "release": "release:independentAssessor",
            "objective": "objective:apiAvailability",
        }[failure]
    assert not evaluate_enterprise(save(tmp_path, document), now=NOW, backend=backend).complete


def test_changed_claims_invalidate_preexisting_approvals(tmp_path):
    document = complete_fixture(tmp_path)
    backend = FixtureAuthority(document)
    document["evidence"]["fixture-evidence"]["actualOutcome"] = "changed after review"
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=backend)
    assert result.verified_points == 0


@pytest.mark.parametrize(
    "raw",
    ['{"controls":{},"controls":{}}', '{"x":NaN}', '{"x":Infinity}', "[]", '"wrong"', "{broken"],
)
def test_ambiguous_or_malformed_json_rejected(tmp_path, raw):
    path = tmp_path / "invalid.json"
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ConfigurationError):
        evaluate_enterprise(path, now=NOW)


def test_controlled_evidence_is_never_fetched_without_explicit_backend(tmp_path):
    document = complete_fixture(tmp_path)
    document["evidence"]["fixture-evidence"].update(
        locationKind="CONTROLLED_URI", location="https://fixture.invalid/evidence"
    )
    path = save(tmp_path, document)
    assert evaluate_enterprise(path, now=NOW, backend=FixtureAuthority(document)).complete
    assert not evaluate_enterprise(path, now=NOW).complete


def test_cli_exports_all_decisions_and_exits_incomplete(tmp_path, capsys):
    path = enterprise.initialize_enterprise(tmp_path / "assessment.json")
    args = cli.build_parser().parse_args(["enterprise-score", str(path), "--json"])
    assert args.func(args) == 2
    export = json.loads(capsys.readouterr().out)
    assert export["verified_points"] == 0 and len(export["controls"]) == 100
    args = cli.build_parser().parse_args(["enterprise-score", str(path)])
    assert args.func(args) == 2
    assert "0/100" in capsys.readouterr().out


def test_cli_accepts_independently_supplied_provenance_inputs(tmp_path, capsys, monkeypatch):
    document = complete_fixture(tmp_path)
    path = save(tmp_path, document)
    monkeypatch.setattr(cli, "HttpsAssuranceBackend", lambda _: FixtureAuthority(document))
    monkeypatch.setattr(cli, "evaluate_enterprise", lambda *args, **kwargs: evaluate_engine(
        *args, now=NOW, **kwargs,
    ))
    args = cli.build_parser().parse_args([
        "enterprise-score", str(path), "--json", "--authority-config", "authority.json",
        "--provenance-inputs", str(FIXTURE_PROVENANCE_INPUTS),
        "--source-checkout", str(FIXTURE_SOURCE_CHECKOUT),
    ])
    assert args.func(args) == 0
    assert json.loads(capsys.readouterr().out)["artifact_provenance_sha256"]


def test_naive_evaluation_time_is_rejected(tmp_path):
    path = enterprise.initialize_enterprise(tmp_path / "assessment.json")
    with pytest.raises(ConfigurationError):
        evaluate_enterprise(path, now=datetime(2026, 11, 3))


def add_register_records(document):
    binding = scope_digest(document)
    document["findings"] = [
        {
            "id": "fixture-finding",
            "controlIds": ["GOV-01"],
            "severity": "P1",
            "state": "CLOSED",
            "summary": "fixture only",
            "ownerRef": "fixture-owner",
            "openedAt": stamp(-300),
            "dueAt": stamp(1440),
            "closedAt": stamp(-60),
            "closureApprovalRef": "fixture",
            "closureEvidenceRefs": ["fixture-evidence"],
        }
    ]
    document["exceptions"] = [
        {
            "id": "fixture-exception",
            "controlIds": ["GOV-01"],
            "criterionRefs": ["GOV-01/AC-01"],
            "state": "CLOSED",
            "impact": "fixture",
            "compensatingMeasures": "fixture",
            "ownerRef": "fixture-owner",
            "approvalRef": "fixture",
            "approvedAt": stamp(-240),
            "expiresAt": stamp(1440),
            "remediationPlan": "fixture",
            "closedAt": stamp(-60),
            "closureApprovalRef": "fixture",
            "closureEvidenceRefs": ["fixture-evidence"],
            "mayOverrideGate": False,
            "mayEarnMissingCredit": False,
        }
    ]
    document["changeImpactReviews"] = [
        {
            "id": "fixture-change",
            "changeRef": "fixture",
            "previousSubjectSha256": "d" * 64,
            "currentSubjectSha256": binding,
            "affectedControlIds": list(document["controls"]),
            "unaffectedControlIds": [],
            "rationale": "fixture",
            "evidenceRefs": ["fixture-evidence"],
            "reviewApprovalRef": "fixture",
            "reviewedAt": stamp(-60),
        }
    ]
    document["auditTrail"] = [
        {
            "id": "fixture-audit",
            "action": "fixture only",
            "actorRef": "fixture-reviewer",
            "at": stamp(-60),
            "subjectBindingSha256": binding,
            "controlledRecordRef": "fixture",
        }
    ]


def test_closed_registers_and_reviewed_change_history_can_be_assessed(tmp_path):
    document = complete_fixture(tmp_path)
    add_register_records(document)
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert result.complete, result.errors


def test_approval_bindings_match_every_evaluator_request(tmp_path):
    from certweaver.enterprise_approvals import APPROVAL_PHASES, approval_bindings

    document = complete_fixture(tmp_path)
    add_register_records(document)
    path = save(tmp_path, document)
    original = path.read_bytes()
    calls = set()

    class RecordingAuthority(FixtureAuthority):
        def approval(self, reference, *, purpose, payload_sha256, now):
            calls.add((purpose, payload_sha256))
            return super().approval(
                reference, purpose=purpose, payload_sha256=payload_sha256, now=now,
            )

    result = evaluate_enterprise(path, now=NOW, backend=RecordingAuthority(document))
    assert result.complete, result.errors
    requested = set()
    for phase in APPROVAL_PHASES:
        proof = ({
            "source_checkout": FIXTURE_SOURCE_CHECKOUT,
            "provenance_inputs": FIXTURE_PROVENANCE_INPUTS,
        } if phase == "release" else {})
        report = approval_bindings(path, phase, now=NOW, **proof)
        assert report["status"] == "UNAPPROVED_BINDINGS"
        assert report["scopeSha256"] == result.subject_sha256
        assert report["reviewSha256"] == result.review_sha256
        for binding in report["bindings"]:
            requested.add((binding["purpose"], binding["payloadSha256"]))
            assert binding["referenceRecorded"]
            located = document
            for token in binding["referencePointer"].split("/")[1:]:
                key = token.replace("~1", "/").replace("~0", "~")
                located = located[int(key)] if isinstance(located, list) else located[key]
            assert isinstance(located, str) and located
    assert calls == requested
    assert path.read_bytes() == original


def test_approval_bindings_cli_labels_draft_and_omits_record_locators(tmp_path, capsys):
    document = template()
    document["subject"]["scopeApprovalRef"] = "restricted:scope-record"
    path = save(tmp_path, document)
    args = cli.build_parser().parse_args([
        "enterprise-approval-bindings", str(path), "--phase", "scope",
    ])
    assert args.func(args) == 0
    raw = capsys.readouterr().out
    assert "restricted:scope-record" not in raw
    report = json.loads(raw)
    assert report["assessmentState"] == "DRAFT"
    assert report["status"] == "UNAPPROVED_BINDINGS"
    assert len(report["bindings"]) == 33
    assert report["bindings"][0] == {
        "purpose": "scope",
        "payloadSha256": scope_digest(document),
        "referencePointer": "/subject/scopeApprovalRef",
        "referenceRecorded": True,
    }


@pytest.mark.parametrize("fault", ["wrong-subject", "wrong-package", "duplicate-audit"])
def test_approval_bindings_reject_ambiguous_or_stale_records(tmp_path, fault):
    from certweaver.enterprise_approvals import approval_bindings

    document = complete_fixture(tmp_path)
    add_register_records(document)
    run = document["verificationRuns"]["fixture-run"]
    if fault == "wrong-subject":
        run["subjectBindingSha256"] = "0" * 64
    elif fault == "wrong-package":
        run["stagingExecution"]["inventoryFileSha256"] = "0" * 64
    else:
        document["auditTrail"] *= 2
    with pytest.raises(ConfigurationError, match="(different scope|mismatched staging|unique IDs)"):
        approval_bindings(save(tmp_path, document), "review" if fault == "duplicate-audit"
                          else "execution")


def test_release_bindings_are_withheld_for_draft_or_missing_proof(tmp_path, capsys):
    parser = cli.build_parser()
    for document, expected in (
        (template(), "FINAL_ASSESSMENT_REQUIRED"),
        (complete_fixture(tmp_path), "RELEASE_PROOF_REQUIRED"),
    ):
        args = parser.parse_args([
            "enterprise-approval-bindings", str(save(tmp_path, document)), "--phase", "release",
        ])
        assert args.func(args) == 2
        exported = json.loads(capsys.readouterr().out)
        assert exported["status"] == expected
        assert exported["bindings"] == []


def test_release_bindings_require_matching_source_even_with_provenance(tmp_path, monkeypatch):
    from certweaver.enterprise_approvals import approval_bindings

    monkeypatch.setattr("certweaver.staging_source.compare_subject_source",
                        lambda *a, **kw: ({}, ("packagingDefinitionSha256",)))
    path = save(tmp_path, complete_fixture(tmp_path))
    report = approval_bindings(
        path, "release", now=NOW, source_checkout=FIXTURE_SOURCE_CHECKOUT,
        provenance_inputs=FIXTURE_PROVENANCE_INPUTS,
    )
    assert report["status"] == "RELEASE_PROOF_REQUIRED"
    assert report["bindings"] == []
    assert "artifactProvenanceSha256" not in report


@pytest.mark.parametrize(
    "attack",
    [
        "open-finding",
        "accepted-risk",
        "active-exception",
        "fake-closure",
        "closure-evidence",
        "duplicate-finding",
        "duplicate-exception",
        "duplicate-change",
        "duplicate-audit",
        "change-overlap",
        "change-missing",
        "change-subject",
        "change-same-subject",
        "change-approval",
        "audit-subject",
        "audit-future",
        "audit-approval",
        "count",
        "gate-total",
        "no-gate-approval",
        "no-release-approval",
        "no-objective-approval",
    ],
)
def test_register_or_summary_integrity_failure_never_reports_accepted_100(tmp_path, attack):
    document = complete_fixture(tmp_path)
    add_register_records(document)
    deny = None
    if attack == "open-finding":
        document["findings"][0]["state"] = "OPEN"
    elif attack == "accepted-risk":
        document["findings"][0]["state"] = "ACCEPTED_RISK"
    elif attack == "active-exception":
        document["exceptions"][0]["state"] = "ACTIVE"
    elif attack == "fake-closure":
        deny = "closure:findings:fixture-finding"
    elif attack == "closure-evidence":
        document["findings"][0]["closureEvidenceRefs"] = ["absent"]
    elif attack == "duplicate-finding":
        document["findings"] *= 2
    elif attack == "duplicate-exception":
        document["exceptions"] *= 2
    elif attack == "duplicate-change":
        document["changeImpactReviews"] *= 2
    elif attack == "duplicate-audit":
        document["auditTrail"] *= 2
    elif attack == "change-overlap":
        document["changeImpactReviews"][0]["unaffectedControlIds"] = ["GOV-01"]
    elif attack == "change-missing":
        document["changeImpactReviews"][0]["affectedControlIds"] = []
    elif attack == "change-subject":
        document["changeImpactReviews"][0]["currentSubjectSha256"] = "e" * 64
    elif attack == "change-same-subject":
        document["changeImpactReviews"][0]["previousSubjectSha256"] = scope_digest(document)
    elif attack == "change-approval":
        deny = "change:fixture-change"
    elif attack == "audit-subject":
        document["auditTrail"][0]["subjectBindingSha256"] = "e" * 64
    elif attack == "audit-future":
        document["auditTrail"][0]["at"] = stamp(1)
    elif attack == "audit-approval":
        deny = "audit:fixture-audit"
    elif attack == "count":
        document["results"]["assuredControls"] = 99
    elif attack == "gate-total":
        document["results"]["gateVerdict"] = "UNKNOWN"
    elif attack == "no-gate-approval":
        deny = "gate:G-01"
    elif attack == "no-release-approval":
        deny = "release:serviceOwner"
    elif attack == "no-objective-approval":
        deny = "objective:apiAvailability"
    backend = FixtureAuthority(document)
    backend.deny = deny
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=backend)
    assert not result.complete
    assert result.verified_points < 100
    assert sum(result.category_scores.values()) == result.verified_points
    assert sum(c.earned_level for c in result.controls) / 4 == result.verified_points


@pytest.mark.parametrize("change", ["catalogue", "schema"])
def test_framework_bytes_are_pinned_not_selected_by_assessment(tmp_path, monkeypatch, change):
    root = tmp_path / "framework"
    destination = root / "docs/readiness"
    destination.mkdir(parents=True)
    for name in ("enterprise-controls.v1.json", "enterprise-assessment.schema.json"):
        raw = (project_root() / "docs/readiness" / name).read_bytes()
        if (change == "catalogue" and name.startswith("enterprise-controls")) or (
            change == "schema" and name.endswith("schema.json")
        ):
            raw += b"\n"
        (destination / name).write_bytes(raw)
    enterprise._framework.cache_clear()
    monkeypatch.setattr(enterprise, "project_root", lambda: root)
    try:
        with pytest.raises(ConfigurationError, match="frozen v1 digest"):
            enterprise._framework()
    finally:
        enterprise._framework.cache_clear()


def test_blocked_control_retains_only_authenticated_lower_level_credit(tmp_path):
    document = template()
    document["subject"]["scopeApprovalRef"] = "fixture-scope"
    binding = scope_digest(document)
    # Reuse the well-shaped observation but bind it to this draft scope.
    complete = complete_fixture(tmp_path)
    evidence = complete["evidence"]["fixture-evidence"]
    evidence.update(controlIds=["GOV-01"], subjectBindingSha256=binding)
    document["evidence"]["fixture-evidence"] = evidence
    document["controls"]["GOV-01"].update(
        state="BLOCKED",
        maturityLevel=1,
        blockedReason="fixture missing live input",
        accountableOwnerRef="fixture-owner",
        implementationAuthorRef="fixture-author",
        subjectBindingSha256=binding,
        evidenceRefs=["fixture-evidence"],
        reviewerApprovalRef="fixture-review",
    )
    document["results"].update(
        verifiedPoints=0.25,
        assessmentScore=0.25,
        assessedControls=1,
        unassessedControls=99,
        blockedControls=1,
    )
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert result.verified_points == 0.25, result.errors
    assert not result.complete


def test_large_input_and_missing_input_fail_cleanly(tmp_path, monkeypatch):
    path = tmp_path / "large.json"
    path.write_text('{"field": "too large"}', encoding="utf-8")
    monkeypatch.setattr(enterprise, "MAX_DOCUMENT_BYTES", 8)
    with pytest.raises(ConfigurationError, match="size limit"):
        enterprise.read_document(path)
    with pytest.raises(ConfigurationError):
        enterprise.read_document(tmp_path / "missing.json")


def test_failed_acceptance_cannot_retain_defined_credit(tmp_path):
    document = complete_fixture(tmp_path)
    for record in document["controls"].values():
        record.update(state="DEFINED", maturityLevel=1)
    document["assessmentState"] = "DRAFT"
    document["controls"]["GOV-01"]["criteriaResults"]["AC-01"]["status"] = "FAIL"
    document["results"].update(
        assessmentScore=24.75,
        verifiedPoints=24.75,
        assuredControls=0,
        gateVerdict="FAIL",
        productionDecision="NOT_APPROVED",
    )
    for gate in document["gates"].values():
        gate["status"] = "UNKNOWN"
    document["gates"]["G-01"]["status"] = "FAIL"
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert result.verified_points == 24.75, result.errors
    assert result.controls[0].earned_level == 0
    assert result.gates["G-01"] == "FAIL"
    assert not result.complete


def test_future_gate_check_cannot_authorize_a_release(tmp_path):
    document = complete_fixture(tmp_path)
    document["gates"]["G-01"]["checkedAt"] = stamp(1)
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert not result.complete and result.verified_points == 0


@pytest.mark.parametrize(
    "field", ["operatorRef", "procedureRef", "expectedOutcome", "windowStart", "windowEnd"],
)
def test_scope_approval_cannot_authorize_changed_run_plan(tmp_path, field):
    document = complete_fixture(tmp_path)
    approved = FixtureAuthority(document)
    changed = {"windowStart": stamp(-200), "windowEnd": stamp(-80)}
    document["verificationRuns"]["fixture-run"][field] = changed.get(
        field, "changed-after-authorization",
    )
    # All subsequent reviews cover the changed revision. The run's prior
    # authorization still belongs to the original immutable plan.
    approved.review = review_digest(document)
    for gate_id, gate in document["gates"].items():
        approved.bindings[f"gate:{gate_id}"] = gate_review_digest(approved.review, gate_id, gate)
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert result.verified_points == 0 and not result.complete
    assert "Run lacks prior authenticated authorization: fixture-run" in result.errors


@pytest.mark.parametrize(("changes", "message"), [
    ({"startedAt": -191}, "Verification run falls outside its approved window"),
    ({"finishedAt": -89}, "Verification run falls outside its approved window"),
    ({"windowStart": -90}, "Verification run falls outside its approved window"),
    ({"windowEnd": -200}, "Verification run falls outside its approved window"),
])
def test_run_actual_times_must_fit_authenticated_window(tmp_path, changes, message):
    document = complete_fixture(tmp_path)
    document["verificationRuns"]["fixture-run"].update({
        key: stamp(value) for key, value in changes.items()
    })
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document),
    )
    assert result.verified_points == 0 and not result.complete
    assert f"{message}: fixture-run" in result.errors


def test_run_operator_cannot_authorize_their_own_execution(tmp_path):
    document = complete_fixture(tmp_path)
    document["verificationRuns"]["fixture-run"]["operatorRef"] = "fixture-reviewer"
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document),
    )
    assert result.verified_points == 0 and not result.complete
    assert "Run lacks prior authenticated authorization: fixture-run" in result.errors


def test_run_accepts_the_exact_window_boundaries(tmp_path):
    document = complete_fixture(tmp_path)
    run = document["verificationRuns"]["fixture-run"]
    run.update(startedAt=run["windowStart"], finishedAt=run["windowEnd"])
    approved = FixtureAuthority(document)
    approved.approval_expiries["run:fixture-run"] = NOW - timedelta(minutes=90)
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=approved,
    )
    assert result.complete


@pytest.mark.parametrize(("scenario", "message"), [
    ("exact", None), ("missing-record", "Run lacks a staging package approval binding"),
    ("missing-provenance", "Run lacks a staging package approval binding"),
    ("missing-deadline", "Run lacks the signed qualification deadline"),
    ("missing-effective-inventory", "Run lacks the verified effective Ansible inventory digest"),
    ("missing-playbook-targets", "Run lacks the committed playbook targeting digest"),
    ("changed-playbook-targets", "Run lacks prior authenticated staging package approval"),
    ("changed-effective-inventory", "Run lacks prior authenticated staging package approval"),
    ("missing-authority", "Run lacks the approved change authority assignment"),
    ("wrong-run-approver", "Run decision was issued outside the approved change authority"),
    ("wrong-package-approver", "Package decision was issued outside the approved change authority"),
    ("substituted-authority", "Run pin does not match the staged package approval"),
    ("deputy", None),
    ("expired-qualification", "Signed qualification does not cover the approved run window"),
    ("extended-qualification", "Run lacks prior authenticated staging package approval"),
    ("missing-pin", "Run pin does not match the staged package approval"),
    ("duplicate-pin", "Run pin does not match the staged package approval"),
    ("changed-package", "Run pin does not match the staged package approval"),
    ("unapproved-digest", "Run lacks prior authenticated staging package approval"),
    ("wrong-locator", "Run lacks prior authenticated staging package approval"),
    ("revoked", "Run lacks prior authenticated staging package approval"),
    ("issued-after-run-approval", "Run lacks prior authenticated staging package approval"),
    ("expired-during-window", "Run lacks prior authenticated staging package approval"),
    ("issued-before-prerequisites", "Run lacks prior authenticated staging package approval"),
])
def test_launch_run_requires_prior_package_decision(tmp_path, scenario, message):
    document = complete_fixture(tmp_path)
    run = document["verificationRuns"]["fixture-run"]
    package = run["stagingExecution"]
    original = FixtureAuthority(document).packages.copy()
    if scenario == "missing-record":
        del run["stagingExecution"]
    elif scenario == "missing-provenance":
        del package["artifactProvenanceSha256"]
    elif scenario == "missing-deadline":
        del package["qualificationValidUntil"]
    elif scenario == "missing-effective-inventory":
        del package["effectiveInventorySha256"]
    elif scenario == "missing-playbook-targets":
        del package["playbookTargetingSha256"]
    elif scenario in {"changed-effective-inventory", "changed-playbook-targets"}:
        field = (
            "effectiveInventorySha256" if scenario == "changed-effective-inventory"
            else "playbookTargetingSha256"
        )
        package[field] = "f" * 64
        digest = enterprise.staging_execution_digest(scope_digest(document), package)
        run["expectedOutcome"] = f"fixture\nstagingExecutionSha256={digest}"
    elif scenario == "missing-authority":
        del package["changeAuthority"]
        digest = enterprise.staging_execution_digest(scope_digest(document), package)
        run["expectedOutcome"] = f"fixture\nstagingExecutionSha256={digest}"
    elif scenario == "substituted-authority":
        package["changeAuthority"]["deputyRef"] = "different-deputy"
    elif scenario in {"expired-qualification", "extended-qualification"}:
        offset = -91 if scenario == "expired-qualification" else -89
        package["qualificationValidUntil"] = stamp(offset)
        digest = enterprise.staging_execution_digest(scope_digest(document), package)
        run["expectedOutcome"] = f"fixture\nstagingExecutionSha256={digest}"
    elif scenario == "missing-pin":
        run["expectedOutcome"] = "fixture"
    elif scenario == "duplicate-pin":
        run["expectedOutcome"] += "\n" + run["expectedOutcome"].splitlines()[-1]
    elif scenario in {"changed-package", "unapproved-digest"}:
        package["inventoryFileSha256"] = "f" * 64
        if scenario == "unapproved-digest":
            digest = enterprise.staging_execution_digest(scope_digest(document), package)
            run["expectedOutcome"] = f"fixture\nstagingExecutionSha256={digest}"
    elif scenario == "wrong-locator":
        package["approvalRef"] = "unrelated-approval"
    approved = FixtureAuthority(document)
    approved.packages = original
    if scenario == "wrong-run-approver":
        approved.approval_actors["run:fixture-run"] = "unassigned-actor"
    elif scenario == "wrong-package-approver":
        approved.approval_actors[enterprise.EXECUTION_PURPOSE] = "unassigned-actor"
    elif scenario == "deputy":
        approved.approval_actors["run:fixture-run"] = "fixture-deputy"
    if scenario == "revoked":
        approved.deny = enterprise.EXECUTION_PURPOSE
    elif scenario == "issued-after-run-approval":
        approved.approval_times[enterprise.EXECUTION_PURPOSE] = NOW - timedelta(minutes=230)
    elif scenario == "expired-during-window":
        approved.approval_expiries[enterprise.EXECUTION_PURPOSE] = NOW - timedelta(minutes=91)
    elif scenario == "issued-before-prerequisites":
        approved.approval_times[enterprise.EXECUTION_PURPOSE] = NOW - timedelta(minutes=250)
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    if message is None:
        assert result.complete, result.errors
        assert result.verified_points == 100
    else:
        assert result.verified_points == 0 and not result.complete
        assert f"{message}: fixture-run" in result.errors


@pytest.mark.parametrize(
    "failure", ["issued-during-window", "expires-before-end", "revoked", "legacy-record"],
)
def test_run_authority_must_cover_the_entire_window(tmp_path, failure):
    document = complete_fixture(tmp_path)
    approved = FixtureAuthority(document)
    run = document["verificationRuns"]["fixture-run"]
    if failure == "issued-during-window":
        approved.approval_times["run:fixture-run"] = NOW - timedelta(minutes=185)
    elif failure == "expires-before-end":
        approved.approval_expiries["run:fixture-run"] = NOW - timedelta(minutes=95)
    elif failure == "revoked":
        approved.deny = "run:fixture-run"
    else:
        del run["windowEnd"]
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert result.verified_points == 0 and not result.complete
    if failure == "legacy-record":
        assert any("windowEnd" in issue for issue in result.errors)
    else:
        assert "Run lacks prior authenticated authorization: fixture-run" in result.errors


@pytest.mark.parametrize("field", ["action", "actorRef", "at"])
def test_audit_approval_cannot_be_replayed_for_edited_event(tmp_path, field):
    document = complete_fixture(tmp_path)
    add_register_records(document)
    approved = FixtureAuthority(document)
    document["auditTrail"][0][field] = stamp(-70) if field == "at" else "edited-audit-record"
    assert review_digest(document) == approved.review
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert "Unverified audit record: fixture-audit" in result.errors
    assert result.verified_points == 0 and not result.complete


def test_gate_approval_requires_the_actual_rationale(tmp_path):
    document = complete_fixture(tmp_path)
    approved = FixtureAuthority(document)
    document["gates"]["G-01"]["rationale"] = "edited category rationale"
    assert review_digest(document) == approved.review
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert "Stored gate status differs from recomputed decision: G-01" in result.errors
    assert result.verified_points == 0 and not result.complete


def test_gate_check_must_follow_control_reviews(tmp_path):
    document = complete_fixture(tmp_path)
    document["gates"]["G-01"]["checkedAt"] = stamp(-61)
    result = evaluate_enterprise(
        save(tmp_path, document), now=NOW, backend=FixtureAuthority(document)
    )
    assert "Stored gate status differs from recomputed decision: G-01" in result.errors
    assert result.verified_points == 0 and not result.complete


def test_gate_check_must_follow_authenticated_control_review(tmp_path):
    document = complete_fixture(tmp_path)
    approved = FixtureAuthority(document)
    approved.approval_times["control:GOV-01:level:4"] = NOW - timedelta(minutes=20)
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert "Stored gate status differs from recomputed decision: G-01" in result.errors
    assert result.verified_points == 0 and not result.complete


@pytest.mark.parametrize(
    "level,state", [(1, "DEFINED"), (2, "IMPLEMENTED"), (3, "VERIFIED"), (4, "ASSURED")],
)
def test_control_review_must_follow_evidence_approval(tmp_path, level, state):
    document = complete_fixture(tmp_path)
    document["assessmentState"] = "DRAFT"
    record = document["controls"]["GOV-01"]
    record.update(maturityLevel=level, state=state)
    document["results"].update(
        assessmentScore=None, verifiedPoints=0, productionDecision="NOT_APPROVED",
    )
    approved = FixtureAuthority(document)
    approved.approval_times["evidence:fixture-evidence"] = NOW - timedelta(minutes=20)
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert "Control review predates authenticated evidence review" in result.controls[0].limitations
    assert result.verified_points == 0 and not result.complete


@pytest.mark.parametrize(("failure", "reason"), [
    ("review", "Control review predates verification"),
    ("collection", "Control verified before referenced evidence was collected"),
    ("collector", "Evidence lacks authenticated independent review: fixture-evidence"),
])
def test_control_requires_verified_and_independently_reviewed_evidence(tmp_path, failure, reason):
    document = complete_fixture(tmp_path)
    document["assessmentState"] = "DRAFT"
    document["results"].update(
        assessmentScore=None, verifiedPoints=0, productionDecision="NOT_APPROVED",
    )
    record = document["controls"]["GOV-01"]
    evidence = document["evidence"]["fixture-evidence"]
    record.update(maturityLevel=3, state="VERIFIED")
    if failure == "collection":
        evidence["collectedAt"] = stamp(-79)
    if failure == "collector":
        evidence["collectorRef"] = "fixture-reviewer"
    approved = FixtureAuthority(document)
    if failure == "review":
        approved.approval_times["evidence:fixture-evidence"] = NOW - timedelta(minutes=85)
        approved.approval_times["control:GOV-01:level:3"] = NOW - timedelta(minutes=81)
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert reason in result.controls[0].limitations
    assert result.verified_points == 0 and not result.complete


def test_release_approvals_must_follow_gate_approvals(tmp_path):
    document = complete_fixture(tmp_path)
    approved = FixtureAuthority(document)
    approved.approval_times["gate:G-01"] = NOW - timedelta(minutes=20)
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert "Missing/mismatched authenticated release approval: serviceOwner" in result.errors
    assert result.verified_points == 0 and not result.complete


@pytest.mark.parametrize("purpose", ["scope", "objective:apiAvailability", "applicability:PKI-10"])
def test_preflight_decisions_must_predate_run_start(tmp_path, purpose):
    document = complete_fixture(tmp_path)
    approved = FixtureAuthority(document)
    approved.approval_times[purpose] = NOW - timedelta(minutes=150)
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    expected = "Run lacks timely scope, objective and applicability reviews: fixture-run"
    assert expected in result.errors
    assert result.verified_points == 0 and not result.complete


@pytest.mark.parametrize("purpose", ["scope", "objective:apiAvailability", "applicability:PKI-10"])
def test_prerequisite_reviews_must_predate_the_run_decision(tmp_path, purpose):
    document = complete_fixture(tmp_path)
    approved = FixtureAuthority(document)
    approved.approval_times[purpose] = NOW - timedelta(minutes=220)
    result = evaluate_enterprise(save(tmp_path, document), now=NOW, backend=approved)
    assert "Run was authorized before its prerequisite reviews: fixture-run" in result.errors
    assert result.verified_points == 0 and not result.complete
