"""Exercise the read-only authority client against a real mutual-TLS fixture."""

import hashlib
import json
import os
import ssl
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from test_enterprise import FIXTURE_PROVENANCE_INPUTS, FIXTURE_SOURCE_CHECKOUT, save
from test_enterprise import complete_fixture as assessment_fixture
from test_enterprise import (
    release_provenance_fixture as consumer_proof,  # noqa: F401 - registers the pytest fixture
)
from test_enterprise import release_source_fixture as consumer_source  # noqa: F401
from test_staging import inspect as inspect_staging
from test_staging import packet as staging_packet  # noqa: F401 - registers the pytest fixture

from certweaver.assurance import HttpsAssuranceBackend
from certweaver.cli import build_parser
from certweaver.enterprise import (
    EXECUTION_PURPOSE,
    canonical_digest,
    evaluate_enterprise,
    gate_review_digest,
    initialize_enterprise,
    release_approval_digest,
    review_digest,
    run_authorization_digest,
    staging_execution_digest,
)
from certweaver.errors import ConfigurationError

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX assurance controller")
NOW = datetime(2026, 11, 13, 12, tzinfo=UTC)
PIN = "3" * 64


@pytest.fixture
def authority(tmp_path):
    now = datetime.now(UTC)

    def issue(name, issuer=None, usage=None):
        key = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        cert = (
            x509.CertificateBuilder().subject_name(subject)
            .issuer_name(issuer[0] if issuer else subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True
            )
        )
        if usage:
            cert = cert.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        if usage == ExtendedKeyUsageOID.SERVER_AUTH:
            cert = cert.add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
            )
        if issuer is None:
            cert = cert.add_extension(
                x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                critical=True,
            )
        cert = cert.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        issuer_key = issuer[1] if issuer else key
        cert = cert.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False
        ).sign(issuer_key, algorithm=None)
        cert_path = tmp_path / (name + ".pem")
        key_path = tmp_path / (name + ".key")
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        key_path.chmod(0o600)
        return subject, key, str(cert_path), str(key_path)

    ca = issue("ca")
    _, _, server_cert, server_key = issue("localhost", ca, ExtendedKeyUsageOID.SERVER_AUTH)
    _, _, client_cert, client_key = issue("client", ca, ExtendedKeyUsageOID.CLIENT_AUTH)
    state = {"mutation": None, "calls": [], "resolution": None, "denial": None}
    evidence = b"actual bytes of a test evidence fixture"

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state["calls"].append((self.path, request))
            assert self.connection.getpeercert()
            mode = state["mutation"]
            if mode == "redirect":
                self.send_response(307)
                self.send_header("Location", "/wrong")
                self.end_headers()
                return
            if mode == "missing":
                self.send_error(404)
                return
            if state["denial"]:
                status = state["denial"](self.path, request)
                if status is not None:
                    self.send_error(status)
                    return
            if self.path.endswith("approval"):
                record = {
                    **request, "state": "APPROVED", "actorRef": "issuer:reviewer-id",
                    "approvedAt": (NOW - timedelta(minutes=1)).isoformat(),
                    "expiresAt": (NOW + timedelta(minutes=1)).isoformat(),
                }
                if state["resolution"]:
                    record.update(state["resolution"](request))
                if mode in record:
                    record[mode] = "withdrawn" if mode == "state" else "changed"
                if mode == "actorRef":
                    record[mode] = "invalid actor with spaces"
                if mode == "expiry":
                    record["expiresAt"] = NOW.isoformat()
                raw = json.dumps(record).encode()
                if mode == "duplicate":
                    raw = raw[:-1] + b', "actorRef": "another"}'
                mime = "application/json"
            else:
                raw, mime = evidence, "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(raw)))
            if mode == "duplicate-length":
                self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(server_cert, server_key)
        tls.load_verify_locations(cafile=ca[2])
        tls.verify_mode = ssl.CERT_REQUIRED
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        config = tmp_path / "authority.json"
        config.write_text(json.dumps({
            "origin": f"https://localhost:{server.server_port}", "caFile": ca[2],
            "clientCertificateFile": client_cert, "clientKeyFile": client_key,
        }), encoding="utf-8")
        try:
            yield config, state, evidence
        finally:
            server.shutdown()
            worker.join()


def test_pinned_service_authenticates_approval_and_evidence(authority):
    config, state, evidence = authority
    backend = HttpsAssuranceBackend(config)
    assert backend.approval(
        "ledger:item/7", purpose="control:GOV-01:level:4", payload_sha256=PIN, now=NOW
    ).actor_ref == "issuer:reviewer-id"
    foreign_locator = "https://never-contact.example/record"
    digest = hashlib.sha256(evidence).hexdigest()
    assert backend.evidence(foreign_locator, sha256=digest) == evidence
    assert backend.evidence(foreign_locator, sha256=PIN) is None
    assert state["calls"][1][0] == "/v1/resolve/evidence"
    assert state["calls"][1][1]["location"] == foreign_locator


@pytest.mark.parametrize("mode", [
    "reference", "purpose", "payloadSha256", "actorRef", "expiry", "state",
    "duplicate", "missing", "redirect", "duplicate-length",
])
def test_authority_denies_changed_or_invalid_response(authority, mode):
    config, state, _ = authority
    state["mutation"] = mode
    backend = HttpsAssuranceBackend(config)
    assert backend.approval("ledger:item/7", purpose="scope", payload_sha256=PIN, now=NOW) is None
    assert len(state["calls"]) == 1


def test_wrong_tls_name_refuses_to_send_requests(authority):
    config, state, _ = authority
    config.write_text(config.read_text().replace("localhost:", "127.0.0.1:"), encoding="utf-8")
    backend = HttpsAssuranceBackend(config)
    assert backend.approval("ledger:item/7", purpose="scope", payload_sha256=PIN, now=NOW) is None
    assert not state["calls"]


def test_rejects_readable_client_key(authority):
    config, _, _ = authority
    (config.parent / "client.key").chmod(0o644)
    with pytest.raises(ConfigurationError, match="Cannot safely load"):
        HttpsAssuranceBackend(config)


def test_assurance_probe_cli_checks_explicit_policy_through_mtls(authority, tmp_path, capsys):
    config, state, raw_evidence = authority
    expected_approval = {"reference": "ledger:current", "purpose": "scope", "payloadSha256": PIN}
    expected_evidence = {
        "location": "ledger:readable", "sha256": hashlib.sha256(raw_evidence).hexdigest(),
    }
    state["denial"] = lambda path, request: (
        None if request == (expected_approval if path.endswith("approval") else expected_evidence)
        else 403
    )
    moment = datetime.now(UTC)
    state["resolution"] = lambda _: {
        "approvedAt": (moment - timedelta(minutes=1)).isoformat(),
        "expiresAt": (moment + timedelta(minutes=5)).isoformat(),
    }
    raw_plan = json.dumps({
        "schema": "certweaver.assurance-probe.v1",
        "approval": {**expected_approval, "expectedActorRef": "issuer:reviewer-id"},
        "alternatePurpose": EXECUTION_PURPOSE,
        "deniedApprovalRefs": {
            label: f"ledger:{label}" for label in ("revoked", "expired", "unknown")
        },
        "evidence": expected_evidence,
        "restrictedEvidence": {"location": "ledger:restricted", "sha256": "4" * 64},
    }).encode()
    plan = tmp_path / "probe.json"
    plan.write_bytes(raw_plan)
    plan.chmod(0o600)
    args = build_parser().parse_args([
        "assurance-probe", "--authority-config", str(config), "--plan", str(plan),
    ])
    assert args.func(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"]
    assert report["planSha256"] == hashlib.sha256(raw_plan).hexdigest()
    assert report["checks"]["restricted_evidence"] == {"passed": True, "httpStatus": 403}
    assert len(state["calls"]) == 10
    plan.chmod(0o644)
    with pytest.raises(ConfigurationError, match="Cannot safely read"):
        args.func(args)
    assert len(state["calls"]) == 10


def test_live_client_does_not_turn_blank_assessment_into_approval(authority, tmp_path, capsys):
    config, state, _ = authority
    assessment = initialize_enterprise(tmp_path / "assessment.json")
    args = build_parser().parse_args([
        "enterprise-score", str(assessment), "--authority-config", str(config), "--json",
    ])
    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["verified_points"] == 0
    assert result["production_decision"] == "NOT_APPROVED"
    assert not state["calls"]


def test_staging_run_cli_resolves_both_approvals_over_mtls(authority, request, capsys):
    authority_path, state, _ = authority
    packet = request.getfixturevalue("staging_packet")
    root, _, inputs, config, inventory = packet
    moment = datetime.now(UTC)
    start = moment - timedelta(minutes=10)
    end = moment + timedelta(minutes=30)
    inputs["execution"].update(windowStart=start.isoformat(), windowEnd=end.isoformat())
    reviewed = inspect_staging(packet)
    plan = {
        "runId": "tls-renewal", "procedureRef": "controlled:procedure",
        "operatorRef": "actor:operator", "expectedOutcome": "Observe expected service TLS",
        "subjectBindingSha256": reviewed["scopeSha256"],
        "windowStart": (moment - timedelta(minutes=2)).isoformat(),
        "windowEnd": (moment + timedelta(minutes=10)).isoformat(),
        "authorizationRef": "controlled:individual-run",
    }
    plan_path = root / "run-plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    run_digest = run_authorization_digest(reviewed["scopeSha256"], plan["runId"], plan)

    def decision(request):
        purpose = request["purpose"]
        if purpose == "run:tls-renewal":
            assert request["payloadSha256"] == run_digest
            actor = "deputy:changeAuthority"
            approved = moment - timedelta(minutes=5)
        elif purpose == "staging:execution":
            assert request["payloadSha256"] == reviewed["executionAuthorizationSha256"]
            actor = "actor:changeAuthority"
            approved = start - timedelta(minutes=2)
        else:
            assert request["payloadSha256"] == reviewed["scopeSha256"]
            actor = "actor:serviceOwner"
            approved = start - timedelta(minutes=4)
        return {"actorRef": actor, "approvedAt": approved.isoformat(), "expiresAt": end.isoformat()}

    state["resolution"] = decision
    args = build_parser().parse_args([
        "staging-check", str(root), "--config", str(config), "--inventory", str(inventory),
        "--run-plan", str(plan_path), "--authority-config", str(authority_path), "--json",
    ])
    assert args.func(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["run"]["status"] == "RUN_DECISION_VERIFIED"
    assert report["run"]["windowOpen"]
    assert not report["executionAuthorized"]
    assert all(path == "/v1/resolve/approval" for path, _ in state["calls"])
    plan["windowStart"] = (moment + timedelta(minutes=1)).isoformat()
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    run_digest = run_authorization_digest(reviewed["scopeSha256"], plan["runId"], plan)
    assert args.func(args) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["run"]["authorizationVerified"] and not report["run"]["windowOpen"]


@pytest.mark.usefixtures("consumer_source")
def test_scoring_consumes_current_remote_decisions(authority, tmp_path, consumer_proof):  # noqa: F811
    config, state, evidence = authority
    document = assessment_fixture(tmp_path)
    document["evidence"]["fixture-evidence"].update(
        location="https://fixture.invalid/controlled-evidence",
        locationKind="CONTROLLED_URI",
        sha256=hashlib.sha256(evidence).hexdigest(),
    )
    moment = datetime(2026, 11, 3, 12, tzinfo=UTC)

    def decision(request):
        purpose = request["purpose"]
        scope = purpose in {"scope", EXECUTION_PURPOSE} or purpose.startswith(
            ("run:", "applicability:", "objective:")
        )
        expected = document["evidence"]["fixture-evidence"]["subjectBindingSha256"]
        if purpose.startswith("run:"):
            ref = purpose.removeprefix("run:")
            payload = run_authorization_digest(expected, ref, document["verificationRuns"][ref])
        elif purpose == EXECUTION_PURPOSE:
            package = document["verificationRuns"]["fixture-run"]["stagingExecution"]
            assert request["reference"] == package["approvalRef"]
            payload = staging_execution_digest(expected, package)
        elif purpose.startswith("gate:"):
            ref = purpose.removeprefix("gate:")
            payload = gate_review_digest(review_digest(document), ref, document["gates"][ref])
        elif purpose.startswith("release:"):
            payload = release_approval_digest(
                review_digest(document), canonical_digest(consumer_proof),
            )
        else:
            payload = expected if scope else review_digest(document)
        assert request["payloadSha256"] == payload
        return {
            "actorRef": (
                purpose.split(":", 1)[1] if purpose.startswith("release:") else "fixture-reviewer"
            ),
            "approvedAt": (moment - timedelta(minutes=240 if scope else 30)).isoformat(),
            "expiresAt": (moment + timedelta(minutes=1)).isoformat(),
        }

    state["resolution"] = decision
    path = save(tmp_path, document)
    backend = HttpsAssuranceBackend(config)
    result = evaluate_enterprise(
        path, now=moment, backend=backend, provenance_inputs=FIXTURE_PROVENANCE_INPUTS,
        source_checkout=FIXTURE_SOURCE_CHECKOUT,
    )
    assert result.complete and result.verified_points == 100 and not result.errors
    assert any(path.endswith("evidence") for path, _ in state["calls"])
    assert sum(
        record.get("purpose") == EXECUTION_PURPOSE for _, record in state["calls"]
    ) == 1
    state["mutation"] = "missing"
    result = evaluate_enterprise(
        path, now=moment, backend=backend, provenance_inputs=FIXTURE_PROVENANCE_INPUTS,
        source_checkout=FIXTURE_SOURCE_CHECKOUT,
    )
    assert not result.complete and result.verified_points == 0
