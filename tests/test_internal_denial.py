"""Exercise reviewed negative issuance traces against real CSR bytes."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding

from certweaver.cli import build_parser
from certweaver.enterprise import canonical_digest
from certweaver.errors import ConfigurationError
from certweaver.internal_denial import review_internal_denial

_SPEC_FIELDS = ("request", "issuerRef", "isCA", "duration", "usages")


@pytest.fixture
def trace():
    start = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1)

    def time(offset):
        return (start + timedelta(seconds=offset)).isoformat()

    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).add_extension(
        x509.SubjectAlternativeName([x509.DNSName("reports.services.example")]), False,
    ).sign(key, hashes.SHA256())
    username = "system:serviceaccount:reporting:qualification"
    request = {
        "apiVersion": "cert-manager.io/v1",
        "kind": "CertificateRequest",
        "metadata": {
            "namespace": "reporting", "name": "duration-test", "uid": "original-uid",
            "labels": {"certweaver.io/denial-case": "duration-run-1234"},
            "creationTimestamp": time(1),
        },
        "spec": {
            "username": username,
            "request": base64.b64encode(csr.public_bytes(Encoding.PEM)).decode(),
            "issuerRef": {"name": "private", "group": "cert-manager.io", "kind": "ClusterIssuer"},
            "isCA": False, "duration": "72h0m0s", "usages": ["digital signature", "server auth"],
        },
        "status": {"conditions": [{"type": "Ready", "status": "False", "reason": "Pending"}]},
    }
    denied = deepcopy(request)
    denied["status"]["conditions"] = [
        {"type": "Denied", "status": "True", "reason": "approved-policy",
         "lastTransitionTime": time(3)},
        {"type": "Ready", "status": "False", "reason": "Denied"},
    ]

    def sample(offset, items):
        return {
            "observedAt": time(offset),
            "certificateRequests": {
                "apiVersion": "cert-manager.io/v1", "kind": "CertificateRequestList",
                "metadata": {"resourceVersion": str(10 + offset)}, "items": deepcopy(items),
            },
        }

    case = {
        "schema": "certweaver.internal-https-denial-case.v1",
        "variant": "excessive-duration",
        "subjectSha256": "a" * 64, "runId": "synthetic-negative-issuance",
        "labelValue": "duration-run-1234", "namespace": "reporting", "requestName": "duration-test",
        "requester": username,
        "requestSpecSha256": canonical_digest({
            key: request["spec"].get(key) for key in _SPEC_FIELDS
        }),
        "outcome": "DENIED", "denialReason": "approved-policy",
        "windowOpensAt": time(-1), "windowClosesAt": time(7),
        "observeThrough": time(6), "maxGapSeconds": 2,
    }
    return case, [sample(0, []), sample(2, [request]), sample(4, [denied]), sample(6, [denied])]


def _inputs(tmp_path, case, samples):
    case_file = tmp_path / "reviewed-case.json"
    case_file.write_text(json.dumps(case), encoding="utf-8")
    approved_digest = hashlib.sha256(case_file.read_bytes()).hexdigest()
    evidence_file = tmp_path / "snapshots.json"
    evidence_file.write_text(json.dumps({
        "schema": "certweaver.internal-https-denial-snapshots.v1",
        "caseSha256": approved_digest,
        "snapshots": samples,
    }), encoding="utf-8")
    return case_file, approved_digest, evidence_file


def test_retained_denial_replays_through_the_cli(tmp_path, trace, capsys, monkeypatch):
    case, digest, samples = _inputs(tmp_path, *trace)
    monkeypatch.setattr(socket, "create_connection", lambda *args: pytest.fail("unexpected dial"))
    arguments = build_parser().parse_args([
        "internal-https-denial-review", "--case", str(case), "--case-sha256", digest,
        "--snapshots", str(samples),
    ])
    assert arguments.func(arguments) == 0
    output = capsys.readouterr().out
    report = json.loads(output)
    assert report["status"] == "NEGATIVE_REQUEST_OBSERVATIONS_REPLAYED"
    assert report["requestUid"] == "original-uid"
    assert report["outcome"] == "DENIED"
    assert report["subjectSha256"] == "a" * 64
    assert report["runId"] == "synthetic-negative-issuance"
    assert report["observedMaximumGapSeconds"] == 2
    assert report["snapshotCount"] == 4
    assert report["snapshotsSha256"] == hashlib.sha256(samples.read_bytes()).hexdigest()
    assert "qualification" not in output and "BEGIN CERTIFICATE" not in output


def test_replay_allows_an_explicit_unapproved_outcome(tmp_path, trace):
    case, samples = trace
    case["variant"] = "wrong-issuer"
    case["outcome"] = "UNAPPROVED"
    case.pop("denialReason")
    pending = samples[1]["certificateRequests"]["items"][0]
    pending.pop("kind")
    pending.pop("apiVersion")
    for snapshot in samples[2:]:
        snapshot["certificateRequests"]["items"] = [deepcopy(pending)]
    report = review_internal_denial(*_inputs(tmp_path, case, samples))
    assert report["outcome"] == "UNAPPROVED"
    assert report["deniedAt"] is None


@pytest.mark.parametrize(("fault", "error"), [
    ("preexisting", "empty in-window baseline"),
    ("gap", "window or maximum gap"),
    ("not-observed-through", "required final observation"),
    ("pagination", "complete API list"),
    ("retry", "complete API list"),
    ("replacement", "request identity change"),
    ("spec-change", "request identity change"),
    ("substituted-requester", "requester or request spec differs"),
    ("substituted-spec", "requester or request spec differs"),
    ("removed", "absent after the baseline"),
    ("approval", "approval, issued bytes"),
    ("certificate", "approval, issued bytes"),
    ("issued", "snapshot reports issuance"),
    ("wrong-approver", "denial outcome, reason or time"),
    ("denial-disappears", "observed denial changed"),
    ("invalid-request", "invalid request"),
])
def test_ambiguous_or_incomplete_negative_traces_fail(tmp_path, trace, fault, error):
    case, samples = trace
    first = samples[1]["certificateRequests"]["items"][0]
    final = samples[3]["certificateRequests"]["items"][0]
    if fault == "preexisting":
        samples[0]["certificateRequests"]["items"] = [first]
    elif fault == "gap":
        samples.pop(2)
    elif fault == "not-observed-through":
        samples.pop()
    elif fault == "pagination":
        samples[2]["certificateRequests"]["metadata"]["continue"] = "more"
    elif fault == "retry":
        samples[3]["certificateRequests"]["items"].append(deepcopy(final))
    elif fault == "replacement":
        final["metadata"]["uid"] = "new-uid"
    elif fault == "spec-change":
        final["spec"]["groups"] = ["new-group"]
    elif fault == "substituted-requester":
        first["spec"]["username"] = "system:serviceaccount:reporting:substitute"
    elif fault == "substituted-spec":
        first["spec"]["duration"] = "1h0m0s"
    elif fault == "removed":
        samples[3]["certificateRequests"]["items"].clear()
    elif fault == "approval":
        first["status"]["conditions"].append({"type": "Approved", "status": "True"})
    elif fault == "certificate":
        first["status"]["certificate"] = "a signing result"
    elif fault == "issued":
        first["status"]["conditions"] = [{"type": "Ready", "status": "True", "reason": "Issued"}]
    elif fault == "wrong-approver":
        samples[2]["certificateRequests"]["items"][0]["status"]["conditions"][0]["reason"] = "other"
    elif fault == "denial-disappears":
        final["status"] = first["status"]
    else:
        first["status"]["conditions"].append({"type": "InvalidRequest", "status": "True"})
    with pytest.raises(ConfigurationError, match=error):
        review_internal_denial(*_inputs(tmp_path, case, samples))


def test_replay_requires_the_approved_case_bytes(tmp_path, trace):
    case, digest, samples = _inputs(tmp_path, *trace)
    case.write_bytes(case.read_bytes() + b"\n")
    with pytest.raises(ConfigurationError, match="approved SHA-256"):
        review_internal_denial(case, digest, samples)
