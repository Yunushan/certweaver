"""Exercise the HTTP framing and deadlines separately from POSIX credentials."""

import hashlib
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from certweaver import assurance, assurance_probe, http_input
from certweaver.assurance import HttpsAssuranceBackend
from certweaver.errors import ConfigurationError

NOW = datetime(2026, 11, 14, 12, tzinfo=UTC)
DIGEST = "1" * 64
RECORD = {
    "state": "APPROVED", "actorRef": "reviewer:example",
    "approvedAt": "2026-11-14T11:00:00Z", "expiresAt": "2026-11-14T13:00:00Z",
    "reference": "ledger:example", "purpose": "scope", "payloadSha256": DIGEST,
}


def _response(body, content_type=b"application/json"):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: " + content_type
        + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    )


def _backend(monkeypatch, responses, *, delay_per_read=0, chunk_size=65536):
    tick = 0
    requests = []
    timeouts = []
    closed = []

    def monotonic():
        return tick

    class Transport:
        def settimeout(self, timeout):
            timeouts.append(timeout)

        def recv_into(self, buffer, size):
            nonlocal tick
            tick += delay_per_read
            count = min(size, chunk_size, len(self.reply))
            buffer[:count] = self.reply[:count]
            self.reply = self.reply[count:]
            return count

    class Connection:
        def __init__(self, host, port, *, context, timeout):
            assert (host, port, context, timeout) == ("authority.invalid", 443, None, 8)
            self.sock = Transport()
            self.sock.reply = next(responses)

        def connect(self):
            pass

        def request(self, method, path, body, headers):
            assert method == "POST"
            assert headers["Connection"] == "close"
            requests.append((path, json.loads(body)))

        def close(self):
            closed.append(True)

    clock = SimpleNamespace(monotonic=monotonic)
    monkeypatch.setattr(assurance, "time", clock)
    monkeypatch.setattr(http_input, "time", clock)
    monkeypatch.setattr(assurance.http.client, "HTTPSConnection", Connection)
    backend = HttpsAssuranceBackend.__new__(HttpsAssuranceBackend)
    backend._hostname = "authority.invalid"
    backend._port = 443
    backend._tls = None
    backend._available = True
    return backend, requests, timeouts, closed


def _approval(backend):
    return backend.approval("ledger:example", purpose="scope", payload_sha256=DIGEST, now=NOW)


@pytest.mark.parametrize("fault", ["drip-header", "drip-body", "wire-limit", "short-body"])
def test_authority_transport_fails_closed_on_unbounded_or_truncated_response(monkeypatch, fault):
    valid = _response(json.dumps(RECORD).encode())
    headers, body = valid.split(b"\r\n\r\n")
    if fault == "wire-limit":
        reply = headers + (b"\r\nX-Fill: " + b"x" * 1500) * 60 + b"\r\n\r\n" + body
    else:
        reply = valid[:-1] if fault == "short-body" else valid
    slow = fault.startswith("drip")
    chunk_size = 1 if fault == "drip-header" else 90 if slow else 65536
    backend, requests, timeouts, closed = _backend(
        monkeypatch, iter([reply]), delay_per_read=5 if slow else 0, chunk_size=chunk_size,
    )
    assert _approval(backend) is None
    assert _approval(backend) is None
    assert len(requests) == len(closed) == 1
    if slow:
        assert min(timeouts) < max(timeouts)


def test_authority_denial_does_not_reuse_old_decision_or_prevent_other_reads(monkeypatch):
    evidence = b"original evidence bytes"
    approved = _response(json.dumps(RECORD).encode())
    denied = b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n"
    original = _response(evidence, b"application/octet-stream")
    backend, requests, _, closed = _backend(monkeypatch, iter([approved, denied, original]))
    assert _approval(backend).actor_ref == RECORD["actorRef"]
    assert _approval(backend) is None
    digest = hashlib.sha256(evidence).hexdigest()
    assert backend.evidence("ledger:original", sha256=digest) == evidence
    assert requests == [
        ("/v1/resolve/approval", {"reference": "ledger:example", "purpose": "scope",
                                 "payloadSha256": DIGEST}),
    ] * 2 + [("/v1/resolve/evidence", {"location": "ledger:original", "sha256": digest})]
    assert len(closed) == 3


def _probe_plan(evidence):
    return {
        "schema": "certweaver.assurance-probe.v1",
        "approval": {
            "reference": RECORD["reference"],
            "purpose": RECORD["purpose"],
            "payloadSha256": DIGEST,
            "expectedActorRef": RECORD["actorRef"],
        },
        "alternatePurpose": "staging:execution",
        "deniedApprovalRefs": {
            name: f"ledger:{name}" for name in ("revoked", "expired", "unknown")
        },
        "evidence": {"location": "ledger:original", "sha256": hashlib.sha256(evidence).hexdigest()},
        "restrictedEvidence": {"location": "ledger:restricted", "sha256": "2" * 64},
    }


@pytest.mark.parametrize("case", ["pass", "wrong-purpose-served", "service-error", "wrong-actor"])
def test_probe_distinguishes_explicit_denial_from_client_rejection(monkeypatch, case):
    monkeypatch.setattr(assurance_probe, "datetime", SimpleNamespace(now=lambda _: NOW))
    evidence = b"original evidence bytes"
    plan = _probe_plan(evidence)
    if case == "wrong-actor":
        plan["approval"]["expectedActorRef"] = "reviewer:other"
    plan_bytes = json.dumps(plan).encode()
    valid = _response(json.dumps(RECORD).encode())
    deny = b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n"
    denied_purpose = {
        "wrong-purpose-served": valid,
        "service-error": b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
    }.get(case, deny)
    original = _response(evidence, b"application/octet-stream")
    backend, requests, _, closed = _backend(
        monkeypatch, iter([valid, original, denied_purpose, *([deny] * 6), valid]),
    )

    report = assurance_probe.run_probe(backend, plan_bytes)

    assert report["passed"] == (case == "pass")
    assert report["planSha256"] == hashlib.sha256(plan_bytes).hexdigest()
    assert len(report["checks"]) == 10
    assert report["checks"]["wrong_purpose"] == {
        "passed": case in {"pass", "wrong-actor"},
        "httpStatus": {"wrong-purpose-served": 200, "service-error": None}.get(case, 410),
    }
    assert len(requests) == len(closed) == (3 if case == "service-error" else 10)
    if case != "service-error":
        approval = {k: v for k, v in plan["approval"].items() if k != "expectedActorRef"}
        assert requests[0] == requests[-1] == ("/v1/resolve/approval", approval)
        assert requests[2][1] == {**approval, "purpose": "staging:execution"}
        assert requests[3][1]["payloadSha256"] != DIGEST
        assert requests[7][1]["sha256"] != plan["evidence"]["sha256"]
        assert requests[8] == ("/v1/resolve/evidence", plan["restrictedEvidence"])
    serialized = json.dumps(report)
    assert "ledger:" not in serialized and "reviewer:" not in serialized
    assert evidence.decode() not in serialized


@pytest.mark.parametrize("fault", ["same-reference", "same-purpose", "invalid-digest", "extra-key"])
def test_probe_rejects_ambiguous_plan_before_transport(monkeypatch, fault):
    plan = _probe_plan(b"evidence")
    if fault == "same-reference":
        plan["deniedApprovalRefs"]["revoked"] = RECORD["reference"]
    elif fault == "same-purpose":
        plan["alternatePurpose"] = RECORD["purpose"]
    elif fault == "invalid-digest":
        plan["restrictedEvidence"]["sha256"] = None
    else:
        plan["approvedBy"] = RECORD["actorRef"]
    backend, requests, _, _ = _backend(monkeypatch, iter([]))
    with pytest.raises(ConfigurationError, match="Invalid assurance probe plan"):
        assurance_probe.run_probe(backend, json.dumps(plan).encode())
    assert requests == []
