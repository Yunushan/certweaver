"""Test HA-04 replay using deterministic synthetic fault timelines."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from json import dumps, loads

import pytest

from certweaver.enterprise import run_authorization_digest
from certweaver.errors import ConfigurationError
from certweaver.rke2_ha04 import (
    CLIENT_SCHEMA,
    DIRECT_SCHEMA,
    LEGACY_CLIENT_SCHEMA,
    LEGACY_SCHEMA,
    PIN,
    POOL,
    PROXY_BINDING_SCHEMA,
    PROXY_SAMPLE_SCHEMA,
    SCHEMA,
    document,
    evidence_run,
    policy_digest,
    replay,
)
from certweaver.staging import _check_ha04_run, _check_run_plan

NOW = datetime(2026, 11, 14, 12, tzinfo=UTC)
NAMES = ("first", "peer", "third")
IPS = {key: f"192.0.2.{idx}" for idx, key in enumerate(NAMES, 11)}
CONFIG = "f" * 64
DNS = "api.staging.example.com"
UID = "e4d73927-b08a-48ad-9a2e-5d26c287c02e"
OBJECTIVES = {
    "apiAvailability": {
        "target": (
            "Normal window percentage target\nHA-04 maxSampleGapMs=1500\n"
            "HA-04 maxClientGapMs=2000\nHA-04 maxRequestMs=350\nHA-04 maxFailedClientProbes=0"
        ),
    },
    "componentRecoveryBudget": {
        "target": "Other component limits\nHA-04 maxRemovalMs=2500\nHA-04 maxReinsertionMs=2500",
    },
}


def moment(second):
    return (NOW + timedelta(seconds=second)).isoformat()


def lines(records):
    return "".join(dumps(record) + "\n" for record in records)


def bind_probe_runs(envelope):
    for case in envelope["cases"].values():
        probe = document(case["directProbe"].encode())
        case["directProbe"] = dumps({**probe, "run": envelope["run"]})
        case["clientJsonl"] = lines(
            {**loads(line), "run": envelope["run"]} for line in case["clientJsonl"].splitlines()
        )
        for name, raw in case["proxyJsonl"].items():
            case["proxyJsonl"][name] = lines(
                {**loads(line), "run": envelope["run"]} for line in raw.splitlines()
            )


def row(second, seq, **fields):
    return {"sequence": seq, "startedAt": moment(second), "finishedAt": moment(second + .1),
            **fields}


def candidate_config(pins, name):
    lines = [
        "frontend certweaver_kubernetes_api", "    bind 192.0.2.20:8443",
        f"    default_backend {POOL}", "", f"backend {POOL}",
        "    balance roundrobin", "    option httpchk",
        f"    http-check connect ssl sni {DNS}",
        f"    http-check send meth GET uri /readyz ver HTTP/1.1 hdr Host {DNS}",
        "    http-check expect status 200", "    http-check expect rstring ^ok$",
    ]
    for host, address in IPS.items():
        lines.append(
            f"    server {host} {address}:6443 check inter 2s fall 3 rise 2 verify required "
            f"verifyhost {DNS} ca-file /etc/haproxy/certweaver-readiness/{'a'*64}.ca.pem "
            f"crt /etc/haproxy/certweaver-readiness/{pins[name]}.client.pem"
        )
    return "\n".join(lines) + "\n"


@pytest.fixture
def observation():
    pins = {name: str(idx) * 64 for idx, name in enumerate(NAMES, 1)}
    configs = {name: candidate_config(pins, name) for name in NAMES}
    policy = {
        "configSha256": CONFIG, "backends": IPS.copy(),
        "proxyConfigSha256": {k: sha256(v.encode()).hexdigest() for k, v in configs.items()},
        "serverCaSha256": "a" * 64, "proxyClientPemSha256": pins, "clientAddress": "192.0.2.20",
        "faultTargets": {"STOPPED": "peer", "UNREADY": "peer"},
        "clientPort": 8443, "clientServerName": DNS, "systemNamespaceUid": UID,
        "maxSampleGapMs": 1500, "maxRemovalMs": 2500, "maxReinsertionMs": 2500,
        "maxClientGapMs": 2000, "maxRequestMs": 350, "maxFailedClientProbes": 0,
    }
    run = {
        "runId": "fault-run", "subjectBindingSha256": "1" * 64,
        "windowStart": moment(0), "windowEnd": moment(35),
        "procedureRef": "controlled:ha-04", "operatorRef": "actor:operator",
        "expectedOutcome": "Exercise stopped and unready\n" + PIN + policy_digest(policy),
    }
    binding = {
        key: run[key] for key in ("runId", "subjectBindingSha256", "windowStart", "windowEnd")
    }
    binding["authorizationSha256"] = run_authorization_digest(
        run["subjectBindingSha256"], run["runId"], run,
    )
    cases = {}
    for fault, offset, status in (("STOPPED", 1, "L4CON"), ("UNREADY", 16, "L7STS")):
        proxy_records = {}
        for observer in NAMES:
            rows = []
            for n in range(9):
                backends = [{
                    "backend": name,
                    "routingStatus": "DOWN" if name == "peer" and 3 <= n <= 5 else "UP",
                    "lastCheckStatus": status if name == "peer" and 3 <= n <= 5 else "L7OK",
                    "secondsSinceStateChange": n,
                    "failedHealthChecks": 3 if name == "peer" and n >= 3 else 0,
                    "downTransitions": 1 if name == "peer" and n >= 3 else 0,
                } for name in NAMES]
                rows.append(row(
                    offset + n, n + 1, schema=PROXY_SAMPLE_SCHEMA,
                    observer=observer, pool=POOL, backends=backends, processId=300,
                    configurationSha256=policy["proxyConfigSha256"][observer],
                    run=binding, policySha256=policy_digest(policy),
                ))
            proxy_records[observer] = lines(rows)
        cases[fault] = {
            "startedAt": moment(offset), "faultStartedAt": moment(offset + 1.5),
            "faultClearedAt": moment(offset + 5.5), "finishedAt": moment(offset + 8.4),
            "directProbe": dumps({
                "schema": DIRECT_SCHEMA, "fault": fault, "backend": "peer",
                "address": IPS["peer"], "port": 6443, "serverName": DNS,
                "policySha256": policy_digest(policy), "run": binding,
                "startedAt": moment(offset + 4.2),
                "finishedAt": moment(offset + 4.3),
                "status": "verified-http-response" if fault == "UNREADY" else "connection-refused",
                "httpStatus": 503 if fault == "UNREADY" else None,
            }),
            "proxyJsonl": proxy_records,
            "clientJsonl": lines(
                row(offset + n, n + 1, schema=CLIENT_SCHEMA,
                    run=binding, policySha256=policy_digest(policy),
                    address="192.0.2.20", port=8443, serverName=DNS, tlsVerified=True,
                    httpStatus=200, response="ok", namespaceUid=UID,
                    path="/api/v1/namespaces/kube-system")
                for n in range(9)
            ),
        }
    return {"schema": SCHEMA, "run": binding, "policy": policy,
            "proxyConfigs": configs, "cases": cases}, {run["runId"]: run}


def test_replays_both_faults_and_all_proxy_timelines(observation):
    envelope, runs = observation
    result = evidence_run(dumps(envelope).encode(), runs, CONFIG, objectives=OBJECTIVES)
    assert result["passed"] and result["finishedAt"] == moment(24.4)
    assert result["cases"]["UNREADY"]["proxies"]["peer"] == {
        "removalMs": 1600, "reinsertionMs": 600,
    }
    assert result["cases"]["STOPPED"]["failedClientProbes"] == 0
    original = b"unrelated original transcript"
    assert evidence_run(original, runs, CONFIG, objectives=OBJECTIVES) is None


def test_launch_reports_the_common_exclusion_window_and_both_observations(observation):
    envelope, runs = observation
    result = replay(envelope, runs, CONFIG, objectives=OBJECTIVES, require_bound=True)
    assert result["passed"]
    for name, offset in (("STOPPED", 1), ("UNREADY", 16)):
        case = result["cases"][name]
        assert case["sharedExclusionWindow"] == {
            "startedAt": moment(offset + 3.1), "finishedAt": moment(offset + 5),
        }
        assert case["directFaultProbe"] == {
            "startedAt": moment(offset + 4.2), "finishedAt": moment(offset + 4.3),
        }
        assert case["verifiedVIPProbe"] == {
            "startedAt": moment(offset + 4), "finishedAt": moment(offset + 4.1),
        }


@pytest.mark.parametrize(("case_type", "scenario", "error"), [
    ("STOPPED", "single-down-sample", "no shared exclusion window"),
    ("UNREADY", "single-down-sample", "no shared exclusion window"),
    ("STOPPED", "direct-too-early", "direct fault probe falls outside"),
    ("UNREADY", "direct-too-early", "direct fault probe falls outside"),
    ("UNREADY", "direct-before-last-proxy", "direct fault probe falls outside"),
    ("UNREADY", "direct-overlaps-last-sample", "direct fault probe falls outside"),
    ("STOPPED", "no-vip-while-excluded", "no verified VIP request"),
    ("UNREADY", "no-vip-while-excluded", "no verified VIP request"),
])
def test_launch_requires_correlated_removal_direct_failure_and_vip_success(
    observation, case_type, scenario, error,
):
    envelope, runs = observation
    offset = 1 if case_type == "STOPPED" else 16
    case = envelope["cases"][case_type]
    probe = loads(case["directProbe"])
    if scenario == "single-down-sample":
        case["faultClearedAt"] = moment(offset + 3.8)
        start = 3.3
    elif scenario == "direct-too-early":
        start = 2
    elif scenario == "direct-before-last-proxy":
        late = [loads(line) for line in case["proxyJsonl"]["third"].splitlines()]
        late[3].update(startedAt=moment(offset + 3.25), finishedAt=moment(offset + 3.35))
        case["proxyJsonl"]["third"] = lines(late)
        start = 3.15
    elif scenario == "direct-overlaps-last-sample":
        early = [loads(line) for line in case["proxyJsonl"]["third"].splitlines()]
        early[5].update(startedAt=moment(offset + 4.9), finishedAt=moment(offset + 5))
        case["proxyJsonl"]["third"] = lines(early)
        start = 4.91
    else:
        case["faultClearedAt"] = moment(offset + 4.5)
        start = 3.3
    probe.update(startedAt=moment(offset + start), finishedAt=moment(offset + start + 0.05))
    case["directProbe"] = dumps(probe)
    assert replay(envelope, runs, CONFIG, objectives=OBJECTIVES)["passed"]
    with pytest.raises(ConfigurationError, match=error):
        replay(envelope, runs, CONFIG, objectives=OBJECTIVES, require_bound=True)


@pytest.mark.parametrize("fault", ["other-run", "other-policy", "legacy", "mixed"])
def test_launch_rejects_unbound_or_substituted_proxy_samples(observation, fault):
    envelope, runs = observation
    proxies = envelope["cases"]["UNREADY"]["proxyJsonl"]
    rows = [loads(line) for line in proxies["third"].splitlines()]
    if fault == "other-run":
        rows[4]["run"]["authorizationSha256"] = "f" * 64
    elif fault == "other-policy":
        rows[4]["policySha256"] = "f" * 64
    else:
        for sample in rows if fault == "legacy" else [rows[4]]:
            sample["schema"] = "certweaver.haproxy-api-backends.v2"
            del sample["run"], sample["policySha256"]
    proxies["third"] = lines(rows)
    if fault == "legacy":
        assert replay(envelope, runs, CONFIG, objectives=OBJECTIVES)["passed"]
    elif fault == "mixed":
        with pytest.raises(ConfigurationError, match="proxy sampler schema changed"):
            replay(envelope, runs, CONFIG, objectives=OBJECTIVES)
    with pytest.raises(ConfigurationError, match="proxy sample run or policy|require the approved"):
        replay(envelope, runs, CONFIG, objectives=OBJECTIVES, require_bound=True)


@pytest.mark.parametrize("fault", ["other-run", "other-policy", "legacy"])
def test_launch_rejects_unbound_or_substituted_vip_samples(observation, fault):
    envelope, runs = observation
    case = envelope["cases"]["UNREADY"]
    rows = [loads(line) for line in case["clientJsonl"].splitlines()]
    if fault == "other-run":
        rows[4]["run"]["authorizationSha256"] = "f" * 64
    elif fault == "other-policy":
        rows[4]["policySha256"] = "f" * 64
    else:
        for sample in rows:
            sample["schema"] = LEGACY_CLIENT_SCHEMA
            del sample["run"], sample["policySha256"]
    case["clientJsonl"] = lines(rows)
    if fault == "legacy":
        assert replay(envelope, runs, CONFIG, objectives=OBJECTIVES)["passed"]
    with pytest.raises(ConfigurationError, match="functional client sample"):
        replay(envelope, runs, CONFIG, objectives=OBJECTIVES, require_bound=True)


@pytest.mark.parametrize(("change", "error"), [
    ({"processId": 301}, "process identity changed"),
    ({"processId": True}, "process identity changed"),
    ({"configurationSha256": "b" * 64}, "configuration different"),
])
def test_rejects_configuration_drift_or_proxy_restart_during_fault(observation, change, error):
    envelope, runs = observation
    proxy = envelope["cases"]["UNREADY"]["proxyJsonl"]
    rows = [loads(line) for line in proxy["third"].splitlines()]
    rows[4].update(change)
    proxy["third"] = lines(rows)
    with pytest.raises(ConfigurationError, match=error):
        replay(envelope, runs, CONFIG, objectives=OBJECTIVES, require_bound=True)


def test_legacy_proxy_evidence_is_reviewable_but_does_not_qualify_launch(observation):
    envelope, runs = observation
    envelope["schema"] = LEGACY_SCHEMA
    for case in envelope["cases"].values():
        for observer, raw in case["proxyJsonl"].items():
            rows = [loads(line) for line in raw.splitlines()]
            for row in rows:
                row["schema"] = "certweaver.haproxy-api-backends.v1"
                del row["configurationSha256"], row["processId"], row["run"], row["policySha256"]
            case["proxyJsonl"][observer] = lines(rows)
    assert replay(envelope, runs, CONFIG, objectives=OBJECTIVES)["passed"]
    with pytest.raises(ConfigurationError, match="launch evidence requires configuration-bound"):
        replay(envelope, runs, CONFIG, objectives=OBJECTIVES, require_bound=True)


@pytest.mark.parametrize("target", [
    None, "HA-04 maxRemovalMs=9000\nHA-04 maxReinsertionMs=2500",
    "HA-04 maxRemovalMs=2500\nHA-04 maxReinsertionMs=2500\nHA-04 maxRemovalMs=2500",
    "HA-04 maxRemovalMs=02500\nHA-04 maxReinsertionMs=2500",
])
def test_replay_rejects_mismatched_owner_budgets(observation, target):
    envelope, runs = observation
    objectives = {**OBJECTIVES, "componentRecoveryBudget": {"target": target}}
    with pytest.raises(ConfigurationError, match="frozen componentRecoveryBudget"):
        evidence_run(dumps(envelope).encode(), runs, CONFIG, objectives=objectives)


@pytest.mark.parametrize(("kind", "match"), [
    ("config", "proxy configuration pin differs"),
    ("scope", "scope or approved fault policy differs"),
    ("window", "run identity differs"),
    ("missing", "both stopped"),
    ("tcp-only", "transport and functional behavior"),
    ("wrong-direct-host", "direct probe does not match"),
    ("outside-fault", "direct probe does not match"),
    ("other-run", "direct probe does not match"),
    ("ambiguous-stop", "transport and functional behavior"),
    ("no-removal", "missing a sampled baseline"),
    ("reset", "counters reset"),
    ("client-identity", "did not verify TLS"),
    ("client-gap", "sample order"),
    ("client-budget", "functional client results"),
    ("missing-observer", "differ from the approved pool"),
    ("wrong-health", "expected health transition"),
])
def test_rejects_unproven_fault_evidence(observation, kind, match):
    value, runs = deepcopy(observation)
    case = value["cases"]["UNREADY"]
    if kind == "config":
        value["proxyConfigs"]["peer"] += "\n"
    elif kind == "scope":
        value["policy"]["configSha256"] = "d" * 64
    elif kind == "window":
        value["run"]["windowEnd"] = moment(50)
    elif kind == "missing":
        del value["cases"]["STOPPED"]
    elif kind in {"tcp-only", "wrong-direct-host", "outside-fault", "ambiguous-stop", "other-run"}:
        if kind == "ambiguous-stop":
            case = value["cases"]["STOPPED"]
        probe = document(case["directProbe"].encode())
        probe.update({
            "tcp-only": {"httpStatus": 200},
            "wrong-direct-host": {"address": IPS["first"]},
            "outside-fault": {"startedAt": moment(1)},
            "ambiguous-stop": {"status": "probe-failed"},
            "other-run": {"run": {**value["run"], "runId": "different-run"}},
        }[kind])
        case["directProbe"] = dumps(probe)
    elif kind == "no-removal":
        original = case["proxyJsonl"]["peer"]
        case["proxyJsonl"]["peer"] = original.replace('"DOWN"', '"UP"')
    elif kind == "reset":
        case["proxyJsonl"]["peer"] = case["proxyJsonl"]["peer"].replace(
            '"failedHealthChecks": 3', '"failedHealthChecks": 0',
        ).replace('"failedHealthChecks": 0', '"failedHealthChecks": 4', 1)
    elif kind == "client-identity":
        case["clientJsonl"] = case["clientJsonl"].replace(UID, "different")
    elif kind == "client-gap":
        values = case["clientJsonl"].splitlines(keepends=True)
        case["clientJsonl"] = "".join(values[:3] + values[4:])
    elif kind == "client-budget":
        case["clientJsonl"] = case["clientJsonl"].replace('"response": "ok"',
                                                         '"response": "failed"', 1)
    elif kind == "missing-observer":
        del case["proxyJsonl"]["third"]
    else:
        case["proxyJsonl"]["peer"] = case["proxyJsonl"]["peer"].replace("L7STS", "L4CON")
    with pytest.raises(ConfigurationError, match=match):
        replay(value, runs, CONFIG)


def test_requires_separate_fault_run_and_exact_inventory_policy(observation, tmp_path):
    value, runs = observation
    plan = runs["fault-run"]
    policy = value["policy"]
    inputs = {"deployment": {"mode": "rke2-ha"}, "controlPlans": {
        "HA-04": {"procedureRef": plan["procedureRef"]},
    }}
    package = {
        "scopeSha256": plan["subjectBindingSha256"], "executionAuthorizationSha256": "b" * 64,
    }
    start, end = NOW, NOW + timedelta(seconds=60)
    checked = _check_run_plan(
        plan, inputs, package, NOW, start, end, require_deployment_pin=False,
        require_package_pin=False,
    )
    assert checked["status"] == "PLAN_VALID_AUTHORIZATION_UNVERIFIED"
    _check_ha04_run(checked, plan, None, {}, CONFIG, OBJECTIVES)
    assert checked["status"] == "PLAN_INVALID"
    path = tmp_path / "policy.json"
    path.write_text(dumps(policy))
    inventory = {"all": {"vars": {
        "certweaver_haproxy_api_readiness": {
            "serverCaSHA256": policy["serverCaSha256"], "serverName": DNS,
        },
        "certweaver_vip": policy["clientAddress"], "certweaver_api_front_port": 8443,
    }, "children": {"cluster_servers": {"hosts": {
        name: {"ansible_host": addr,
               "certweaver_haproxy_readiness_client_sha256": policy["proxyClientPemSha256"][name]}
        for name, addr in IPS.items()
    }}}}}
    checked = {"status": "PLAN_VALID_AUTHORIZATION_UNVERIFIED"}
    _check_ha04_run(checked, plan, path, inventory, CONFIG, OBJECTIVES)
    assert checked["status"] == "PLAN_VALID_AUTHORIZATION_UNVERIFIED"
    inventory["all"]["vars"]["certweaver_vip"] = "192.0.2.21"
    _check_ha04_run(checked, plan, path, inventory, CONFIG, OBJECTIVES)
    assert checked["status"] == "PLAN_INVALID"
    assert "differs from the exact reviewed" in checked["issue"]


@pytest.mark.parametrize("tls_state", ["approved", "ambient-ca", "wildcard"])
def test_client_records_functional_identity(observation, monkeypatch, tmp_path, tls_state):
    import io
    import json
    from contextlib import nullcontext
    from types import SimpleNamespace

    from certweaver import rke2_ha04

    envelope, _ = observation
    policy = envelope["policy"]
    ca = tmp_path / "root.pem"
    ca.write_bytes(b"synthetic root")
    policy["serverCaSha256"] = sha256(ca.read_bytes()).hexdigest()
    policy["maxRequestMs"] = 1500
    seen = []
    ambient_trust = tls_state == "ambient-ca"
    bundle = [b"approved root", b"approved intermediate"]

    def parse_bundle(raw):
        assert raw == b"synthetic root"
        return [SimpleNamespace(public_bytes=lambda encoding, der=der: der) for der in bundle]

    class Transport:
        def settimeout(self, timeout):
            assert 0 < timeout <= 1.5

        def sendall(self, request):
            assert tls_state == "approved"
            assert request.startswith(b"GET /api/v1/namespaces/kube-system HTTP/1.1\r\n")
            assert f"Host: {DNS}:8443".encode() in request

        def getpeercert(self):
            dns = "*.staging.example.com" if tls_state == "wildcard" else DNS
            return {"subjectAltName": (("DNS", dns),)}

    class Context:
        def __init__(self, protocol):
            assert protocol == rke2_ha04.ssl.PROTOCOL_TLS_CLIENT

        def load_verify_locations(self, *, cadata):
            assert cadata == "synthetic root"

        def get_ca_certs(self, *, binary_form):
            assert binary_form
            return bundle + ([b"unreviewed root"] if ambient_trust else [])

        def cert_store_stats(self):
            return {"x509": len(self.get_ca_certs(binary_form=True))}

        def load_cert_chain(self, certificate, private_key, *, password):
            assert not ambient_trust
            assert self.hostname_checks_common_name is False
            assert self.minimum_version == rke2_ha04.ssl.TLSVersion.TLSv1_2
            assert certificate.name == "client.crt" and private_key.name == "client.key"
            assert not password()

        def wrap_socket(self, connection, *, server_hostname):
            assert server_hostname == DNS
            seen.append(connection)
            return nullcontext(connection)

    class Response:
        def __init__(self, bounded):
            assert bounded.connection is seen[-1]
            self.status = [200, 200, 503][len(seen)-1]

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def begin(self):
            pass

        def read(self, limit):
            assert limit == 65_537
            return dumps({"apiVersion": "v1", "kind": "Namespace",
                          "metadata": {"name": "kube-system",
                                       "uid": UID if len(seen) == 1 else "other"}}).encode()

    def connect(address, *, timeout):
        assert address == ("192.0.2.20", 8443) and 0 < timeout <= 1.5
        return nullcontext(Transport())

    monkeypatch.setattr(rke2_ha04.x509, "load_pem_x509_certificates", parse_bundle)
    monkeypatch.setattr(rke2_ha04.ssl, "SSLContext", Context)
    monkeypatch.setattr(rke2_ha04.socket, "create_connection", connect)
    monkeypatch.setattr(rke2_ha04.http.client, "HTTPResponse", Response)
    monkeypatch.setattr(rke2_ha04.time, "sleep", lambda _: None)
    output = io.StringIO()
    args = ca, tmp_path / "client.crt", tmp_path / "client.key", 3, 100, output
    if ambient_trust:
        with pytest.raises(ConfigurationError, match="must trust only the approved server CA"):
            rke2_ha04.capture_client(policy, *args)
        assert not seen
        assert not output.getvalue()
        return

    rke2_ha04.capture_client(policy, *args)
    results = list(map(json.loads, output.getvalue().splitlines()))
    if tls_state == "wildcard":
        assert len(results) == 3
        assert all(not row["tlsVerified"] and row["httpStatus"] is None for row in results)
        return
    assert [r["response"] for r in results] == ["ok", "failed", "failed"]
    assert [r["httpStatus"] for r in results] == [200, 200, 503]
    assert [r["namespaceUid"] for r in results] == [UID, None, None]
    assert all(r["tlsVerified"] for r in results)
    assert "PRIVATE KEY" not in output.getvalue()
    with pytest.raises(ConfigurationError, match="CA fingerprint differs"):
        rke2_ha04.capture_client({**policy, "serverCaSha256": "c" * 64}, *args)


def test_probe_context_loads_exact_pem_bundle(observation, tmp_path):
    import ssl

    from cryptography.hazmat.primitives import serialization
    from test_internal_https import _issue, _root

    from certweaver.rke2_ha04 import _probe_context

    root = _root()
    intermediate = _issue(root, "test intermediate", ca=True)
    client_key, client = _issue(root, "client.example")
    ca = tmp_path / "ca.pem"
    ca.write_bytes(b"".join(
        entry[1].public_bytes(serialization.Encoding.PEM) for entry in (root, intermediate)
    ))
    certificate = tmp_path / "client.pem"
    certificate.write_bytes(client.public_bytes(serialization.Encoding.PEM))
    private = tmp_path / "client.key"
    private.write_bytes(client_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    policy = {**observation[0]["policy"], "serverCaSha256": sha256(ca.read_bytes()).hexdigest()}
    if ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).cert_store_stats()["x509"]:
        with pytest.raises(ConfigurationError, match="must trust only the approved server CA"):
            _probe_context(policy, ca, certificate, private)
    else:
        context = _probe_context(policy, ca, certificate, private)
        assert context.cert_store_stats()["x509"] == 2
        assert not context.hostname_checks_common_name


@pytest.mark.parametrize(("direct", "scenario"), [
    (False, "healthy"), (False, "foreign-namespace"), (True, "unready"),
    (False, "wildcard"), (False, "untrusted-server"), (False, "untrusted-client"),
    (True, "wildcard"), (True, "untrusted-server"), (True, "untrusted-client"),
])
def test_ha04_probes_use_verified_mutual_tls(observation, tmp_path, monkeypatch, direct, scenario):
    import io
    import ssl

    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from test_internal_https import _attach_memory_tls, _issue, _memory_tls_connector, _root

    from certweaver import rke2_ha04

    if ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).cert_store_stats()["x509"]:
        pytest.skip("the test runtime preloads a CA into new TLS contexts")
    policy = observation[0]["policy"]
    policy["maxRequestMs"] = 1500
    server_ca, client_ca = _root(), _root()
    server_key, server = _issue(
        _root() if scenario == "untrusted-server" else server_ca,
        "*.staging.example.com" if scenario == "wildcard" else DNS,
    )
    client_key, client = _issue(
        _root() if scenario == "untrusted-client" else client_ca,
        "approved-probe.example", usage=ExtendedKeyUsageOID.CLIENT_AUTH,
    )

    def write_pem(name, material):
        path = tmp_path / name
        path.write_bytes(material)
        return path

    def cert_pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM)

    def key_pem(key):
        return key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    ca = write_pem("ca.pem", cert_pem(server_ca[1]))
    policy["serverCaSha256"] = sha256(ca.read_bytes()).hexdigest()
    certificate = write_pem("client.pem", cert_pem(client))
    private = write_pem("client.key", key_pem(client_key))
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(write_pem("server.pem", cert_pem(server) + key_pem(server_key)))
    server_context.load_verify_locations(cadata=cert_pem(client_ca[1]).decode("ascii"))
    server_context.verify_mode = ssl.CERT_REQUIRED

    context_factory = rke2_ha04._probe_context

    def context(*args):
        verified = context_factory(*args)
        _attach_memory_tls(verified)
        return verified

    requests = []
    port = 6443 if direct else policy["clientPort"]
    address = IPS["peer"] if direct else policy["clientAddress"]

    def respond(_, request, peer):
        assert peer.getpeercert()["subjectAltName"] == (("DNS", "approved-probe.example"),)
        path = "/readyz" if direct else "/api/v1/namespaces/kube-system"
        assert request.startswith(f"GET {path} HTTP/1.1\r\nHost: {DNS}:{port}\r\n".encode())
        requests.append(request)
        if direct:
            return b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
        body = dumps({
            "apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": "kube-system", "uid": "foreign" if scenario == "foreign-namespace"
                         else UID},
        }).encode()
        return f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body

    monkeypatch.setattr(rke2_ha04, "_probe_context", context)
    monkeypatch.setattr(rke2_ha04.socket, "create_connection",
                        _memory_tls_connector([server_context] * 3, (address, port), respond))
    monkeypatch.setattr(rke2_ha04.time, "sleep", lambda _: None)
    now = datetime.now(UTC)
    run = {"windowStart": (now - timedelta(seconds=5)).isoformat(),
           "windowEnd": (now + timedelta(seconds=10)).isoformat()}
    if direct:
        result = rke2_ha04.capture_direct_probe(
            policy, "UNREADY", ca, certificate, private, run=run,
        )
        expected = ("verified-http-response", 503, 1) if scenario == "unready" else (
            "probe-failed", None, 0,
        )
        assert (result["status"], result["httpStatus"], len(requests)) == expected
    else:
        output = io.StringIO()
        rke2_ha04.capture_client(policy, ca, certificate, private, 3, 100, output, run=run)
        rows = [loads(line) for line in output.getvalue().splitlines()]
        authenticated = scenario in {"healthy", "foreign-namespace"}
        assert len(rows) == 3 and len(requests) == 3 * authenticated
        assert all(row["schema"] == CLIENT_SCHEMA and row["run"] == run
                   and row["policySha256"] == policy_digest(policy) for row in rows)
        assert all(row["tlsVerified"] is authenticated for row in rows)
        assert all(row["response"] == ("ok" if scenario == "healthy" else "failed") for row in rows)


def test_client_capture_refuses_to_connect_when_schedule_cannot_fit(observation, monkeypatch):
    import io

    from certweaver import rke2_ha04

    monkeypatch.setattr(rke2_ha04, "_probe_context", lambda *args: object())
    monkeypatch.setattr(rke2_ha04.socket, "create_connection",
                        lambda *args, **kwargs: pytest.fail("unexpected network connection"))
    now = datetime.now(UTC)
    run = {"windowStart": (now - timedelta(seconds=1)).isoformat(),
           "windowEnd": (now + timedelta(seconds=1)).isoformat()}
    output = io.StringIO()
    with pytest.raises(ConfigurationError, match="schedule does not fit"):
        rke2_ha04.capture_client(
            observation[0]["policy"], None, None, None, 4, 1000, output, run=run,
        )
    assert not output.getvalue()


@pytest.mark.parametrize("scenario", ["bound", "wrong-pin", "partial"])
def test_ha04_client_cli_checks_local_run_inputs(observation, tmp_path, monkeypatch, scenario):
    from certweaver import cli

    envelope, runs = observation
    plan = runs["fault-run"]
    if scenario == "wrong-pin":
        plan["expectedOutcome"] = PIN + "0" * 64
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(dumps(envelope["policy"]), encoding="utf-8")
    monkeypatch.setattr(cli, "_ha04_run_inputs", lambda _: (
        plan, envelope["run"], {"config_sha256": CONFIG, "objectives": OBJECTIVES},
    ))
    observed = []
    monkeypatch.setattr(cli, "capture_client", lambda *args, run: observed.append(run))
    argv = [
        "rke2-ha04-client", str(policy_path), "--ca", "ca.pem", "--certificate", "client.pem",
        "--private-key", "client.key", "--samples", "3", "--interval-ms", "100",
        "--run-plan", "run.json",
    ]
    if scenario != "partial":
        argv.extend(("--assessment", "assessment.json"))
    args = cli.build_parser().parse_args(argv)
    if scenario == "bound":
        assert args.func(args) == 0
        assert observed == [envelope["run"]]
    else:
        with pytest.raises(ConfigurationError, match="requires both|does not match"):
            args.func(args)
        assert not observed


def test_evaluator_connects_fault_receipt_to_exact_run(observation, tmp_path, capsys):
    from types import SimpleNamespace

    from certweaver.cli import build_parser, command_rke2_ha04_review
    from certweaver.enterprise import _Evaluation, scope_digest
    from certweaver.registry import project_root

    value, runs = observation
    template = project_root() / "docs/readiness/enterprise-assessment.template.json"
    doc = loads(template.read_bytes())
    doc["subject"]["configSha256"] = CONFIG
    doc["subject"]["assuranceClaim"] = "PRODUCTION_LAUNCH"
    for name, fields in OBJECTIVES.items():
        doc["approvedObjectives"][name].update(fields)
    run = runs["fault-run"]
    run.update(subjectBindingSha256=scope_digest(doc), evidenceRefs=["ha04"],
               startedAt=moment(1), finishedAt=moment(25), result="PASS")
    value["run"].update(subjectBindingSha256=run["subjectBindingSha256"],
                        authorizationSha256=run_authorization_digest(
                            run["subjectBindingSha256"], run["runId"], run,
                        ))
    bind_probe_runs(value)
    doc["verificationRuns"] = runs
    doc["evidence"]["ha04"] = {"controlIds": ["HA-04"]}
    evaluator = _Evaluation(doc, tmp_path, NOW + timedelta(hours=1), None)
    raw = dumps(value).encode()
    evaluator._check_replayable_evidence(raw, "ha04", NOW + timedelta(seconds=24.4))
    assert evaluator.ha04_evidence == {"ha04"}
    assert evaluator.evidence_runs == {"ha04": "fault-run"}
    legacy = dumps({**value, "schema": LEGACY_SCHEMA}).encode()
    with pytest.raises(ConfigurationError, match="launch evidence requires configuration-bound"):
        evaluator._check_replayable_evidence(legacy, "ha04", NOW + timedelta(seconds=24.4))
    arguments = SimpleNamespace(
        evidence=tmp_path / "evidence.json", run_plan=tmp_path / "run.json",
        assessment=tmp_path / "assessment.json",
    )
    arguments.evidence.write_bytes(raw)
    plan_keys = ("runId", "subjectBindingSha256", "procedureRef", "operatorRef",
                 "windowStart", "windowEnd", "expectedOutcome")
    arguments.run_plan.write_text(dumps({key: run[key] for key in plan_keys}), encoding="utf-8")
    arguments.assessment.write_text(dumps(doc), encoding="utf-8")
    assert command_rke2_ha04_review(arguments) == 0
    capsys.readouterr()
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(dumps(value["policy"]), encoding="utf-8")
    binding_args = build_parser().parse_args([
        "rke2-ha04-proxy-binding", str(policy_path),
        "--run-plan", str(arguments.run_plan), "--assessment", str(arguments.assessment),
        "--observer", "third",
    ])
    assert binding_args.func(binding_args) == 0
    assert loads(capsys.readouterr().out) == {
        "schema": PROXY_BINDING_SCHEMA, "run": value["run"], "observer": "third",
        "policySha256": policy_digest(value["policy"]), "backends": sorted(NAMES),
        "configurationSha256": value["policy"]["proxyConfigSha256"]["third"],
        "maxSampleGapMs": value["policy"]["maxSampleGapMs"],
    }
    binding_args.observer = "outside"
    with pytest.raises(ConfigurationError, match="outside the approved policy"):
        binding_args.func(binding_args)
    doc["subject"]["assessmentId"] = "another-assessment"
    arguments.assessment.write_text(dumps(doc), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="frozen assessment scope"):
        command_rke2_ha04_review(arguments)
    with pytest.raises(ConfigurationError, match="frozen assessment scope"):
        binding_args.func(binding_args)
    doc["evidence"]["ha04"]["controlIds"] = ["HA-03"]
    with pytest.raises(ValueError, match="supports only HA-04"):
        evaluator._check_replayable_evidence(raw, "ha04", NOW + timedelta(seconds=24.4))


@pytest.mark.parametrize("source", ["unrelated", "other-run", "matching"])
def test_approved_ha04_objectives_require_the_criterion_to_cite_its_replayed_run(
    source, tmp_path, monkeypatch,
):
    from certweaver.enterprise import _Evaluation
    from certweaver.registry import project_root

    root = project_root() / "docs/readiness"
    doc = document((root / "enterprise-assessment.template.json").read_bytes())
    catalogue = document((root / "enterprise-controls.v1.json").read_bytes())
    control_definition = next(row for row in catalogue["controls"] if row["id"] == "HA-04")
    for name, fields in OBJECTIVES.items():
        doc["approvedObjectives"][name].update(fields)
    control = doc["controls"]["HA-04"]
    control.update(maturityLevel=3, evidenceRefs=["fault"], verificationRunRefs=["first"])
    doc["verificationRuns"]["first"] = {"evidenceRefs": ["fault"], "expectedOutcome": ""}
    for criterion in control["criteriaResults"].values():
        criterion.update(status="PASS", observedResult="fixture",
                         evidenceRefs=["fault"], verificationRef="first")
    evaluator = _Evaluation(doc, tmp_path, NOW, None)
    monkeypatch.setattr(evaluator, "evidence", lambda _: [])
    monkeypatch.setattr(evaluator, "run", lambda *_: [])
    if source != "unrelated":
        evaluator.ha04_evidence.add("fault")
        evaluator.evidence_runs["fault"] = "first" if source == "matching" else "second"
    result = evaluator.control(control_definition, None)
    assert any("lacks replayed fault evidence" in row for row in result.limitations) == (
        source != "matching"
    )


@pytest.mark.parametrize("scenario", [
    "exact", "escape", "duplicate", "occupied", "invalid-log", "short-write", "uncorrelated",
])
def test_assemble_retains_originals_and_validates_before_writing(
    observation, tmp_path, scenario, capsys, monkeypatch,
):
    from certweaver.cli import build_parser
    from certweaver.enterprise import scope_digest
    from certweaver.registry import project_root

    envelope, runs = observation
    run = runs["fault-run"]
    assessment = document(
        (project_root() / "docs/readiness/enterprise-assessment.template.json").read_bytes()
    )
    assessment["subject"]["configSha256"] = CONFIG
    assessment["subject"]["assuranceClaim"] = "PRODUCTION_LAUNCH"
    for name, fields in OBJECTIVES.items():
        assessment["approvedObjectives"][name].update(fields)
    run["subjectBindingSha256"] = scope_digest(assessment)
    envelope["run"] = {
        **envelope["run"], "subjectBindingSha256": run["subjectBindingSha256"],
        "authorizationSha256": run_authorization_digest(
            run["subjectBindingSha256"], "fault-run", run,
        ),
    }
    bind_probe_runs(envelope)

    def write(name, payload):
        (tmp_path / name).write_bytes(payload.encode("utf-8"))
        return name

    sources = {"proxyConfigs": {}, "cases": {}}
    for name, original in envelope["proxyConfigs"].items():
        sources["proxyConfigs"][name] = write(f"{name}.cfg", original)
    for fault, case in envelope["cases"].items():
        sources["cases"][fault] = {
            **case,
            "directProbe": write(f"{fault}-direct.json", case["directProbe"]),
            "clientJsonl": write(f"{fault}-client.jsonl", case["clientJsonl"]),
            "proxyJsonl": {name: write(f"{fault}-{name}.jsonl", original)
                           for name, original in case["proxyJsonl"].items()},
        }
    output = tmp_path / "evidence.json"
    if scenario == "escape":
        sources["proxyConfigs"]["first"] = "../original.cfg"
    elif scenario == "duplicate":
        sources["proxyConfigs"]["peer"] = "./first.cfg"
    elif scenario == "occupied":
        output.write_bytes(b"keep original")
    elif scenario == "invalid-log":
        write("UNREADY-client.jsonl", "{}\n")
    elif scenario == "uncorrelated":
        probe = loads(envelope["cases"]["UNREADY"]["directProbe"])
        probe.update(startedAt=moment(18), finishedAt=moment(18.1))
        write("UNREADY-direct.json", dumps(probe))
    write("sources.json", dumps(sources))
    write("assessment.json", dumps(assessment))
    write("policy.json", dumps(envelope["policy"]))
    plan_keys = (
        "runId", "subjectBindingSha256", "procedureRef", "operatorRef",
        "windowStart", "windowEnd", "expectedOutcome",
    )
    write("run.json", dumps({key: run[key] for key in plan_keys}))
    args = build_parser().parse_args([
        "rke2-ha04-assemble", str(tmp_path / "sources.json"),
        "--policy", str(tmp_path / "policy.json"), "--run-plan", str(tmp_path / "run.json"),
        "--assessment", str(tmp_path / "assessment.json"), "--output", str(output),
    ])
    if scenario == "exact":
        assert args.func(args) == 0
        raw = output.read_bytes()
        assert document(raw) == envelope
        report = document(capsys.readouterr().out.encode())
        assert report["evidenceSha256"] == sha256(raw).hexdigest()
    elif scenario == "occupied":
        with pytest.raises(FileExistsError):
            args.func(args)
        assert output.read_bytes() == b"keep original"
    elif scenario == "short-write":
        from certweaver import rke2_ha04

        def disk_error(_):
            raise OSError("synthetic disk error during sync")

        monkeypatch.setattr(rke2_ha04.os, "fsync", disk_error)
        with pytest.raises(OSError, match="synthetic disk error"):
            args.func(args)
        assert not output.exists()
    elif scenario == "uncorrelated":
        with pytest.raises(ConfigurationError, match="direct fault probe falls outside"):
            args.func(args)
        assert not output.exists()
    else:
        with pytest.raises(ConfigurationError):
            args.func(args)
        assert not output.exists()


@pytest.mark.parametrize("mode", [
    "refused", "timeout", "503", "403", "wrong-tls", "wildcard", "closed", "bad-pin",
])
def test_direct_probe_distinguishes_refusal_and_verified_readiness(
    observation, tmp_path, monkeypatch, capsys, mode,
):
    from contextlib import nullcontext

    from certweaver import rke2_ha04
    from certweaver.cli import build_parser
    from certweaver.enterprise import scope_digest
    from certweaver.registry import project_root

    envelope, runs = observation
    policy = envelope["policy"]
    filename = tmp_path / "policy.json"
    filename.write_text(dumps(policy), encoding="utf-8")
    fault = "STOPPED" if mode in {"refused", "timeout"} else "UNREADY"
    assessment = document(
        (project_root() / "docs/readiness/enterprise-assessment.template.json").read_bytes()
    )
    assessment["subject"]["configSha256"] = CONFIG
    for name, fields in OBJECTIVES.items():
        assessment["approvedObjectives"][name].update(fields)
    now = datetime.now(UTC)
    run = runs["fault-run"]
    run.update(
        subjectBindingSha256=scope_digest(assessment),
        windowStart=(now - timedelta(minutes=2)).isoformat(),
        windowEnd=(now + timedelta(minutes=-1 if mode == "closed" else 1)).isoformat(),
    )
    if mode == "bad-pin":
        run["expectedOutcome"] = PIN + "0" * 64
    plan_path = tmp_path / "run.json"
    assessment_path = tmp_path / "assessment.json"
    plan_path.write_text(dumps(run), encoding="utf-8")
    assessment_path.write_text(dumps(assessment), encoding="utf-8")

    class Connection:
        def settimeout(self, timeout):
            assert 0 < timeout <= .35

        def getpeercert(self):
            dns = "*.staging.example.com" if mode == "wildcard" else DNS
            return {"subjectAltName": (("DNS", dns),)}

        def sendall(self, raw):
            assert mode != "wildcard"
            assert raw.startswith(b"GET /readyz HTTP/1.1\r\nHost: " + DNS.encode() + b":6443")

    class Context:
        def wrap_socket(self, conn, *, server_hostname):
            assert server_hostname == DNS
            if mode == "wrong-tls":
                raise rke2_ha04.ssl.SSLCertVerificationError()
            return nullcontext(conn)

    class Response:
        def begin(self):
            self.status = int(mode)

    def connect(endpoint, *, timeout):
        assert mode not in {"closed", "bad-pin"}
        assert endpoint == (IPS["peer"], 6443) and 0 < timeout <= .35
        if mode == "refused":
            raise ConnectionRefusedError
        if mode == "timeout":
            raise TimeoutError
        return nullcontext(Connection())

    monkeypatch.setattr(rke2_ha04, "_probe_context", lambda *_: Context())
    monkeypatch.setattr(rke2_ha04.socket, "create_connection", connect)
    monkeypatch.setattr(rke2_ha04.http.client, "HTTPResponse", lambda _: nullcontext(Response()))
    args = build_parser().parse_args([
        "rke2-ha04-probe", str(filename), "--fault", fault, "--ca", "ca.pem",
        "--certificate", "client.pem", "--private-key", "key.pem",
        "--run-plan", str(plan_path), "--assessment", str(assessment_path),
    ])
    if mode in {"closed", "bad-pin"}:
        with pytest.raises(ConfigurationError, match="window is closed|does not match the run"):
            args.func(args)
        assert capsys.readouterr().out == ""
        return
    assert args.func(args) == (0 if mode in {"refused", "503"} else 2)
    captured = document(capsys.readouterr().out.encode())
    assert captured["policySha256"] == policy_digest(policy)
    assert captured["address"] == IPS["peer"]
    assert captured["run"]["runId"] == run["runId"]
    assert captured["run"]["authorizationSha256"] == run_authorization_digest(
        run["subjectBindingSha256"], run["runId"], run,
    )
    assert captured["status"] == {
        "refused": "connection-refused", "timeout": "probe-failed", "wrong-tls": "probe-failed",
        "503": "verified-http-response", "403": "verified-http-response",
        "wildcard": "probe-failed",
    }[mode]
