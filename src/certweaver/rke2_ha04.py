"""Replay review-bound HAProxy backend removal evidence for managed RKE2."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import time
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .enterprise import (
    _reject_constant,
    _time,
    _unique_object,
    canonical_digest,
    run_authorization_digest,
)
from .errors import ConfigurationError
from .http_input import BoundedHttpInput, time_left

LEGACY_SCHEMA = "certweaver.rke2-ha04-evidence.v3"
SCHEMA = "certweaver.rke2-ha04-evidence.v4"
DIRECT_SCHEMA = "certweaver.rke2-ha04-direct-probe.v2"
CLIENT_SCHEMA = "certweaver.rke2-api-client-sample.v2"
LEGACY_CLIENT_SCHEMA = "certweaver.rke2-api-client-sample.v1"
PROXY_BINDING_SCHEMA = "certweaver.rke2-ha04-proxy-binding.v1"
PROXY_SAMPLE_SCHEMA = "certweaver.haproxy-api-backends.v3"
_CASE_FIELDS = (
    "startedAt faultStartedAt faultClearedAt finishedAt directProbe proxyJsonl clientJsonl"
)
PIN = "rke2Ha04PolicySha256="
LIMIT = 16 * 1024 * 1024
_HTTP_WIRE_LIMIT = 80 * 1024
POOL = "certweaver_kubernetes_api_nodes"
CASES = {"STOPPED": {"L4CON", "L4TOUT"}, "UNREADY": {"L7STS", "L7RSP"}}
_OBJECTIVE_PREFIX = "HA-04 "
_OBJECTIVE_FIELDS = {
    "componentRecoveryBudget": ("maxRemovalMs", "maxReinsertionMs"),
    "apiAvailability": (
        "maxSampleGapMs", "maxClientGapMs", "maxRequestMs", "maxFailedClientProbes",
    ),
}
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,45}")
_HASH = re.compile(r"[a-f0-9]{64}")
_UID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")


def require(condition, message):
    if not condition:
        raise ConfigurationError(f"HA-04: {message}")


def fields(record, names, message):
    require(isinstance(record, dict) and record.keys() == set(names.split()), message)
    return record


def document(raw):
    require(0 < len(raw) <= LIMIT, "invalid evidence size")
    try:
        return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise ConfigurationError("HA-04: invalid JSON observation") from exc


def approved_policy(run):
    pins = [line.strip()[len(PIN):] for line in run["expectedOutcome"].splitlines()
            if line.strip().startswith(PIN)]
    if not pins:
        return None
    require(len(pins) == 1 and bool(_HASH.fullmatch(pins[0])), "invalid approved policy pin")
    return pins[0]


def has_approved_budgets(objectives):
    """Detect scope selection of the objective-bound HA-04 replay."""
    return any(
        line.strip().startswith(_OBJECTIVE_PREFIX)
        for name in _OBJECTIVE_FIELDS
        for line in (objectives[name]["target"] or "").splitlines()
    )


def verify_objectives(policy, objectives):
    """Require the exact fault budgets from the scope-bound owner decisions."""
    for name, keys in _OBJECTIVE_FIELDS.items():
        lines = [
            line.strip().removeprefix(_OBJECTIVE_PREFIX)
            for line in (objectives[name]["target"] or "").splitlines()
            if line.strip().startswith(_OBJECTIVE_PREFIX)
        ]
        require(
            sorted(lines) == sorted(f"{key}={policy[key]}" for key in keys),
            f"fault budgets differ from the frozen {name} objective",
        )


def valid_ip(address):
    try:
        ip = ipaddress.IPv4Address(address)
    except (ValueError, TypeError):
        return False
    return str(ip) == address and not (
        ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved
    )


def policy_digest(policy):
    fields(policy, (
        "configSha256 backends proxyConfigSha256 serverCaSha256 proxyClientPemSha256 faultTargets "
        "clientAddress clientPort clientServerName systemNamespaceUid maxSampleGapMs "
        "maxRemovalMs maxReinsertionMs maxClientGapMs maxRequestMs maxFailedClientProbes"
    ), "invalid policy fields")
    backends = policy["backends"]
    configs = policy["proxyConfigSha256"]
    require(
        isinstance(backends, dict) and 3 <= len(backends) <= 15
        and all(_NAME.fullmatch(name) and valid_ip(addr) for name, addr in backends.items())
        and len(set(backends.values())) == len(backends)
        and isinstance(configs, dict) and configs.keys() == backends.keys()
        and all(_hash(value) for value in configs.values())
        and _hash(policy["configSha256"]) and _hash(policy["serverCaSha256"])
        and isinstance(policy["proxyClientPemSha256"], dict)
        and policy["proxyClientPemSha256"].keys() == backends.keys()
        and all(_hash(value) for value in policy["proxyClientPemSha256"].values())
        and len(set(policy["proxyClientPemSha256"].values())) == len(backends),
        "policy requires exact distinct backends and a configuration pin for every proxy",
    )
    targets = policy["faultTargets"]
    require(isinstance(targets, dict) and targets.keys() == CASES.keys()
            and all(isinstance(name, str) and name in backends for name in targets.values()),
            "policy requires the exact target for each fault")
    dns = policy["clientServerName"]
    require(
        isinstance(dns, str) and len(dns) <= 253 and "." in dns
        and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in dns.split("."))
        and valid_ip(policy["clientAddress"]) and policy["clientAddress"] not in backends.values()
        and type(policy["clientPort"]) is int and 1 <= policy["clientPort"] <= 65535
        and isinstance(policy["systemNamespaceUid"], str)
        and _UID.fullmatch(policy["systemNamespaceUid"]),
        "policy requires a separate VIP, TLS DNS name and cluster identity",
    )
    require(
        all(type(policy[k]) is int and 1 <= policy[k] <= 300_000 for k in (
            "maxSampleGapMs", "maxRemovalMs", "maxReinsertionMs", "maxClientGapMs", "maxRequestMs",
        )) and type(policy["maxFailedClientProbes"]) is int
        and 0 <= policy["maxFailedClientProbes"] <= 3600,
        "invalid approved timing or client failure budget",
    )
    return canonical_digest({"schema": "certweaver.rke2-ha04-policy.v1", **policy})


def _hash(value):
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


def verify_inventory_policy(policy, inventory, config_sha256):
    policy_digest(policy)
    common = inventory["all"]["vars"]
    hosts = inventory["all"]["children"]["cluster_servers"]["hosts"]
    readiness = common.get("certweaver_haproxy_api_readiness")
    require(isinstance(readiness, dict) and policy["configSha256"] == config_sha256
            and policy["backends"] == {name: host["ansible_host"] for name, host in hosts.items()}
            and policy["proxyClientPemSha256"] == {
                name: host["certweaver_haproxy_readiness_client_sha256"]
                for name, host in hosts.items()
            } and policy["serverCaSha256"] == readiness["serverCaSHA256"]
            and policy["clientServerName"] == readiness["serverName"]
            and policy["clientAddress"] == common["certweaver_vip"]
            and policy["clientPort"] == common["certweaver_api_front_port"],
            "fault policy differs from the exact reviewed activation inventory")


def _config_section(lines, title):
    starts = [index for index, line in enumerate(lines) if line.strip() == title]
    require(len(starts) == 1, "expected exactly one managed API section")
    block = []
    for line in lines[starts[0] + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            break
        block.append(line.split())
    return block


def verified_configuration(raw, policy, observer):
    require(isinstance(raw, str) and len(raw) <= 131_072, "invalid proxy configuration")
    require(hashlib.sha256(raw.encode()).hexdigest() == policy["proxyConfigSha256"][observer],
            "proxy configuration pin differs")
    backends = policy["backends"]
    root = "/etc/haproxy/certweaver-readiness/"
    ca = root + policy["serverCaSha256"] + ".ca.pem"
    client = root + policy["proxyClientPemSha256"][observer] + ".client.pem"
    dns = policy["clientServerName"]
    lines = raw.splitlines()
    frontend = _config_section(lines, "frontend certweaver_kubernetes_api")
    require(
        frontend == [
            ["bind", f"{policy['clientAddress']}:{policy['clientPort']}"],
            ["default_backend", POOL],
        ],
        "configuration does not route the approved VIP to the managed API pool",
    )
    block = _config_section(lines, f"backend {POOL}")
    balance = [row for row in block if row[0] == "balance"]
    require(all(row[0] in {"balance", "option", "http-check", "server"} for row in block)
            and balance == [["balance", "roundrobin"]],
            "unexpected routing directives in the managed API pool")
    rules = [row for row in block if row[0] in {"option", "http-check"}]
    require(
        len(rules) == 5 and rules[0] == ["option", "httpchk"]
        and rules[1] == ["http-check", "connect", "ssl", "sni", dns]
        and rules[2] == [
            "http-check", "send", "meth", "GET", "uri", "/readyz", "ver", "HTTP/1.1",
            "hdr", "Host", rules[1][-1],
        ]
        and rules[3:] == [["http-check", "expect", "status", "200"],
                          ["http-check", "expect", "rstring", "^ok$"]],
        "configuration does not show the approved functional readiness policy",
    )
    servers = [row for row in block if row[0] == "server"]
    require(len(servers) == len(backends) and {row[1] for row in servers} == set(backends),
            "configuration does not show the exact reviewed pool")
    for row in servers:
        require(
            row[2] == f"{backends[row[1]]}:6443"
            and row[3:] == [
                "check", "inter", "2s", "fall", "3", "rise", "2", "verify", "required",
                "verifyhost", dns, "ca-file", ca, "crt", client,
            ],
            "configuration is missing pinned mutual TLS health checks",
        )


def _samples(raw, start, finish, gap):
    require(isinstance(raw, str) and len(raw) <= LIMIT, "invalid sampler bytes")
    lines = raw.splitlines()
    require(3 <= len(lines) <= 3600, "expected between 3 and 3600 original samples")
    previous = start
    for sequence, line in enumerate(lines, 1):
        sample = document(line.encode())
        began, ended = (_time(sample[key]) for key in ("startedAt", "finishedAt"))
        require(type(sample["sequence"]) is int and sample["sequence"] == sequence
                and previous <= began <= ended <= finish and ended - previous <= gap,
                "sample order, continuity or approved window differs")
        previous = ended
        yield began, ended, sample
    require(finish - previous <= gap, "samples end before the evidence window closes")


def _proxy(
    raw, policy, observer, target, fault, began, ended, finish, start, checks, *,
    bound, require_bound, run, policy_sha256,
):
    gap = timedelta(milliseconds=policy["maxSampleGapMs"])
    baseline = None
    removed = None
    last_down_started = None
    restored = None
    counters = None
    process_id = None
    keys = "schema observer pool sequence startedAt finishedAt backends"
    schema = "certweaver.haproxy-api-backends.v1"
    if bound:
        keys += " configurationSha256 processId"
        schema = "certweaver.haproxy-api-backends.v2"
    observed_schema = None
    for sample_start, sample_end, row in _samples(raw, start, finish, gap):
        with_run = bound and row.get("schema") == PROXY_SAMPLE_SCHEMA
        require(with_run or not require_bound, "launch proxy samples require the approved run")
        row_keys = keys
        if with_run:
            row_keys += " run policySha256"
        fields(row, row_keys, "invalid proxy sampler row")
        expected_schema = PROXY_SAMPLE_SCHEMA if with_run else schema
        require(row["schema"] == expected_schema and observed_schema in (None, expected_schema),
                "proxy sampler schema changed or is unsupported")
        observed_schema = expected_schema
        if with_run:
            require(row["run"] == run and row["policySha256"] == policy_sha256,
                    "proxy sample run or policy differs from the approved binding")
        members = row["backends"]
        require(
            row["observer"] == observer
            and row["pool"] == POOL and isinstance(members, list)
            and len(members) == len(policy["backends"])
            and {member["backend"] for member in members} == policy["backends"].keys(),
            "proxy observation does not prove the complete expected pool",
        )
        if bound:
            require(row["configurationSha256"] == policy["proxyConfigSha256"][observer],
                    "proxy sampled a configuration different from the approved pin")
            pid = row["processId"]
            require(type(pid) is int and 0 < pid < 2**31 and process_id in (None, pid),
                    "proxy process identity changed or is invalid during the fault")
            process_id = pid
        for member in members:
            fields(member, (
                "backend routingStatus lastCheckStatus secondsSinceStateChange failedHealthChecks "
                "downTransitions"
            ), "invalid backend row")
            require(all(type(member[key]) is int and member[key] >= 0 for key in (
                "secondsSinceStateChange", "failedHealthChecks", "downTransitions",
            )), "invalid HAProxy counter")
        current = next(m for m in members if m["backend"] == target)
        values = {m["backend"]: (m["failedHealthChecks"], m["downTransitions"]) for m in members}
        if counters is not None:
            require(
                all(a >= b for name in values
                    for a, b in zip(values[name], counters[name], strict=True)),
                "proxy counters reset during the fault",
            )
        counters = values
        for member in members:
            if member["backend"] != target or sample_end <= began:
                require(_up(member), "the baseline or another backend was unhealthy")
        if sample_end <= began:
            baseline = values[target]
        elif sample_start >= began and sample_end <= ended and current["routingStatus"] == "DOWN":
            require(
                baseline is not None and current["lastCheckStatus"].removeprefix("* ") in checks
                and values[target][0] >= baseline[0] + 3
                and values[target][1] == baseline[1] + 1,
                "failed backend did not record the expected health transition",
            )
            if removed is None:
                removed = sample_end
            last_down_started = sample_start
        if removed is not None and sample_end <= ended and sample_start >= removed:
            require(current["routingStatus"] == "DOWN",
                    "backend routed again while fault persisted")
        if sample_start >= ended and _up(current) and restored is None:
            restored = sample_end
        if restored is not None:
            require(_up(current), "backend did not stay healthy after recovery")
    require(baseline is not None and removed is not None and restored is not None,
            f"{fault} is missing a sampled baseline, removal or restoration")
    require(removed - began <= timedelta(milliseconds=policy["maxRemovalMs"]),
            "backend removal exceeded the approved budget")
    require(restored - ended <= timedelta(milliseconds=policy["maxReinsertionMs"]),
            "backend restoration exceeded the approved budget")
    return removed, restored, last_down_started


def _up(member):
    return member["routingStatus"] == "UP" and (
        member["lastCheckStatus"].removeprefix("* ") == "L7OK"
    )


def _probe_context(policy, ca, certificate, private_key):
    with ca.open("rb") as source:
        raw_ca = source.read(131_073)
    require(0 < len(raw_ca) <= 131_072
            and hashlib.sha256(raw_ca).hexdigest() == policy["serverCaSha256"],
            "client CA fingerprint differs from the approved server CA")
    try:
        expected = {
            entry.public_bytes(Encoding.DER) for entry in x509.load_pem_x509_certificates(raw_ca)
        }
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.hostname_checks_common_name = False
        context.load_verify_locations(cadata=raw_ca.decode("ascii"))
    except (ValueError, OSError) as exc:
        raise ConfigurationError("HA-04: invalid approved server CA bundle") from exc
    require(
        context.cert_store_stats()["x509"] == len(expected)
        and set(context.get_ca_certs(binary_form=True)) == expected,
        "the TLS context must trust only the approved server CA bundle",
    )
    context.load_cert_chain(certificate, private_key, password=lambda: "")
    return context


def _verify_probe_dns(connection, dns):
    if ("DNS", dns) not in connection.getpeercert().get("subjectAltName", ()):
        raise ssl.CertificateError("The API server certificate lacks the exact approved DNS SAN")


def capture_client(policy, ca, certificate, private_key, samples, interval_ms, stream, *, run=None):
    """Record representative API requests over pinned TLS without exposing credentials."""
    digest = policy_digest(policy)
    require(type(samples) is int and 3 <= samples <= 3600
            and type(interval_ms) is int and 100 <= interval_ms <= policy["maxSampleGapMs"]
            and samples * max(interval_ms, policy["maxRequestMs"]) <= 3_600_000,
            "invalid capture schedule")
    address, port, dns = (
        policy[key] for key in ("clientAddress", "clientPort", "clientServerName")
    )
    context = _probe_context(policy, ca, certificate, private_key)
    path = "/api/v1/namespaces/kube-system"
    timeout = policy["maxRequestMs"] / 1000
    if run is not None:
        opened, closes = (_time(run[key]) for key in ("windowStart", "windowEnd"))
        expected_duration = timedelta(seconds=(samples - 1) * interval_ms / 1000 + timeout)
        now = datetime.now(UTC)
        require(opened <= now and now + expected_duration <= closes,
                "client capture schedule does not fit the approved run window")
    for count in range(1, samples + 1):
        tick = time.monotonic()
        started = datetime.now(UTC)
        if run is not None:
            require(opened <= started < closes, "client capture run window is closed")
        row = {
            "schema": CLIENT_SCHEMA if run is not None else LEGACY_CLIENT_SCHEMA,
            "sequence": count, "startedAt": started.isoformat(),
            "address": address, "port": port, "serverName": dns, "path": path,
            "tlsVerified": False, "httpStatus": None, "response": "failed", "namespaceUid": None,
        }
        deadline = tick + timeout
        if run is not None:
            row.update(run=run, policySha256=digest)
            deadline = min(deadline, tick + (closes - started).total_seconds())
        try:
            with socket.create_connection((address, port), timeout=time_left(deadline)) as conn:
                conn.settimeout(time_left(deadline))
                with context.wrap_socket(conn, server_hostname=dns) as tls:
                    _verify_probe_dns(tls, dns)
                    row["tlsVerified"] = True
                    tls.settimeout(time_left(deadline))
                    tls.sendall(
                        (f"GET {path} HTTP/1.1\r\nHost: {dns}:{port}\r\n"
                         "Connection: close\r\nCache-Control: no-cache\r\n\r\n").encode("ascii")
                    )
                    wire = BoundedHttpInput(tls, deadline, _HTTP_WIRE_LIMIT)
                    with http.client.HTTPResponse(wire) as response:
                        response.begin()
                        row["httpStatus"] = response.status
                        if response.status == 200:
                            body = response.read(65_537)
                            require(len(body) <= 65_536, "oversized client response")
                            identity = document(body)
                            if (
                                isinstance(identity, dict) and identity.get("kind") == "Namespace"
                                and identity.get("apiVersion") == "v1"
                                and identity["metadata"]["name"] == "kube-system"
                                and identity["metadata"]["uid"] == policy["systemNamespaceUid"]
                            ):
                                row["response"] = "ok"
                                row["namespaceUid"] = policy["systemNamespaceUid"]
        except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException,
                ConfigurationError):
            pass
        finished = datetime.now(UTC)
        if time.monotonic() > deadline or (run is not None and finished > closes):
            row.update(response="failed", namespaceUid=None)
        row["finishedAt"] = finished.isoformat()
        stream.write(json.dumps(row, sort_keys=True) + "\n")
        stream.flush()
        if count < samples:
            time.sleep(max(0, interval_ms / 1000 - (time.monotonic() - tick)))


def capture_direct_probe(policy, fault, ca, certificate, private_key, *, run):
    """Probe the approved individual backend, leaving the fault under operator control."""
    digest = policy_digest(policy)
    require(fault in CASES, "unknown backend fault")
    backend = policy["faultTargets"][fault]
    address = policy["backends"][backend]
    dns = policy["clientServerName"]
    opened, closes = (_time(run[key]) for key in ("windowStart", "windowEnd"))
    require(opened <= datetime.now(UTC) < closes, "direct probe run window is closed")
    context = _probe_context(policy, ca, certificate, private_key)
    started = datetime.now(UTC)
    require(opened <= started < closes, "direct probe run window is closed")
    row = {
        "schema": DIRECT_SCHEMA, "fault": fault, "backend": backend, "address": address,
        "port": 6443, "serverName": dns, "policySha256": digest,
        "run": run, "startedAt": started.isoformat(), "status": "probe-failed", "httpStatus": None,
    }
    timeout = min(policy["maxRequestMs"] / 1000, (closes - started).total_seconds())
    deadline = time.monotonic() + timeout
    try:
        connection = socket.create_connection((address, 6443), timeout=time_left(deadline))
    except ConnectionRefusedError:
        row["status"] = "connection-refused"
    except OSError:
        pass
    else:
        try:
            with connection as conn:
                conn.settimeout(time_left(deadline))
                with context.wrap_socket(conn, server_hostname=dns) as tls:
                    _verify_probe_dns(tls, dns)
                    tls.settimeout(time_left(deadline))
                    tls.sendall(
                        (f"GET /readyz HTTP/1.1\r\nHost: {dns}:6443\r\n"
                         "Connection: close\r\nCache-Control: no-cache\r\n\r\n").encode("ascii")
                    )
                    wire = BoundedHttpInput(tls, deadline, _HTTP_WIRE_LIMIT)
                    with http.client.HTTPResponse(wire) as response:
                        response.begin()
                        row.update(status="verified-http-response", httpStatus=response.status)
        except (OSError, http.client.HTTPException):
            pass
    finished = datetime.now(UTC)
    if time.monotonic() > deadline or finished > closes:
        row.update(status="probe-failed", httpStatus=None)
    row["finishedAt"] = finished.isoformat()
    return row


def _verify_direct_probe(raw, policy, digest, run, fault, began, ended):
    require(isinstance(raw, str) and 0 < len(raw) <= 8192, "invalid direct probe bytes")
    probe = fields(document(raw.encode("utf-8")), (
        "schema fault backend address port serverName policySha256 startedAt finishedAt "
        "status httpStatus run"
    ), "invalid direct probe fields")
    target = policy["faultTargets"][fault]
    started, finished = (_time(probe[key]) for key in ("startedAt", "finishedAt"))
    require(
        (probe["schema"], probe["fault"], probe["backend"], probe["address"],
         probe["port"], probe["serverName"], probe["policySha256"]) == (
            DIRECT_SCHEMA, fault, target, policy["backends"][target], 6443,
            policy["clientServerName"], digest,
        )
        and probe["run"] == run
        and began <= started <= finished <= ended
        and finished - started <= timedelta(milliseconds=policy["maxRequestMs"]),
        "direct probe does not match the approved backend, policy, run or fault window",
    )
    status = probe["status"]
    code = probe["httpStatus"]
    require(
        (fault == "STOPPED" and status == "connection-refused" and code is None)
        or (fault == "UNREADY" and status == "verified-http-response"
            and type(code) is int and 500 <= code <= 599),
        "direct probe did not establish the required transport and functional behavior",
    )
    return started, finished


def _client(
    raw, policy, start, finish, began, ended, *, run, policy_sha256, require_bound, exclusion,
):
    failed = 0
    gap = timedelta(milliseconds=policy["maxSampleGapMs"])
    limit = timedelta(milliseconds=policy["maxClientGapMs"])
    previous = start
    before = during = after = False
    success_during_exclusion = None
    for sample_start, sample_end, row in _samples(raw, start, finish, gap):
        expected = (
            "schema sequence startedAt finishedAt address port serverName tlsVerified "
            "httpStatus response namespaceUid path"
        )
        if require_bound or row.get("schema") == CLIENT_SCHEMA:
            fields(row, expected + " run policySha256",
                   "invalid run-bound functional client sample")
            require(row["schema"] == CLIENT_SCHEMA and row["run"] == run
                    and row["policySha256"] == policy_sha256,
                    "functional client sample differs from the approved run or policy")
        else:
            fields(row, expected, "invalid functional client sample")
            require(row["schema"] == LEGACY_CLIENT_SCHEMA, "invalid functional client schema")
        require(
            (row["address"], row["port"], row["serverName"]) == (
                policy["clientAddress"], policy["clientPort"], policy["clientServerName"]
            ) and row["path"] == "/api/v1/namespaces/kube-system"
            and type(row["tlsVerified"]) is bool and row["response"] in {"ok", "failed"}
            and (row["httpStatus"] is None or (
                type(row["httpStatus"]) is int and 100 <= row["httpStatus"] <= 599
            )),
            "client target or probe differs from the approved policy",
        )
        if row["response"] == "ok":
            require(
                row["tlsVerified"] is True and row["httpStatus"] == 200
                and row["namespaceUid"] == policy["systemNamespaceUid"]
                and sample_end - sample_start <= timedelta(milliseconds=policy["maxRequestMs"]),
                "client success did not verify TLS and authenticated cluster identity",
            )
            require(sample_end - previous <= limit,
                    "client success gap exceeded the approved budget")
            previous = sample_end
            before |= sample_end <= began
            during |= sample_start >= began and sample_end <= ended
            after |= sample_start >= ended
            if (exclusion is not None and success_during_exclusion is None
                    and exclusion[0] <= sample_start <= sample_end <= exclusion[1]):
                success_during_exclusion = (sample_start, sample_end)
        else:
            failed += 1
    require(before and during and after and finish - previous <= limit
            and failed <= policy["maxFailedClientProbes"],
            "functional client results do not meet the approved continuity or failure budgets")
    require(exclusion is None or success_during_exclusion is not None,
            "no verified VIP request during the shared proxy exclusion window")
    return failed, success_during_exclusion


def _observed_period(period):
    return {"startedAt": period[0].isoformat(), "finishedAt": period[1].isoformat()}


def replay(value, runs, config_sha256, *, objectives=None, require_bound=False):
    """Validate declared fault observations and replay the embedded raw sampling records."""
    try:
        fields(value, "schema run policy proxyConfigs cases", "invalid evidence envelope")
        require(value["schema"] in (SCHEMA, LEGACY_SCHEMA), "unrecognized evidence schema")
        bound = value["schema"] == SCHEMA
        require(bound or not require_bound,
                "launch evidence requires configuration-bound proxy observations")
        run = fields(value["run"], (
            "runId subjectBindingSha256 authorizationSha256 windowStart windowEnd"
        ), "invalid run binding")
        planned = runs[run["runId"]]
        require(
            run["subjectBindingSha256"] == planned["subjectBindingSha256"]
            and run["authorizationSha256"] == run_authorization_digest(
                run["subjectBindingSha256"], run["runId"], planned,
            )
            and all(run[key] == planned[key] for key in ("windowStart", "windowEnd")),
            "run identity differs from the authorized plan",
        )
        start, end = (_time(run[key]) for key in ("windowStart", "windowEnd"))
        policy = value["policy"]
        digest = policy_digest(policy)
        require(digest == approved_policy(planned)
                and policy["configSha256"] == config_sha256,
                "scope or approved fault policy differs")
        if objectives is not None:
            verify_objectives(policy, objectives)
        configs = value["proxyConfigs"]
        backends = policy["backends"]
        require(isinstance(configs, dict) and configs.keys() == backends.keys(),
                "missing actual HAProxy configuration for a proxy")
        for name, config in configs.items():
            verified_configuration(config, policy, name)
        cases = value["cases"]
        require(isinstance(cases, dict) and cases.keys() == CASES.keys(),
                "both stopped and functionally unready cases are required")
        observations = []
        for fault, case in cases.items():
            fields(case, _CASE_FIELDS, "invalid fault observation")
            case_start, began, ended, done = (_time(case[key]) for key in (
                "startedAt", "faultStartedAt", "faultClearedAt", "finishedAt",
            ))
            require(start <= case_start < began < ended < done <= end,
                    "fault chronology falls outside the authorized window")
            target = policy["faultTargets"][fault]
            proxy = case["proxyJsonl"]
            require(
                isinstance(proxy, dict) and proxy.keys() == backends.keys(),
                "proxy observations differ from the approved pool",
            )
            direct = _verify_direct_probe(
                case["directProbe"], policy, digest, run, fault, began, ended,
            )
            timings = {}
            down_periods = []
            for observer, raw in proxy.items():
                removed, restored, last_down_started = _proxy(
                    raw, policy, observer, target, fault, began, ended, done, case_start,
                    CASES[fault], bound=bound, require_bound=require_bound,
                    run=run, policy_sha256=digest,
                )
                timings[observer] = {
                    "removalMs": (removed - began) // timedelta(milliseconds=1),
                    "reinsertionMs": (restored - ended) // timedelta(milliseconds=1),
                }
                # The socket observation can happen anywhere within a sample.
                down_periods.append((removed, last_down_started))
            exclusion = None
            if require_bound:
                exclusion = (
                    max(period[0] for period in down_periods),
                    min(period[1] for period in down_periods),
                )
                require(exclusion[0] < exclusion[1],
                        "proxy observations have no shared exclusion window")
                require(exclusion[0] <= direct[0] <= direct[1] <= exclusion[1],
                        "direct fault probe falls outside the shared proxy exclusion window")
            failed, vip = _client(
                case["clientJsonl"], policy, case_start, done, began, ended,
                run=run, policy_sha256=digest, require_bound=require_bound, exclusion=exclusion,
            )
            summary = {"failedClientProbes": failed, "proxies": timings}
            if exclusion is not None:
                summary.update(sharedExclusionWindow=_observed_period(exclusion),
                               directFaultProbe=_observed_period(direct),
                               verifiedVIPProbe=_observed_period(vip))
            observations.append((case_start, done, fault, summary))
        first, last = sorted(observations)
        require(first[1] <= last[0], "the two fault observations overlap")
        return {
            "run": run, "passed": True, "startedAt": first[0].isoformat(),
            "finishedAt": last[1].isoformat(), "cases": {
                fault: summary for _, _, fault, summary in observations
            },
        }
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError) as exc:
        raise ConfigurationError("HA-04: malformed evidence fields") from exc


def evidence_run(raw, runs, config_sha256, *, objectives, require_bound=False):
    """Verify an HA-04 envelope and leave unrelated evidence for its own verifier."""
    marker = b"certweaver.rke2-ha04-evidence."
    if not raw.lstrip().startswith((b"{", b"\xef\xbb\xbf")) or marker not in raw:
        return None
    value = document(raw)
    require(isinstance(value, dict) and value.get("schema") in (SCHEMA, LEGACY_SCHEMA),
            "invalid evidence schema")
    return replay(
        value, runs, config_sha256, objectives=objectives, require_bound=require_bound,
    )


def _read_original(root, reference, maximum):
    require(isinstance(reference, str) and reference and not any(c in reference for c in "\\:\0"),
            "invalid relative path to an original")
    relative = PurePosixPath(reference)
    require(not relative.is_absolute() and relative.parts and ".." not in relative.parts,
            "originals must be relative to the source manifest")
    path = root.joinpath(*relative.parts)
    require(path.resolve(strict=True).is_relative_to(root), "original is outside the source folder")
    require(all(not part.is_symlink() and not getattr(part, "is_junction", lambda: False)()
                for part in (path, *path.parents) if part.is_relative_to(root)),
            "original paths must not contain links")
    listed = path.lstat()
    require(stat.S_ISREG(listed.st_mode), "original is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        require(os.path.samestat(listed, opened) and 0 < opened.st_size <= maximum,
                "original changed or exceeds its capture size")
        raw = stream.read(opened.st_size + 1)
        finished = os.fstat(stream.fileno())
        require(
            len(raw) == opened.st_size == finished.st_size
            and opened.st_mtime_ns == finished.st_mtime_ns
            and opened.st_ctime_ns == finished.st_ctime_ns,
            "original changed while being read",
        )
    return raw, (opened.st_dev, opened.st_ino)


def assemble_evidence(
    sources, output, policy, plan, binding, *, objectives, config_sha256, require_bound=False,
):
    """Replay exactly the supplied UTF-8 originals before writing a new evidence file."""
    policy_digest(policy)
    root = sources.parent.resolve(strict=True)
    manifest_bytes, manifest_identity = _read_original(root, sources.name, 131_072)
    entries = document(manifest_bytes)
    fields(entries, "proxyConfigs cases", "invalid source manifest fields")
    remaining = LIMIT
    seen = {manifest_identity}

    def load(reference, maximum=LIMIT):
        nonlocal remaining
        raw, identity = _read_original(root, reference, min(remaining, maximum))
        require(identity not in seen, "source manifest must identify distinct originals")
        seen.add(identity)
        remaining -= len(raw)
        try:
            return raw.decode("utf-8")
        except UnicodeError as exc:
            raise ConfigurationError("HA-04: original files must be UTF-8") from exc

    def all_proxies(mapping, maximum=LIMIT):
        require(isinstance(mapping, dict) and mapping.keys() == policy["backends"].keys(),
                "source manifest must identify an original for every approved proxy")
        return {observer: load(path, maximum) for observer, path in mapping.items()}

    configs = all_proxies(entries["proxyConfigs"], 131_072)
    cases = fields(entries["cases"], "STOPPED UNREADY", "both fault cases need originals")
    resolved = {}
    for case, inputs in cases.items():
        fields(inputs, _CASE_FIELDS, "invalid source manifest case")
        resolved[case] = {
            **inputs, "proxyJsonl": all_proxies(inputs["proxyJsonl"]),
            "directProbe": load(inputs["directProbe"], 8192),
            "clientJsonl": load(inputs["clientJsonl"]),
        }
    envelope = {
        "schema": SCHEMA, "run": binding, "policy": policy,
        "proxyConfigs": configs, "cases": resolved,
    }
    report = replay(
        envelope, {binding["runId"]: plan}, config_sha256,
        objectives=objectives, require_bound=require_bound,
    )
    raw = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    require(len(raw) <= LIMIT, "assembled evidence exceeds the replay size limit")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(output, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        output.unlink(missing_ok=True)
        raise
    return {**report, "evidenceSha256": hashlib.sha256(raw).hexdigest()}
