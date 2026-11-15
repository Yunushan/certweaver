#!/usr/bin/python3
"""Capture HAProxy's routing state for the managed Kubernetes API pool."""

import argparse
import csv
import hashlib
import json
import os
import re
import socket
import stat
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

SOCKET = Path("/run/haproxy/certweaver-observe.sock")
CONFIG = Path("/etc/haproxy/haproxy.cfg")
RELOAD_MARKER = Path("/etc/haproxy/certweaver-readiness/applied")
POOL = "certweaver_kubernetes_api_nodes"
MAX_BYTES = 1024 * 1024
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}")
STATE = re.compile(r"[A-Z0-9][A-Z0-9 /_(),.-]{0,63}")
CHECK_STATE = re.compile(r"(?:\* )?[A-Z0-9][A-Z0-9_./-]{0,31}")
SHA256 = re.compile(r"[0-9a-f]{64}")
BINDING_SCHEMA = "certweaver.rke2-ha04-proxy-binding.v1"
SAMPLE_SCHEMA = "certweaver.haproxy-api-backends.v3"
QUERY_SECONDS = 3


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("HAProxy observation deadline exceeded")
    return seconds


def query(command=b"show stat\n", *, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + QUERY_SECONDS
    info = SOCKET.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("HAProxy observation socket must be private and root-owned")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(remaining(deadline))
        connection.connect(str(SOCKET))
        connection.settimeout(remaining(deadline))
        connection.sendall(command)
        connection.shutdown(socket.SHUT_WR)
        response = bytearray()
        while len(response) <= MAX_BYTES:
            connection.settimeout(remaining(deadline))
            data = connection.recv(65536)
            if not data:
                return response.decode("utf-8")
            response.extend(data)
    raise ValueError("HAProxy response exceeds the observation size limit")


def count(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,20}", value):
        raise ValueError("Malformed HAProxy counter")
    return int(value)


def parse(raw, expected):
    if not raw.startswith("# "):
        raise ValueError("HAProxy did not return a CSV statistics header")
    reader = csv.DictReader(raw[2:].splitlines())
    required = {
        "pxname", "svname", "type", "status", "check_status", "lastchg", "chkfail", "chkdown",
    }
    fields = reader.fieldnames or []
    if not required <= set(fields) or len(set(fields)) != len(fields):
        raise ValueError("HAProxy statistics header is missing unique required columns")
    observed = {}
    for row in reader:
        if row["pxname"] != POOL or row["type"] != "2":
            continue
        name = row["svname"]
        state, check = row["status"], row["check_status"]
        if name not in expected or name in observed:
            raise ValueError("HAProxy backend membership differs from the approved inventory")
        if (
            not isinstance(state, str) or not STATE.fullmatch(state)
            or not isinstance(check, str) or not CHECK_STATE.fullmatch(check)
        ):
            raise ValueError("HAProxy backend has malformed routing or check state")
        observed[name] = {
            "backend": name, "routingStatus": state, "lastCheckStatus": check,
            "secondsSinceStateChange": count(row["lastchg"]),
            "failedHealthChecks": count(row["chkfail"]),
            "downTransitions": count(row["chkdown"]),
        }
    if observed.keys() != expected:
        raise ValueError("HAProxy statistics omitted one or more approved API backends")
    return [observed[name] for name in sorted(expected)]


def utc_now():
    # Rocky Linux 9 ships Python 3.9.
    return datetime.now(timezone.utc)  # noqa: UP017


def read_applied_input(path, mode, maximum):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != mode or not 0 < info.st_size <= maximum
        ):
            raise ValueError("Expected a protected root-owned HAProxy activation input")
        raw = stream.read(maximum + 1)
        if len(raw) != info.st_size or os.fstat(stream.fileno()).st_ctime_ns != info.st_ctime_ns:
            raise ValueError("HAProxy activation input changed while being read")
    return raw, (info.st_dev, info.st_ino, info.st_ctime_ns)


def applied_input_state(expected):
    config, config_identity = read_applied_input(CONFIG, 0o640, 131072)
    marker, marker_identity = read_applied_input(RELOAD_MARKER, 0o600, 64)
    if (
        hashlib.sha256(config).hexdigest() != expected
        or marker != expected.encode("ascii")
    ):
        raise ValueError("HAProxy configuration or reload marker differs from the reviewed pin")
    return config_identity, marker_identity


def query_applied(expected, *, deadline=None):
    before = applied_input_state(expected)
    command = b"show info;show stat\n"
    raw = query(command) if deadline is None else query(command, deadline=deadline)
    info, separator, stats = raw.partition("\n\n")
    pid = re.findall(r"^Pid: ([1-9][0-9]{0,9})$", info, flags=re.MULTILINE)
    if not separator or len(pid) != 1 or not info.startswith("Name: HAProxy\n"):
        raise ValueError("HAProxy did not return a single running process identity")
    if applied_input_state(expected) != before:
        raise ValueError("HAProxy activation inputs changed during the runtime observation")
    return int(pid[0]), stats


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate HA-04 run binding field")
        result[key] = value
    return result


def binding_time(raw):
    if not isinstance(raw, str) or "T" not in raw:
        raise ValueError("Invalid HA-04 run window")
    value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("HA-04 run window requires time zones")
    return value


def read_binding(path, observer):
    raw, _ = read_applied_input(path, 0o600, 4096)
    record = json.loads(raw, object_pairs_hook=unique_object)
    expected = {
        "schema", "run", "policySha256", "observer", "configurationSha256",
        "backends", "maxSampleGapMs",
    }
    if not isinstance(record, dict) or record.keys() != expected:
        raise ValueError("Invalid HA-04 proxy run binding")
    run = record["run"]
    hashes = ("subjectBindingSha256", "authorizationSha256")
    if (
        record["schema"] != BINDING_SCHEMA or record["observer"] != observer
        or not isinstance(run, dict)
        or run.keys() != {"runId", *hashes, "windowStart", "windowEnd"}
        or not isinstance(run["runId"], str)
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", run["runId"])
        or not all(
            isinstance(value, str) and SHA256.fullmatch(value)
            for value in (record["policySha256"], record["configurationSha256"],
                          *(run[key] for key in hashes))
        )
    ):
        raise ValueError("Invalid HA-04 proxy run, policy or configuration identity")
    names = record["backends"]
    gap_ms = record["maxSampleGapMs"]
    if (
        not isinstance(names, list) or not 3 <= len(names) <= 15
        or not all(isinstance(name, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,45}", name)
                   for name in names)
        or len(set(names)) != len(names) or observer not in names
        or type(gap_ms) is not int or not 1 <= gap_ms <= 300_000
    ):
        raise ValueError("Invalid approved HA-04 fleet or sample gap")
    opened, closes = (binding_time(run[key]) for key in ("windowStart", "windowEnd"))
    if opened >= closes:
        raise ValueError("Invalid HA-04 run window")
    return record, opened, closes


def capture(observer, backends, samples, interval, configuration=None, *, binding=None):
    schema = "certweaver.haproxy-api-backends.v2" if configuration else (
        "certweaver.haproxy-api-backends.v1"
    )
    deadline = None
    previous = None
    if binding is not None:
        record, opened, closes = binding
        gap = timedelta(milliseconds=record["maxSampleGapMs"])
        timeout = min(QUERY_SECONDS, gap.total_seconds() - interval)
        if samples < 3 or timeout <= 0:
            raise ValueError("HA-04 schedule exceeds the approved sample gap or count")
        duration = timedelta(seconds=(samples - 1) * interval + timeout)
        now = utc_now()
        if not opened <= now or now + duration > closes:
            raise ValueError("HA-04 proxy capture schedule does not fit the approved run window")
        schema = SAMPLE_SCHEMA
    process_id = None
    for index in range(samples):
        started = utc_now()
        tick = time.monotonic()
        if binding is not None:
            if not opened <= started < closes:
                raise ValueError("HA-04 proxy capture run window is closed")
            deadline = tick + min(timeout, (closes - started).total_seconds())
        if configuration is not None:
            pid, raw = (query_applied(configuration) if deadline is None
                        else query_applied(configuration, deadline=deadline))
            if process_id is not None and pid != process_id:
                raise ValueError("HAProxy process changed during capture")
            process_id = pid
            identity = {"configurationSha256": configuration, "processId": pid}
        else:
            raw, identity = query(), {}
        backends_state = parse(raw, backends)
        finished = utc_now()
        if binding is not None:
            if (
                time.monotonic() > deadline or not started <= finished <= closes
                or (previous is not None and (started < previous or finished - previous > gap))
            ):
                raise ValueError("HA-04 proxy sample exceeded the approved window or sample gap")
            previous = finished
            identity.update(run=record["run"], policySha256=record["policySha256"])
        print(json.dumps({
            "schema": schema,
            "observer": observer,
            "pool": POOL,
            "sequence": index + 1,
            "startedAt": started.isoformat(),
            "finishedAt": finished.isoformat(),
            "backends": backends_state,
            **identity,
        }, sort_keys=True), flush=True)
        if index + 1 < samples:
            delay = interval if binding is None else max(0, interval - (time.monotonic() - tick))
            time.sleep(delay)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observer", required=True)
    parser.add_argument("--backend", action="append")
    parser.add_argument("--samples", type=int, default=1)
    cadence = parser.add_mutually_exclusive_group()
    cadence.add_argument("--interval", type=int, help="Seconds between observations (default 1)")
    cadence.add_argument("--interval-ms", type=int, help="Milliseconds between observations")
    parser.add_argument("--configuration-sha256", help="Reviewed applied config SHA-256 for HA-04")
    parser.add_argument("--run-binding", type=Path, help="Root-owned 0600 HA-04 observer binding")
    args = parser.parse_args(argv)
    configuration = args.configuration_sha256
    if configuration is not None and not SHA256.fullmatch(configuration):
        parser.error("Expected the reviewed lowercase configuration SHA-256")
    if args.run_binding is not None and (args.backend is not None or configuration is not None):
        parser.error("The HA-04 run binding supplies its own backend and configuration pins")
    if args.run_binding is None and args.backend is None:
        parser.error("Specify the diagnostic backends or an HA-04 run binding")
    interval_ms = args.interval_ms
    if interval_ms is None:
        interval_ms = 1000 if args.interval is None else args.interval * 1000
    if (
        not 1 <= args.samples <= 3600 or not 100 <= interval_ms <= 60_000
        or (args.samples - 1) * interval_ms > 3_600_000
    ):
        parser.error("Expected a reviewed fleet, a fleet observer and a bounded sample schedule")
    try:
        binding = None
        if args.run_binding is not None:
            binding = read_binding(args.run_binding, args.observer)
            names = set(binding[0]["backends"])
            configuration = binding[0]["configurationSha256"]
        else:
            names = set(args.backend)
            if (
                not 1 <= len(names) == len(args.backend) <= 64 or args.observer not in names
                or any(not NAME.fullmatch(name) for name in names)
            ):
                parser.error("Expected a reviewed fleet and a fleet observer")
        capture(args.observer, names, args.samples, interval_ms / 1000,
                configuration, binding=binding)
    except (OSError, ValueError, TypeError, csv.Error, OverflowError, RecursionError) as exc:
        print(f"HAProxy API observation failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
