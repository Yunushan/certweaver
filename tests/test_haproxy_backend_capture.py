"""Exercise read-only capture of the exact reviewed HAProxy backend set."""

import json
import runpy
from datetime import UTC, datetime, timedelta
from hashlib import sha1, sha256
from types import SimpleNamespace

import pytest

from certweaver.registry import project_root

COLLECTOR = project_root() / "roles/haproxy_keepalived/files/capture-api-backends.py"
HEADER = "# pxname,svname,type,status,check_status,lastchg,chkfail,chkdown\n"
POOL = "certweaver_kubernetes_api_nodes"


@pytest.fixture
def sampler():
    return runpy.run_path(str(COLLECTOR))


def sample(name="peer", status="UP", check="L4OK", changes="7,2,1", pool=POOL, kind="2"):
    return f"{pool},{name},{kind},{status},{check},{changes}\n"


@pytest.mark.parametrize(
    ("rows", "names", "match"),
    [
        (sample(), {"other"}, "membership differs"),
        (sample() * 2, {"peer"}, "membership differs"),
        (sample(), {"peer", "other"}, "omitted"),
        (sample(status="unknown"), {"peer"}, "malformed"),
        (sample(changes="-1,0,0"), {"peer"}, "counter"),
        (sample(changes="4,2"), {"peer"}, "counter"),
        (sample(check=""), {"peer"}, "malformed"),
    ],
)
def test_rejects_incomplete_or_ambiguous_pool(sampler, rows, names, match):
    with pytest.raises((ValueError, TypeError), match=match):
        sampler["parse"](HEADER + rows, names)


def test_records_only_the_reviewed_api_pool_and_health_fields(sampler, monkeypatch, capsys):
    raw = HEADER + sample("other", "DOWN", "L4CON", "1,3,1") + sample() + sample(
        "BACKEND", check="", kind="1",
    ) + sample("unreviewed", pool="registration", check="")
    run = sampler["capture"]
    monkeypatch.setitem(run.__globals__, "query", lambda: raw)
    run("peer", {"peer", "other"}, 1, 1)
    result = json.loads(capsys.readouterr().out)
    assert result["observer"] == "peer" and result["sequence"] == 1
    assert result["startedAt"] <= result["finishedAt"]
    assert [item["backend"] for item in result["backends"]] == ["other", "peer"]
    assert result["backends"][0] == {
        "backend": "other", "routingStatus": "DOWN", "lastCheckStatus": "L4CON",
        "secondsSinceStateChange": 1, "failedHealthChecks": 3, "downTransitions": 1,
    }


def test_fails_capture_without_output_if_socket_is_unavailable(sampler, monkeypatch, capsys):
    def absent():
        raise FileNotFoundError("fixture")

    main = sampler["main"]
    monkeypatch.setitem(sampler["capture"].__globals__, "query", absent)
    assert main(["--observer", "peer", "--backend", "peer"]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "observation failed" in output.err


def test_rejects_a_schedule_longer_than_the_bounded_capture_window(sampler):
    with pytest.raises(SystemExit, match="2"):
        sampler["main"]([
            "--observer", "peer", "--backend", "peer", "--samples", "3600", "--interval", "60",
        ])


def test_keeps_health_progress_reported_during_transitions(sampler):
    row = sample(status="UP 1/2", check="* L7STS")
    (result,) = sampler["parse"](HEADER + row, {"peer"})
    assert result["routingStatus"] == "UP 1/2"
    assert result["lastCheckStatus"] == "* L7STS"


@pytest.mark.parametrize(
    "scenario", ["exact", "config", "marker", "legacy-marker", "race", "two-pids", "no-info"],
)
def test_fault_sampler_binds_the_applied_config_to_the_proxy_query(
    sampler, monkeypatch, capsys, scenario,
):
    config = b"reviewed config\n"
    fingerprint = sha256(config).hexdigest()
    markers = {
        "marker": b"0" * 64,
        "legacy-marker": sha1(config, usedforsecurity=False).hexdigest().encode(),
    }
    reads = []
    calls = []
    commands = sampler["capture"].__globals__

    def read(path, mode, limit):
        reads.append((path, mode, limit))
        if path == sampler["CONFIG"]:
            raw = config if scenario != "config" else b"different config\n"
            return raw, (1, 2, 50 if scenario == "race" and calls else 10)
        return markers.get(scenario, fingerprint.encode("ascii")), (1, 3, 11)

    def query(command):
        calls.append(command)
        if scenario == "no-info":
            return HEADER + sample()
        info = "Name: HAProxy\nPid: 2432"
        if scenario == "two-pids":
            info += "\nPid: 2433"
        return info + "\n\n" + HEADER + sample(check="L7OK")

    monkeypatch.setitem(commands, "read_applied_input", read)
    monkeypatch.setitem(commands, "query", query)
    result = sampler["main"]([
        "--observer", "peer", "--backend", "peer", "--configuration-sha256", fingerprint,
    ])
    output = capsys.readouterr()
    if scenario == "exact":
        assert result == 0
        (line,) = output.out.splitlines()
        record = json.loads(line)
        assert record["schema"] == "certweaver.haproxy-api-backends.v2"
        assert record["configurationSha256"] == fingerprint and record["processId"] == 2432
        assert calls == [b"show info;show stat\n"]
        assert [mode for _, mode, _ in reads] == [0o640, 0o600, 0o640, 0o600]
    else:
        assert result == 2 and not output.out
        assert "HAProxy API observation failed" in output.err
        if scenario in {"config", "marker", "legacy-marker"}:
            assert calls == []


def test_fault_sampler_stops_after_a_haproxy_process_change(sampler, monkeypatch, capsys):
    capture = sampler["capture"]
    readings = iter([(2432, HEADER + sample()), (2433, HEADER + sample())])
    monkeypatch.setitem(capture.__globals__, "query_applied", lambda _: next(readings))
    with pytest.raises(ValueError, match="process changed"):
        capture("peer", {"peer"}, 2, 0, "a" * 64)
    assert len(capsys.readouterr().out.splitlines()) == 1


@pytest.mark.parametrize("scenario", [
    "exact", "other-observer", "duplicate-field", "future", "closed", "short-window",
    "tight-gap", "slow-query",
])
def test_run_bound_sampler_checks_inputs_and_deadlines(
    sampler, monkeypatch, capsys, tmp_path, scenario,
):
    commands = sampler["capture"].__globals__
    binding = tmp_path / "proxy.json"
    now = datetime(2026, 11, 14, 12, tzinfo=UTC)
    window_start = now + timedelta(seconds=1 if scenario == "future" else -1)
    window_end = now + timedelta(seconds={
        "closed": 0, "short-window": 2,
    }.get(scenario, 10))
    record = {
        "schema": sampler["BINDING_SCHEMA"],
        "observer": "other" if scenario == "other-observer" else "peer",
        "backends": ["first", "other", "peer"],
        "configurationSha256": "c" * 64,
        "policySha256": "d" * 64,
        "maxSampleGapMs": 900 if scenario == "tight-gap" else 1500,
        "run": {
            "runId": "staging-run",
            "subjectBindingSha256": "a" * 64,
            "authorizationSha256": "b" * 64,
            "windowStart": window_start.isoformat().replace("+00:00", "Z"),
            "windowEnd": window_end.isoformat(),
        },
    }
    raw = json.dumps(record).encode()
    if scenario == "duplicate-field":
        raw = b'{"observer":"peer",' + raw[1:]

    def read(path, mode, limit):
        assert path == binding and mode == 0o600 and limit == 4096
        return raw, None

    clock = [0.]
    deadlines = []

    def sleep(seconds):
        clock[0] += seconds

    def query(configuration, *, deadline):
        assert configuration == record["configurationSha256"]
        deadlines.append(round(deadline, 3))
        sleep(0.6 if scenario == "slow-query" else 0.1)
        return 2432, HEADER + "".join(sample(name) for name in record["backends"])

    monkeypatch.setitem(commands, "read_applied_input", read)
    monkeypatch.setitem(commands, "utc_now", lambda: now + timedelta(seconds=clock[0]))
    monkeypatch.setitem(commands, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep))
    monkeypatch.setitem(commands, "query_applied", query)
    result = sampler["main"]([
        "--observer", "peer", "--run-binding", str(binding), "--samples", "3",
        "--interval-ms", "1000",
    ])
    output = capsys.readouterr()
    if scenario == "exact":
        assert result == 0
        observed = [json.loads(line) for line in output.out.splitlines()]
        assert deadlines == [0.5, 1.5, 2.5]
        assert [row["sequence"] for row in observed] == [1, 2, 3]
        assert all(
            row["schema"] == sampler["SAMPLE_SCHEMA"] and row["run"] == record["run"]
            and row["policySha256"] == record["policySha256"]
            and row["configurationSha256"] == record["configurationSha256"]
            and row["processId"] == 2432
            for row in observed
        )
    else:
        assert result == 2 and not output.out
        assert "HAProxy API observation failed" in output.err
        assert deadlines == ([0.5] if scenario == "slow-query" else [])
