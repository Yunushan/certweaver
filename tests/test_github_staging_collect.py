"""Test exact, read-only GitHub staging evidence collection with synthetic HTTP responses."""

from contextlib import contextmanager
from email.message import Message
from hashlib import sha256
from io import BytesIO
from json import dumps, loads
from zipfile import ZipFile

import pytest
from test_github_staging_run import prerequisite_job_rows

from certweaver import cli, github_staging_collect
from certweaver.errors import ConfigurationError
from certweaver.github_staging_run import replay_staging_run
from certweaver.release_originals import release_scan_artifacts

REPOSITORY = "example/certweaver"
COMMIT = "a" * 40
API = f"/repos/{REPOSITORY}/actions"
RUN = f"{API}/runs/408"
ATTEMPT = f"{RUN}/attempts/2"
HOST = "fixture.blob.core.windows.net"
TOKEN = "fixture-actions-token"
SIGNED_QUERY = "grant=not-retained"


def _json(value):
    return ("  " + dumps(value, indent=1) + "\n").encode()


def _zip(members):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _digest(data):
    return sha256(data).hexdigest()


class Response(BytesIO):
    def __init__(self, status, body=b"", *, headers=()):
        super().__init__(body)
        self.status = status
        self.headers = Message()
        for name, value in headers:
            self.headers[name] = value


@pytest.fixture
def hosted(tmp_path):
    head = {"head_sha": COMMIT, "head_branch": "main"}
    url = f"https://api.github.com{RUN}"
    run = {
        **head, "id": 408, "run_attempt": 2, "repository": {"id": 77},
        "head_repository": {"id": 77}, "event": "workflow_dispatch",
        "path": ".github/workflows/release.yml", "status": "completed", "conclusion": "success",
        "url": url, "run_started_at": "2026-11-14T09:00:00Z",
        "updated_at": "2026-11-14T09:40:00Z", "actor": {"id": 200}, "triggering_actor": {"id": 201},
    }
    jobs = [
        {"id": i, "run_id": 408, "run_attempt": 2, "run_url": url, "head_sha": COMMIT,
         "url": f"https://api.github.com{API}/jobs/{i}", "name": name, "status": "completed",
         "conclusion": result, "started_at": start, "completed_at": end}
        for i, (name, result, start, end) in enumerate((
            ("build", "success", "2026-11-14T09:05:00Z", "2026-11-14T09:24:00Z"),
            ("attest-staging", "success", "2026-11-14T09:30:00Z", "2026-11-14T09:38:00Z"),
            ("publish", "skipped", None, None),
        ), 1)
    ]
    jobs.extend(prerequisite_job_rows(jobs[0]))
    policy = tmp_path / "review-policy.json"
    policy.write_bytes(_json({
        "schema": "certweaver.github-staging-review-policy.v1",
        "repository": REPOSITORY, "environmentId": 314, "reviewerUserIds": [202],
    }))
    approvals = [{"state": "approved", "user": {"id": 202}, "environments": [{
        "id": 314, "name": "staging-provenance",
        "url": f"https://api.github.com/repos/{REPOSITORY}/environments/staging-provenance",
    }]}]
    version = "v0.1.0"
    payloads = {name: name.encode() for name in sorted(release_scan_artifacts(version))}
    sums, receipt, bundle, ciphertext = b"checksums", b"receipt", b"bundle", b"ciphertext"
    archives = {
        "release-candidate": _zip({**{f"dist/{name}": raw for name, raw in payloads.items()},
                                   "dist/SHA256SUMS": sums,
                                   "release-evidence/qualification.json": receipt}),
        "qualification-originals-encrypted": _zip({"qualification-originals.tar.age": ciphertext}),
        "staging-attestation": _zip({"staging-provenance.jsonl": bundle}),
    }
    artifacts = [
        {"id": i, "name": name, "size_in_bytes": len(raw), "expired": False,
         "digest": f"sha256:{_digest(raw)}",
         "created_at": ("2026-11-14T09:35:00Z" if name == "staging-attestation"
                        else "2026-11-14T09:20:00Z"),
         "archive_download_url": f"https://api.github.com{API}/artifacts/{i}/zip",
         "workflow_run": {**head, "id": 408, "repository_id": 77, "head_repository_id": 77}}
        for i, (name, raw) in enumerate(archives.items(), 40)
    ]
    timestamp = ["2026-11-14T09:33:00+00:00"]
    provenance = {
        "schema": "certweaver.github-provenance-report.v1",
        "status": "ARTIFACT_PROVENANCE_VERIFIED",
        "repository": REPOSITORY, "sourceCommit": COMMIT, "sourceRef": "refs/heads/main",
        "signerWorkflow": f"{REPOSITORY}/.github/workflows/release.yml", "signerDigest": COMMIT,
        "verifiedHostedRun": {"repositoryId": "77", "runId": "408", "runAttempt": "2",
                              "event": "workflow_dispatch", "invocationURI":
                              f"https://github.com/{REPOSITORY}/actions/runs/408/attempts/2"},
        "artifacts": [{"artifactId": name, "artifactSha256": _digest(raw),
                       "attestationBundleSha256": _digest(bundle),
                       "verifiedAttestationTimes": timestamp} for name, raw in payloads.items()],
        "qualification": {"version": version, "originalsArchiveSha256": "b" * 64,
                          "originalArchiveCustody": {"archiveSha256": "b" * 64,
                                                     "ciphertextSha256": _digest(ciphertext)},
                          "checksumManifestSha256": _digest(sums),
                          "receiptSha256": _digest(receipt),
                          "attestationBundleSha256": _digest(bundle),
                          "checksumBundleSha256": _digest(bundle),
                          "verifiedReceiptAttestationTimes": timestamp,
                          "verifiedChecksumAttestationTimes": timestamp},
    }
    return run, jobs, approvals, artifacts, archives, policy, provenance


@pytest.mark.parametrize("scenario", [
    "complete", "unapproved", "pending", "old-job", "extra-page", "duplicate-json",
    "expired", "other-producer", "unsafe-storage", "duplicate-location", "second-redirect",
    "truncated", "extra-data", "digest-mismatch", "occupied", "missing-token",
])
def test_collect_staging_records(hosted, tmp_path, monkeypatch, capsys, scenario):
    run, jobs, approvals, artifacts, archives, policy, provenance = hosted
    output = tmp_path / "new-packet"
    requests = []
    if scenario == "unapproved":
        approvals[0]["user"]["id"] = 200
    elif scenario == "pending":
        run["status"] = "in_progress"
    elif scenario == "old-job":
        jobs[0]["run_attempt"] = 1
    elif scenario == "expired":
        artifacts[-1]["expired"] = True
    elif scenario == "other-producer":
        artifacts[-1]["created_at"] = "2026-11-14T09:12:00Z"
    elif scenario == "occupied":
        output.mkdir()
        (output / "operator.txt").write_bytes(b"keep me")
    docs = {
        ATTEMPT: _json(run), f"{ATTEMPT}/jobs?per_page=100": _json({
            "total_count": len(jobs), "jobs": jobs,
        }),
        f"{RUN}/approvals": _json(approvals), f"{RUN}/artifacts?per_page=100": _json({
            "total_count": len(artifacts), "artifacts": artifacts,
        }),
    }
    if scenario == "duplicate-json":
        docs[ATTEMPT] = b'{"id":408,' + docs[ATTEMPT].lstrip()[1:]

    @contextmanager
    def get(host, target, headers, **limits):
        requests.append((host, target))
        assert limits["limit"] > 0 and limits["timeout"] > 0
        if host == "api.github.com":
            assert headers["Authorization"] == f"Bearer {TOKEN}"
            if target in docs:
                links = (("Link", '<https://example.invalid>; rel="next"'),) if (
                    scenario == "extra-page" and target.endswith("/jobs?per_page=100")
                ) else ()
                yield Response(200, docs[target], headers=links)
            else:
                assert target == f"{API}/artifacts/{int(target.split('/')[-2])}/zip"
                storage = (
                    "fixture.blob.core.windows.net.evil.invalid" if scenario == "unsafe-storage"
                    else HOST
                )
                location = ("Location", f"https://{storage}/artifact/{target.split('/')[-2]}"
                                        f"?{SIGNED_QUERY}")
                pairs = (location, location) if scenario == "duplicate-location" else (location,)
                yield Response(302, headers=pairs)
        else:
            assert host == HOST and headers == {} and target.endswith(f"?{SIGNED_QUERY}")
            artifact_id = int(target.split("?")[0].split("/")[-1])
            body = archives[artifacts[artifact_id - 40]["name"]]
            if scenario == "second-redirect":
                yield Response(307, headers=(("Location", "https://evil.invalid/again"),))
                return
            if scenario == "truncated":
                body = body[:-1]
            elif scenario == "extra-data":
                body += b"x"
            elif scenario == "digest-mismatch":
                body = b"x" + body[1:]
            yield Response(200, body)

    monkeypatch.setattr(github_staging_collect, "_get", get)
    if scenario == "missing-token":
        monkeypatch.delenv("GH_TOKEN", raising=False)
    else:
        monkeypatch.setenv("GH_TOKEN", TOKEN)
    args = cli.build_parser().parse_args([
        "staging-collect-github", "--repo", REPOSITORY, "--commit", COMMIT,
        "--repository-id", "77", "--run-id", "408", "--run-attempt", "2",
        "--approval-policy", str(policy), "--output", str(output),
    ])
    if scenario != "complete":
        with pytest.raises(ConfigurationError) as failure:
            args.func(args)
        assert TOKEN not in str(failure.value) and SIGNED_QUERY not in str(failure.value)
        if scenario == "occupied":
            assert not requests and (output / "operator.txt").read_bytes() == b"keep me"
        else:
            assert not output.exists()
        if scenario in {"unapproved", "pending", "old-job", "extra-page", "duplicate-json",
                        "other-producer", "missing-token"}:
            assert not any(path.endswith("/zip") for _, path in requests)
        if scenario in {"unsafe-storage", "duplicate-location"}:
            assert all(host == "api.github.com" for host, _ in requests)
        return
    assert args.func(args) == 0
    summary = capsys.readouterr().out
    assert TOKEN not in summary and SIGNED_QUERY not in summary
    report = loads(summary)
    assert report == loads((output / "collection.json").read_bytes())
    assert report["status"] == "STAGING_ORIGINALS_COLLECTED"
    assert len(requests) == 10
    for name, record in report["files"].items():
        raw = (output / name).read_bytes()
        assert record["sha256"] == _digest(raw)
        if name.endswith(".json"):
            assert raw == docs[record["apiPath"]]
        else:
            assert raw == archives[name.removesuffix(".zip")]
    observed = replay_staging_run(output, provenance, policy)
    assert observed["status"] == "MATCHES_RETAINED_STAGING_RUN_RECORDS"
    assert observed["runAttempt"] == 2
