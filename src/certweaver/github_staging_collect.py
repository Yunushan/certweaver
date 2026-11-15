"""Collect original GitHub records for one reviewed staging attempt."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from urllib.parse import urlsplit

from .errors import ConfigurationError
from .github_staging_run import (
    DOCUMENT_LIMIT,
    InvalidEvidence,
    _approval_history,
    _matching_artifacts,
    _provider_json,
    _replay_attempt,
    _replay_jobs,
    _require,
)
from .http_input import BoundedHttpInput, time_left

_API = "api.github.com"
_API_VERSION = "2026-03-10"
_USER_AGENT = "CertWeaver-staging-evidence"


@contextmanager
def _get(host, target, headers, *, limit, timeout):
    deadline = time.monotonic() + timeout
    connection = http.client.HTTPSConnection(host, timeout=timeout)
    try:
        connection.connect()
        transport = connection.sock
        if transport is None:
            raise OSError("No GitHub HTTPS connection")
        transport.settimeout(time_left(deadline))
        connection.request("GET", target, headers={
            "User-Agent": _USER_AGENT, "Accept-Encoding": "identity", "Connection": "close",
            **headers,
        })
        wire = BoundedHttpInput(transport, deadline, limit + 1024 * 1024)
        with http.client.HTTPResponse(wire, method="GET") as response:
            response.begin()
            _require(response.headers.get_all("Content-Encoding", []) in ([], ["identity"]),
                     "GitHub response uses an unexpected content encoding")
            yield response
    finally:
        connection.close()


def _api_headers(token):
    return {
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": _API_VERSION,
    }


def _artifact_location(response):
    _require(response.status == 302, f"GitHub artifact API returned HTTP {response.status}")
    locations = response.headers.get_all("Location", [])
    _require(
        len(locations) == 1 and 0 < len(locations[0]) <= 16_384
        and all(33 <= ord(char) <= 126 and char != "\\" for char in locations[0]),
        "GitHub artifact redirect is missing or malformed",
    )
    url = urlsplit(locations[0])
    host = url.hostname
    _require(
        url.scheme == "https" and host
        and url.netloc.lower() in {host, f"{host}:443"}
        and (host == "results-receiver.actions.githubusercontent.com"
             or re.fullmatch(r"[a-z0-9]{3,63}\.blob\.core\.windows\.net", host))
        and url.path.startswith("/") and not url.fragment,
        "GitHub artifact redirect does not select a documented HTTPS storage host",
    )
    return host, url.path + (f"?{url.query}" if url.query else "")


def _download(api_path, headers, artifact, output):
    _require(artifact.get("expired") is False, "The selected GitHub artifact has expired")
    with _get(_API, api_path, headers, limit=4096, timeout=20) as response:
        host, target = _artifact_location(response)
    size = artifact["size_in_bytes"]
    digest = hashlib.sha256()
    # Keep authentication on the GitHub API connection. The storage URL carries a short grant.
    with _get(host, target, {}, limit=size, timeout=300) as response:
        _require(response.status == 200, f"GitHub artifact storage returned HTTP {response.status}")
        remaining = size
        while remaining:
            chunk = response.read(min(remaining, 1024 * 1024))
            _require(chunk, "GitHub artifact ended before its declared ZIP size")
            output.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        _require(not response.read(1), "GitHub artifact exceeds its declared ZIP size")
    sha256 = digest.hexdigest()
    _require(artifact["digest"] == f"sha256:{sha256}", "Downloaded ZIP differs from GitHub digest")
    return sha256


@contextmanager
def _new_packet(destination):
    try:
        destination.mkdir(mode=0o700)
    except FileExistsError:
        raise InvalidEvidence("Choose a new directory for the GitHub staging evidence") from None
    created = []

    def open_file(name):
        path = destination / name
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags, 0o600)
        created.append(path)
        return os.fdopen(descriptor, "wb")

    try:
        yield open_file
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        destination.rmdir()
        raise


def collect_staging_records(
    destination, approval_policy, *, repository, commit, repository_id, run_id, attempt, token,
):
    """Collect metadata and ZIP originals using read-only, scoped GitHub API requests."""
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+", repository)
        or repository.split("/")[1] in {".", ".."}
        or not re.fullmatch(r"[a-f0-9]{40}", commit)
        or any(type(number) is not int or not 1 <= number < 10**20
               for number in (repository_id, run_id, attempt))
    ):
        raise ConfigurationError("Supply a reviewed GitHub repository, commit and numeric run IDs")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,1024}", token):
        raise ConfigurationError("Set GH_TOKEN to a GitHub credential with Actions read access")
    repository = repository.lower()
    base = f"/repos/{repository}/actions"
    run_path = f"{base}/runs/{run_id}"
    attempt_path = f"{run_path}/attempts/{attempt}"
    run_url = f"https://{_API}{run_path}"
    headers = _api_headers(token)
    files = {}
    try:
        with _new_packet(destination) as open_file:
            def document(name, path, expected_type=dict):
                with _get(_API, path, headers, limit=DOCUMENT_LIMIT, timeout=30) as response:
                    _require(response.status == 200, f"GitHub API returned HTTP {response.status}")
                    _require(
                        not any(re.search(r'rel\s*=\s*["\']?next\b', value, re.IGNORECASE)
                                for value in response.headers.get_all("Link", [])),
                        "GitHub API response requires additional pages",
                    )
                    raw = response.read(DOCUMENT_LIMIT + 1)
                parsed = _provider_json(raw, expected_type)
                with open_file(name) as stream:
                    stream.write(raw)
                files[name] = {"apiPath": path, "sha256": hashlib.sha256(raw).hexdigest()}
                return parsed

            run = document("run-attempt.json", attempt_path)
            started, finished = _replay_attempt(
                run, run_url, commit, repository_id, run_id, attempt,
            )
            jobs = document("jobs.json", f"{attempt_path}/jobs?per_page=100")
            _, job_windows = _replay_jobs(
                jobs, run_url, repository, run_id, attempt, commit, started, finished,
            )
            document("approvals.json", f"{run_path}/approvals", list)
            review = _approval_history(destination, approval_policy, run, repository)
            artifacts = document("artifacts.json", f"{run_path}/artifacts?per_page=100")
            selected = _matching_artifacts(
                artifacts, repository, commit, repository_id, run_id, job_windows,
            )
            for name, artifact in selected.items():
                filename = f"{name}.zip"
                api_path = f"{base}/artifacts/{artifact['id']}/zip"
                with open_file(filename) as stream:
                    digest = _download(api_path, headers, artifact, stream)
                files[filename] = {"apiPath": api_path, "sha256": digest}
            report = {
                "schema": "certweaver.github-staging-collection.v1",
                "status": "STAGING_ORIGINALS_COLLECTED",
                "repository": repository, "commit": commit, "repositoryId": repository_id,
                "runId": run_id, "runAttempt": attempt, "apiOrigin": f"https://{_API}",
                "collectedAt": datetime.now(UTC).isoformat(), "files": files,
                "approvalPolicySha256": review["policySha256"],
            }
            with open_file("collection.json") as stream:
                stream.write(json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")
    except InvalidEvidence as exc:
        raise ConfigurationError(str(exc)) from None
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
            RecursionError, http.client.HTTPException):
        raise ConfigurationError(
            "Cannot safely collect the requested GitHub staging run records",
        ) from None
    return report
