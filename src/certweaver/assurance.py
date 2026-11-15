"""Read-only client for an independently configured enterprise assurance authority."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import stat
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from .enterprise import (
    ACTOR_REF,
    MAX_EVIDENCE_BYTES,
    Approval,
    _reject_constant,
    _time,
    _unique_object,
)
from .errors import ConfigurationError
from .http_input import BoundedHttpInput, time_left

_SHA256 = re.compile(r"[a-f0-9]{64}")
_RESPONSE_FIELDS = {
    "reference", "purpose", "payloadSha256", "state", "actorRef", "approvedAt", "expiresAt",
}
_RECORD_LIMIT = 16 * 1024
_HEADER_ALLOWANCE = 64 * 1024
_TIMEOUT = 8


def _json(raw: bytes) -> dict:
    value = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    if not isinstance(value, dict):
        raise ValueError("Expected JSON object")
    return value


def _trusted_file(value: object, *, private: bool = False) -> Path:
    if not isinstance(value, str):
        raise ValueError("Authority file must have an absolute path")
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("Authority file must have a canonical absolute path")
    for child in (path, *path.parents[:-1]):
        parent = child.parent
        details = parent.lstat()
        sticky_root = details.st_uid == 0 and details.st_mode & stat.S_ISVTX
        if (
            not stat.S_ISDIR(details.st_mode) or details.st_uid not in (0, os.geteuid())
            or (details.st_mode & 0o022 and (
                not sticky_root or child.lstat().st_uid not in (0, os.geteuid())
            ))
        ):
            raise ValueError("Authority file directory ownership or permissions are unsafe")
    info = path.stat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.geteuid())
        or info.st_mode & (0o077 if private else 0o022)
        or (private and info.st_nlink != 1)
    ):
        raise ValueError("Authority file ownership or permissions are unsafe")
    return path


def _reference(value: object, limit: int) -> bool:
    return (
        isinstance(value, str) and 0 < len(value) <= limit
        and value == value.strip() and all(char.isprintable() for char in value)
    )


class HttpsAssuranceBackend:
    """Verify decisions using one configured mTLS service, never a locator URL."""

    def __init__(self, config_path: Path):
        if os.name != "posix":
            raise ConfigurationError("The assurance authority client requires a POSIX controller")
        try:
            with _trusted_file(str(config_path.absolute())).open("rb") as stream:
                raw = stream.read(_RECORD_LIMIT + 1)
            if len(raw) > _RECORD_LIMIT:
                raise ValueError("Authority configuration exceeds size limit")
            config = _json(raw)
            if set(config) != {"origin", "caFile", "clientCertificateFile", "clientKeyFile"}:
                raise ValueError("Unexpected authority configuration fields")
            origin = config["origin"]
            if not isinstance(origin, str) or not re.fullmatch(
                r"https://[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?", origin
            ):
                raise ValueError("Authority must use a fixed HTTPS origin")
            parsed = urlsplit(origin)
            if not parsed.hostname:
                raise ValueError("Invalid authority hostname")
            self._hostname, self._port = parsed.hostname, parsed.port or 443
            ca = _trusted_file(config["caFile"])
            certificate = _trusted_file(config["clientCertificateFile"])
            key = _trusted_file(config["clientKeyFile"], private=True)
            self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
            self._tls.hostname_checks_common_name = False
            self._tls.load_verify_locations(cafile=ca)
            # The controlled service credential is delivered out of band. Never prompt.
            self._tls.load_cert_chain(certfile=certificate, keyfile=key, password=lambda: "")
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            raise ConfigurationError(
                "Cannot safely load the configured assurance authority"
            ) from exc
        self._available = True

    def _request(
        self, path: str, payload: dict, content_type: str, limit: int
    ) -> tuple[int, bytes | None] | None:
        if not self._available:
            return None
        connection = http.client.HTTPSConnection(
            self._hostname, self._port, context=self._tls, timeout=_TIMEOUT
        )
        try:
            deadline = time.monotonic() + _TIMEOUT
            connection.connect()
            transport = connection.sock
            if transport is None:
                raise OSError("No authority connection")

            transport.settimeout(time_left(deadline))
            connection.request(
                "POST",
                path,
                json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii"),
                {"Accept": content_type, "Content-Type": "application/json",
                 "Accept-Encoding": "identity", "Cache-Control": "no-store",
                 "Connection": "close"},
            )
            wire = BoundedHttpInput(transport, deadline, limit + _HEADER_ALLOWANCE)
            with http.client.HTTPResponse(wire, method="POST") as response:
                response.begin()
                if response.status in {403, 404, 410}:
                    time_left(deadline)
                    return response.status, None
                lengths = response.headers.get_all("Content-Length", [])
                if (
                    response.status != 200
                    or response.headers.get_all("Content-Type") != [content_type]
                    or response.headers.get_all("Content-Encoding", []) not in ([], ["identity"])
                    or response.headers.get_all("Transfer-Encoding")
                    or len(lengths) != 1
                    or not re.fullmatch(r"[1-9][0-9]{0,8}", lengths[0])
                    or int(lengths[0]) > limit
                ):
                    raise ValueError("Invalid authority response")
                body = response.read()
                time_left(deadline)
                return response.status, body
        except (OSError, ValueError, http.client.HTTPException):
            self._available = False
            return None
        finally:
            connection.close()

    def _request_approval(self, payload: dict) -> tuple[int, bytes | None] | None:
        return self._request("/v1/resolve/approval", payload, "application/json", _RECORD_LIMIT)

    def _request_evidence(self, payload: dict) -> tuple[int, bytes | None] | None:
        return self._request(
            "/v1/resolve/evidence", payload, "application/octet-stream", MAX_EVIDENCE_BYTES,
        )

    def approval(
        self, reference: str, *, purpose: str, payload_sha256: str, now: datetime
    ) -> Approval | None:
        if (
            not _reference(reference, 2048) or not _reference(purpose, 256)
            or not _SHA256.fullmatch(payload_sha256) or now.utcoffset() is None
        ):
            return None
        request = {"reference": reference, "purpose": purpose, "payloadSha256": payload_sha256}
        response = self._request_approval(request)
        raw = response[1] if response is not None else None
        if raw is None:
            return None
        try:
            record = _json(raw)
            if (
                set(record) != _RESPONSE_FIELDS
                or any(record[key] != value for key, value in request.items())
                or record["state"] != "APPROVED"
                or not isinstance(record["actorRef"], str)
                or not ACTOR_REF.fullmatch(record["actorRef"])
            ):
                return None
            approved, expires = (_time(record[key]) for key in ("approvedAt", "expiresAt"))
            if approved <= now < expires:
                return Approval(record["actorRef"], approved, expires)
        except (ValueError, AttributeError, TypeError, RecursionError):
            return None
        return None

    def evidence(self, uri: str, *, sha256: str) -> bytes | None:
        if not _reference(uri, 2048) or not _SHA256.fullmatch(sha256):
            return None
        response = self._request_evidence({"location": uri, "sha256": sha256})
        raw = response[1] if response is not None else None
        if raw is not None and hashlib.sha256(raw).hexdigest() == sha256:
            return raw
        return None
