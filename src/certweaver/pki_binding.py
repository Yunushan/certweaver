"""Authorization and chronology binding for RKE2 PKI image capture."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .enterprise import _time, canonical_digest
from .errors import ConfigurationError

OBSERVATION = "certweaver.pki-runtime-image-observation.v1"
BOUND_OBSERVATION = "certweaver.pki-runtime-image-observation.v2"
REPLAYABLE_OBSERVATION = "certweaver.pki-runtime-image-observation.v3"
CAPTURE_SCHEMA = "certweaver.pki-runtime-image-capture-policy.v1"
CAPTURE_PIN = "pkiImageCaptureSha256="
ORIGIN = re.compile(r"https://[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?")
SHA = re.compile(r"[a-f0-9]{64}")


def approved_pki_capture(plan):
    pins = [
        line.strip().removeprefix(CAPTURE_PIN)
        for line in plan["expectedOutcome"].splitlines()
        if line.strip().startswith(CAPTURE_PIN)
    ]
    if not pins:
        return None
    if len(pins) != 1 or SHA.fullmatch(pins[0]) is None:
        raise ConfigurationError("Run requires exactly one valid pkiImageCaptureSha256 pin")
    return pins[0]


def capture_policy(policy, digest, origin, ca_sha256):
    try:
        valid_origin = isinstance(origin, str) and ORIGIN.fullmatch(origin)
        endpoint = urlsplit(origin) if valid_origin else None
        if (
            endpoint is None or not endpoint.hostname or endpoint.port == 0
            or not isinstance(ca_sha256, str) or SHA.fullmatch(ca_sha256) is None
        ):
            raise ValueError
    except ValueError:
        raise ConfigurationError(
            "PKI capture requires the HTTPS API origin and CA SHA-256"
        ) from None
    return {
        "schema": CAPTURE_SCHEMA, "apiOrigin": origin, "apiCaSha256": ca_sha256,
        "policySha256": digest, "configSha256": policy["configSha256"],
        "subjectBindingSha256": policy["subjectSha256"], "runId": policy["runId"],
    }


def verify_capture_binding(capture, plan, binding):
    if (
        approved_pki_capture(plan) != canonical_digest(capture)
        or capture["runId"] != binding["runId"]
        or capture["subjectBindingSha256"] != binding["subjectBindingSha256"]
    ):
        raise ConfigurationError("The staging run does not bind this PKI image capture")


def observation_times(binding, started, finished):
    try:
        begin, end = (_time(value) for value in (started, finished))
        if _time(binding["windowStart"]) <= begin <= end < _time(binding["windowEnd"]):
            return begin, end
    except (ValueError, TypeError, AttributeError, OverflowError):
        pass
    raise ConfigurationError("PKI image observation falls outside its approved run window")


def unpack_observation(document, policy, digest, plan, binding):
    fields = {"schema", "run", "capture", "startedAt", "finishedAt", "observations"}
    if document["schema"] == REPLAYABLE_OBSERVATION:
        fields.add("replayInputs")
    if document.keys() != fields:
        raise ConfigurationError("Invalid run-bound PKI observation envelope")
    capture = document["capture"]
    if not isinstance(capture, dict) or capture != capture_policy(
        policy, digest, capture.get("apiOrigin"), capture.get("apiCaSha256"),
    ):
        raise ConfigurationError("PKI observation capture policy differs from its reviewed inputs")
    verify_capture_binding(capture, plan, binding)
    if document["run"] != binding:
        raise ConfigurationError("PKI observation differs from the approved run identity")
    observation_times(binding, document["startedAt"], document["finishedAt"])
    return document["observations"]
