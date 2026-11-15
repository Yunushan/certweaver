"""Read digest-pinned OCI image metadata from a local content store."""

from __future__ import annotations

import hashlib
import json
import re

from .enterprise import _reject_constant, _unique_object
from .errors import ConfigurationError
from .recovery import _open_regular

DIGEST = re.compile("sha256:[a-f0-9]{64}")
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
_CONFIG_TYPES = {
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
}
_LIMIT = 1024 * 1024


def _require(condition, message):
    if not condition:
        raise ConfigurationError(message)


def valid_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def read_blob(directory, digest, *, size=None):
    _require(valid_digest(digest), "invalid OCI descriptor digest")
    try:
        with _open_regular(directory / digest.split(":")[1]) as stream:
            raw = stream.read(_LIMIT + 1)
    except OSError:
        raise ConfigurationError("cannot read OCI blob") from None
    _require(0 < len(raw) <= _LIMIT, "OCI blob is empty or too large")
    _require(f"sha256:{hashlib.sha256(raw).hexdigest()}" == digest
             and (size is None or len(raw) == size), "OCI blob digest or size mismatch")
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ConfigurationError("cannot read OCI blob") from None
    _require(isinstance(value, dict), "expected an OCI metadata object")
    return value


def read_descriptor(directory, entry, media_types):
    _require(entry["mediaType"] in media_types and type(entry["size"]) is int
             and 0 < entry["size"] <= _LIMIT, "unexpected OCI descriptor type or size")
    return read_blob(directory, entry["digest"], size=entry["size"])


def read_platform_config(directory, manifest, *, arch=None, config_digest=None):
    _require(manifest["schemaVersion"] == 2 and manifest["mediaType"] in MANIFEST_TYPES,
             "unexpected OCI image manifest")
    entry = manifest["config"]
    if config_digest is not None:
        _require(entry["digest"] == config_digest, "OCI config differs from policy")
    config = read_descriptor(directory, entry, _CONFIG_TYPES)
    _require(config["os"] == "linux" and (arch is None or config["architecture"] == arch),
             "OCI image configuration platform mismatch")
    layers, rootfs = manifest["layers"], config["rootfs"]
    _require(
        isinstance(layers, list) and rootfs["type"] == "layers"
        and isinstance(rootfs["diff_ids"], list) and len(rootfs["diff_ids"]) == len(layers)
        and all(valid_digest(digest) for digest in rootfs["diff_ids"])
        and all(valid_digest(layer["digest"]) for layer in layers),
        "invalid OCI image filesystem descriptors",
    )
    return config
