"""Check the staged Step CA image selection against known affected image bytes."""

from __future__ import annotations

from .errors import ConfigurationError
from .oci_image import (
    INDEX_TYPES,
    MANIFEST_TYPES,
    read_blob,
    read_descriptor,
    read_platform_config,
    valid_digest,
)

_ARCHITECTURES = {"amd64", "arm64"}
# Reviewed Step CA 0.30.2 image index and Linux platform manifests.
_AFFECTED_DIGESTS = {
    "sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270",
    "sha256:e9e8fa3262bf37b130962ffddbf6a64ac188f0bbb80959cf3ddc04c6bf294c3d",
    "sha256:cd40a75c146503873298645201c675a4fc24c28e1265042073b6834df1cd5b07",
}
# Layers that copy /usr/local/bin/step-ca into the reviewed amd64 and arm64 images.
_AFFECTED_LAYER_DIGESTS = {
    "sha256:f19dea81e0af6255cb52700a24ca2dec7ff42c12c20486f1bd6e7fac5c735db3",
    "sha256:8563db724bb04f28f78b8d194f3c22c65da45b72eafa4109211cbe4825f49e19",
}
_AFFECTED_DIFF_IDS = {
    "sha256:d9da11ad4fe99e26a717837fe8b5c4c1e173c585a328f20a9601170f66c80e98",
    "sha256:1c5d709e105d3345ecd4fd9d73923dd57ccabb3febda3d090805ca2f5ef6ad19",
}


def _require_allowed(affected):
    if affected:
        raise ConfigurationError(
            "The selected Step CA image contains known Step CA 0.30.2 bytes affected by "
            "CVE-2026-116587. Supply a remediated image digest for staging qualification."
        )


def _platform_record(directory, digest, manifest, arch=None):
    config = read_platform_config(directory, manifest, arch=arch)
    arch = config["architecture"]
    if arch not in _ARCHITECTURES:
        raise ConfigurationError("Step CA metadata has an unsupported Linux architecture")
    _require_allowed(
        not _AFFECTED_LAYER_DIGESTS.isdisjoint(layer["digest"] for layer in manifest["layers"])
        or not _AFFECTED_DIFF_IDS.isdisjoint(config["rootfs"]["diff_ids"])
    )
    return arch, {"manifest": digest, "config": manifest["config"]["digest"]}


def verify_step_ca_image(pin, directory, *, required):
    """Verify available platform metadata from the configured immutable image pin."""
    _require_allowed(pin in _AFFECTED_DIGESTS)
    if directory is None:
        if required:
            raise ConfigurationError(
                "Supply the pinned Step CA OCI index or manifest and platform metadata "
                "with --step-ca-oci-blobs."
            )
        return None
    try:
        root = read_blob(directory, pin)
        if root["schemaVersion"] == 2 and root["mediaType"] in MANIFEST_TYPES:
            arch, record = _platform_record(directory, pin, root)
            return {"imageDigest": pin, "platforms": {arch: record}}
        if root["schemaVersion"] != 2 or root["mediaType"] not in INDEX_TYPES:
            raise ConfigurationError("Expected a Step CA OCI index or image manifest")
        if not isinstance(root["manifests"], list):
            raise ConfigurationError("Malformed Step CA OCI index")

        platforms = {}
        for entry in root["manifests"]:
            if (
                entry["mediaType"] not in MANIFEST_TYPES or not valid_digest(entry["digest"])
                or not all(isinstance(entry["platform"][key], str) and entry["platform"][key]
                           for key in ("os", "architecture"))
            ):
                raise ConfigurationError("Invalid Step CA OCI platform descriptor")
            digest = entry["digest"]
            _require_allowed(digest in _AFFECTED_DIGESTS)
            arch = entry["platform"]["architecture"]
            if entry["platform"]["os"] != "linux" or arch not in _ARCHITECTURES:
                continue
            if arch in platforms:
                raise ConfigurationError("Step CA OCI index has ambiguous Linux platform manifests")
            manifest = read_descriptor(directory, entry, MANIFEST_TYPES)
            _, platforms[arch] = _platform_record(directory, digest, manifest, arch)
        if not platforms:
            raise ConfigurationError("Step CA OCI index has no supported Linux platform manifests")
    except (AttributeError, KeyError, TypeError):
        raise ConfigurationError("Malformed Step CA OCI metadata") from None
    return {"imageDigest": pin, "platforms": platforms}
