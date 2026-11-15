"""Verify exact kubeadm packages against staged, signed repository metadata."""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import re
import stat
import subprocess
import tempfile
import zlib
from pathlib import Path
from xml.etree import ElementTree

from .errors import ConfigurationError

_SHA256 = re.compile(r"[a-f0-9]{64}")
_FINGERPRINT = re.compile(r"[A-F0-9]{40}|[A-F0-9]{64}")
_VERSION = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~_-]{0,79}")
_PACKAGE_NAMES = {"kubeadm", "kubelet", "kubectl", "cri-tools", "kubernetes-cni"}
_ARCHITECTURES = {
    "ubuntu-26.04": {"x86_64": "amd64", "aarch64": "arm64"},
    "rocky-10": {"x86_64": "x86_64", "aarch64": "aarch64"},
}
_REPOMD = {"repo": "http://linux.duke.edu/metadata/repo"}
_RPM = {"rpm": "http://linux.duke.edu/metadata/common"}
_INDEX_LIMIT = 16 * 1024 * 1024
_PAYLOAD_LIMIT = 512 * 1024 * 1024


def _fail(message: str) -> None:
    raise ConfigurationError(f"kubeadm packages: {message}")


def _inside(root: Path, name: str) -> Path:
    # Only paths in the native repository layout are accepted, even in signed metadata.
    if not re.fullmatch(r"[A-Za-z0-9_+~.-]+(?:/[A-Za-z0-9_+~.-]+)*", name) or any(
        part in {".", ".."} for part in name.split("/")
    ):
        _fail("unsafe path in repository metadata")
    path = root / name
    if path.resolve(strict=True) != path:
        _fail("repository bundle contains a symlink")
    return path


def _file(path: Path, limit: int):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        stream.close()
        _fail("bundle file is empty, oversized or not regular")
    return stream, info.st_size


def _read(path: Path, limit: int) -> bytes:
    stream, size = _file(path, limit)
    with stream:
        content = stream.read(limit + 1)
    if len(content) != size:
        _fail("bundle file changed while being read")
    return content


def _signed_metadata(
    root: Path, keyring: Path, fingerprint: str, metadata_sha256: str, *, rpm: bool
) -> bytes:
    filename = "repodata/repomd.xml" if rpm else "InRelease"
    raw = _read(_inside(root, filename), _INDEX_LIMIT)
    if hashlib.sha256(raw).hexdigest() != metadata_sha256:
        _fail("signed repository metadata does not match the approved SHA-256")
    key = _read(keyring, 1024 * 1024)
    with tempfile.TemporaryDirectory(prefix="certweaver-kubeadm-keyring-") as temporary:
        directory = Path(temporary)
        ring = directory / "approved.gpg"
        signed = directory / "metadata"
        plaintext = directory / "release"
        ring.write_bytes(key)
        signed.write_bytes(raw)
        argv = [
            "gpgv",
            "--homedir",
            temporary,
            "--keyring",
            str(ring),
            "--weak-digest",
            "SHA1",
            "--status-fd",
            "1",
        ]
        if rpm:
            signature = directory / "metadata.asc"
            signature.write_bytes(_read(_inside(root, filename + ".asc"), 1024 * 1024))
            argv.extend([str(signature), str(signed)])
        else:
            argv.extend(["--output", str(plaintext), str(signed)])
        result = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=20,
            env={"PATH": os.defpath, "LC_ALL": "C"},
        )
        statuses = [line.split() for line in result.stdout.decode("ascii", "replace").splitlines()]
        signatures = [line for line in statuses if line[:2] == ["[GNUPG:]", "VALIDSIG"]]
        rejected = {
            "BADSIG",
            "ERRSIG",
            "EXPKEYSIG",
            "EXPSIG",
            "KEYEXPIRED",
            "REVKEYSIG",
        }
        if (
            result.returncode
            or len(signatures) != 1
            or len(signatures[0]) not in (11, 12)
            or signatures[0][11 if len(signatures[0]) == 12 else 2] != fingerprint
            or signatures[0][9] not in {"8", "9", "10", "11"}
            or any(
                len(line) >= 2 and line[0] == "[GNUPG:]" and line[1] in rejected
                for line in statuses
            )
        ):
            _fail("repository signature did not match the approved OpenPGP signer")
        return raw if rpm else _read(plaintext, _INDEX_LIMIT)


def _unpack_index(root: Path, name: str, digest: str, size: str) -> str:
    if not _SHA256.fullmatch(digest) or not re.fullmatch(r"[0-9]{1,9}", size):
        _fail("repository index has invalid checksum or size")
    raw = _read(_inside(root, name), _INDEX_LIMIT)
    if len(raw) != int(size) or hashlib.sha256(raw).hexdigest() != digest:
        _fail("repository index differs from signed metadata")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        decoded = stream.read(_INDEX_LIMIT + 1)
    if len(decoded) > _INDEX_LIMIT:
        _fail("expanded repository index exceeds size limit")
    return decoded.decode("utf-8")


def _deb_fields(record: str) -> dict[str, str]:
    fields = {}
    for line in record.splitlines():
        if line and not line[0].isspace():
            name, delimiter, value = line.partition(":")
            if not delimiter or name in fields:
                _fail("invalid or duplicate Debian metadata field")
            fields[name] = value.strip()
    return fields


def _deb_packages(root: Path, release: bytes, arch: str):
    text = release.decode("utf-8")
    blocks = re.findall(r"(?m)^SHA256:[ \t]*\n((?:[ \t]+[^\n]+\n)+)", text)
    if len(blocks) != 1:
        _fail("Debian Release needs one SHA256 section")
    indices = [
        line.split()
        for line in blocks[0].splitlines()
        if len(line.split()) == 3 and line.split()[2] == "Packages.gz"
    ]
    if len(indices) != 1:
        _fail("Debian Release needs one Packages.gz SHA256 entry")
    digest, size, filename = indices[0]
    index = _unpack_index(root, filename, digest, size)
    for record in index.split("\n\n"):
        fields = _deb_fields(record)
        if fields.get("Package") in _PACKAGE_NAMES and fields.get("Architecture") == arch:
            yield (
                fields["Package"],
                fields["Version"],
                fields["Filename"],
                fields["SHA256"],
                (fields["Size"]),
            )


def _xml(data: str):
    if "<!DOCTYPE" in data or "<!ENTITY" in data or "\0" in data:
        _fail("XML declarations for document types and entities are forbidden")
    return ElementTree.fromstring(data)


def _rpm_packages(root: Path, metadata: bytes, arch: str):
    repomd = _xml(metadata.decode("utf-8"))
    primary = repomd.findall("repo:data[@type='primary']", _REPOMD)
    if len(primary) != 1:
        _fail("RPM repository needs one primary package index")
    location = primary[0].find("repo:location", _REPOMD)
    checksum = primary[0].find("repo:checksum", _REPOMD)
    size = primary[0].findtext("repo:size", "", _REPOMD)
    if (
        location is None
        or checksum is None
        or checksum.get("type") != "sha256"
        or not re.fullmatch(r"repodata/[0-9a-f]+-primary\.xml\.gz", location.get("href", ""))
    ):
        _fail("RPM primary package index identity is invalid")
    index = _xml(_unpack_index(root, location.attrib["href"], checksum.text or "", size))
    for entry in index.findall("rpm:package[@type='rpm']", _RPM):
        name = entry.findtext("rpm:name", "", _RPM)
        if name not in _PACKAGE_NAMES or entry.findtext("rpm:arch", "", _RPM) != arch:
            continue
        version = entry.find("rpm:version", _RPM)
        checksum = entry.find("rpm:checksum", _RPM)
        location = entry.find("rpm:location", _RPM)
        size = entry.find("rpm:size", _RPM)
        if version is None or checksum is None or location is None or size is None:
            _fail("RPM package metadata is incomplete")
        epoch = version.attrib["epoch"]
        release = f"{version.attrib['ver']}-{version.attrib['rel']}"
        if epoch != "0":
            release = f"{epoch}:{release}"
        if checksum.get("type") != "sha256":
            _fail("RPM package must use SHA256")
        yield (
            name,
            release,
            location.attrib["href"],
            checksum.text or "",
            size.attrib["package"],
        )


def verify_packages(
    directory: Path,
    *,
    os_name: str,
    architecture: str,
    kubernetes_version: str,
    versions: dict[str, str],
    keyring: Path,
    signing_fingerprint: str,
    metadata_sha256: str,
) -> dict:
    """Verify signed metadata and bytes for all five required upstream packages."""
    if os.name != "posix":
        _fail("signed package verification requires a POSIX controller with gpgv")
    if os_name not in _ARCHITECTURES or architecture not in _ARCHITECTURES[os_name]:
        _fail("unsupported OS or architecture")
    if (
        not isinstance(metadata_sha256, str)
        or not _SHA256.fullmatch(metadata_sha256)
        or not isinstance(signing_fingerprint, str)
        or not _FINGERPRINT.fullmatch(signing_fingerprint)
    ):
        _fail("an approved metadata SHA-256 and full uppercase signing fingerprint are required")
    if not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", kubernetes_version):
        _fail("an exact Kubernetes version such as v1.36.5 is required")
    if (
        not isinstance(versions, dict)
        or set(versions) != _PACKAGE_NAMES
        or any(
            not isinstance(value, str) or not _VERSION.fullmatch(value)
            for value in versions.values()
        )
    ):
        _fail("supply exact versions for kubeadm, kubelet, kubectl, cri-tools and kubernetes-cni")
    if any(
        versions[name].split(":")[-1].rsplit("-", 1)[0] != kubernetes_version.removeprefix("v")
        for name in ("kubeadm", "kubelet", "kubectl")
    ):
        _fail("Kubernetes package versions must match the approved Kubernetes release")
    arch = _ARCHITECTURES[os_name][architecture]
    rpm = os_name == "rocky-10"
    try:
        root = directory.resolve(strict=True)
        signed = _signed_metadata(root, keyring, signing_fingerprint, metadata_sha256, rpm=rpm)
        records = _rpm_packages(root, signed, arch) if rpm else _deb_packages(root, signed, arch)
        selected = {}
        for name, version, path, digest, size in records:
            if versions[name] != version:
                continue
            extension = "rpm" if rpm else "deb"
            if (
                name in selected
                or not path.startswith(f"{arch}/{name}")
                or path.count("/") != 1
                or not path.endswith(f".{extension}")
                or not _SHA256.fullmatch(digest)
                or not re.fullmatch(r"[0-9]{1,9}", size)
            ):
                _fail("ambiguous package record or invalid package identity")
            selected[name] = {
                "version": version,
                "path": path,
                "sha256": digest,
                "size": int(size),
            }
        if set(selected) != _PACKAGE_NAMES:
            _fail("signed metadata is missing an exact requested package")
        for package in selected.values():
            stream, size = _file(_inside(root, package["path"]), _PAYLOAD_LIMIT)
            with stream:
                if size != package["size"] or (
                    hashlib.file_digest(stream, "sha256").hexdigest() != package["sha256"]
                ):
                    _fail("package payload differs from its signed version, size or SHA-256")
                if os.fstat(stream.fileno()).st_size != size:
                    _fail("package payload changed while being read")
    except (
        OSError,
        EOFError,
        ValueError,
        KeyError,
        ElementTree.ParseError,
        subprocess.TimeoutExpired,
        zlib.error,
    ) as exc:
        _fail(f"cannot verify the supplied repository bundle ({type(exc).__name__})")
    return {
        "status": "KUBEADM_PACKAGE_BYTES_VERIFIED",
        "os": os_name,
        "architecture": architecture,
        "packageArchitecture": arch,
        "kubernetesVersion": kubernetes_version,
        "metadataSHA256": metadata_sha256,
        "signingFingerprint": signing_fingerprint,
        "packages": selected,
    }


def prepare_package_inputs(settings, os_name, architecture, version):
    """Bind the approved controller bundle to the architecture observed by Ansible."""
    if not isinstance(settings, dict) or set(settings) != {
        "directory",
        "keyring",
        "signingFingerprint",
        "metadataSHA256",
        "versions",
        "binarySHA256",
    }:
        _fail("host package preparation requires all reviewed package and binary inputs")
    if any(
        not isinstance(settings[key], str) or not Path(settings[key]).is_absolute()
        for key in ("directory", "keyring")
    ):
        _fail("controller repository directory and keyring paths must be absolute")
    binaries = settings["binarySHA256"]
    if (
        not isinstance(binaries, dict)
        or set(binaries) != {"kubeadm", "kubelet", "kubectl", "crictl"}
        or any(
            not isinstance(value, str) or not _SHA256.fullmatch(value)
            for value in binaries.values()
        )
    ):
        _fail("four independently approved installed executable SHA-256 digests are required")
    return {
        **verify_packages(
            Path(settings["directory"]),
            os_name=os_name,
            architecture=architecture,
            kubernetes_version=version,
            versions=settings["versions"],
            keyring=Path(settings["keyring"]),
            signing_fingerprint=settings["signingFingerprint"],
            metadata_sha256=settings["metadataSHA256"],
        ),
        "binarySHA256": binaries,
    }
