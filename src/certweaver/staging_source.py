"""Derive staging source fingerprints from an exact, local Git commit."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple

from .enterprise import canonical_digest
from .errors import ConfigurationError
from .release_originals import RUNTIME_LOCK_PATH

SOURCE_GROUPS = {
    "deploymentResourcesSha256": (
        "ansible.cfg", "collections", "config", "docker", "kubernetes",
        "playbooks", "roles", "src/certweaver",
    ),
    "pipelineDefinitionSha256": (".github/workflows", ".gitlab-ci.yml", "ci", "scripts"),
    "packagingDefinitionSha256": (
        ".gitattributes", "MANIFEST.in", "certweaver-resources.txt", "pyproject.toml", "setup.py",
        "ci/python-build.in", "ci/python-build.lock", "ci/python-locks.json",
        RUNTIME_LOCK_PATH, "scripts/build-package.py",
        "scripts/check-package-reproducibility.py", "scripts/install-python-deps.py",
        "scripts/check-wheel.py",
    ),
}
_COMMIT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MAX_TREE_BYTES = 128 * 1024 * 1024


class _TreeMember(NamedTuple):
    path: str
    mode: bytes
    oid: bytes
    size: int

    def batch_header(self):
        return self.oid + f" blob {self.size}\n".encode("ascii")


def source_fingerprints(
    checkout: Path, commit: str, *, requested_blobs: dict[str, bytes] | None = None,
    deployment_root: Path | None = None,
) -> dict:
    """Read committed blob bytes and modes, independent of checkout filters and edits."""
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        raise ConfigurationError("Staging source verification requires a full Git commit ID")

    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
        GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
    )

    def git(*args, request=None, output=subprocess.PIPE):
        return subprocess.run(
            ["git", "--no-replace-objects", *args], cwd=checkout, env=env,
            check=True, input=request, stdout=output, stderr=subprocess.PIPE, timeout=30,
        ).stdout

    selectors = sorted({selector for group in SOURCE_GROUPS.values() for selector in group})
    try:
        if git("cat-file", "-t", commit).strip() != b"commit":
            raise ValueError("Expected a commit object")
        listing = git("ls-tree", "-rz", "--full-tree", "--long", commit, "--", *selectors)
        entries = _tree_members(listing)
        requests = b"".join(member.oid + b"\n" for member in entries)
        with tempfile.TemporaryFile() as batch:
            git("cat-file", "--batch", request=requests, output=batch)
            manifest = _manifest(entries, batch, requested_blobs, deployment_root)
        groups = {}
        for name, paths in SOURCE_GROUPS.items():
            missing = set(paths)
            members = []
            for item in manifest:
                selected = {path for path in paths if _in_scope(item["path"], path)}
                if selected:
                    members.append(item)
                    missing.difference_update(selected)
            if missing:
                raise ValueError("Missing required staging source paths")
            groups[name] = {
                "sha256": canonical_digest(members), "selectors": list(paths), "files": members,
            }
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ConfigurationError(
            "Cannot verify committed staging source in the local checkout"
        ) from None

    return {
        "schema": "certweaver.staging-source.v1",
        "sourceCommit": commit,
        "manifests": groups,
    }


def compare_subject_source(
    checkout: Path, subject: dict, *, requested_blobs: dict[str, bytes] | None = None,
    deployment_root: Path | None = None,
) -> tuple[dict[str, str], tuple[str, ...]]:
    """Recompute the committed source digests and identify every mismatched subject field."""
    manifest = source_fingerprints(
        checkout, subject["gitCommit"], requested_blobs=requested_blobs,
        deployment_root=deployment_root,
    )["manifests"]
    observed = {key: record["sha256"] for key, record in manifest.items()}
    return observed, tuple(key for key, digest in observed.items() if subject[key] != digest)


def _in_scope(name, selector):
    return name == selector or name.startswith(selector + "/")


def _tree_members(raw):
    if len(raw) > _MAX_MEMBER_BYTES or not raw.endswith(b"\0"):
        raise ValueError("Missing or oversized Git tree listing")
    entries = raw[:-1].split(b"\0")
    if len(entries) > 20000:
        raise ValueError("Too many staging source entries")
    seen = set()
    members = []
    total = 0
    for entry in entries:
        header, name_bytes = entry.split(b"\t", 1)
        mode, kind, identity_bytes, length = header.split()
        identity, name = identity_bytes.decode("ascii"), name_bytes.decode("utf-8")
        if (
            mode not in {b"100644", b"100755"} or kind != b"blob"
            or not _COMMIT.fullmatch(identity) or not length.isdigit()
            or not name or any(part in {"", ".", ".."} for part in name.split("/"))
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or "\\" in name or name in seen
        ):
            raise ValueError("Unsafe or unsupported staging source member")
        size = int(length)
        total += size
        if size > _MAX_MEMBER_BYTES or total > _MAX_TREE_BYTES:
            raise ValueError("Staging source bytes exceed limits")
        seen.add(name)
        members.append(_TreeMember(name, mode, identity_bytes, size))
    return members


def _manifest(entries, batch, requested_blobs, deployment_root):
    expected_bytes = sum(len(member.batch_header()) + member.size + 1 for member in entries)
    if batch.seek(0, os.SEEK_END) != expected_bytes:
        raise ValueError("Git blob batch size differs from the committed tree")
    batch.seek(0)
    members = []
    for member in entries:
        name, mode, oid, size = member
        header = member.batch_header()
        if batch.readline(len(header)) != header:
            raise ValueError("Git blob batch header differs from the committed tree")
        payload = batch.read(size)
        algorithm = "sha1" if len(oid) == 40 else "sha256"
        blob_hash = hashlib.new(algorithm, f"blob {size}\0".encode("ascii"))
        blob_hash.update(payload)
        if len(payload) != size or batch.read(1) != b"\n" or blob_hash.hexdigest().encode() != oid:
            raise ValueError("Git blob identity mismatch")
        if requested_blobs is not None and name in requested_blobs:
            requested_blobs[name] = payload
        if deployment_root is not None and any(
            _in_scope(name, path) for path in SOURCE_GROUPS["deploymentResourcesSha256"]
        ):
            if any(_in_scope(name, directory) for directory in (
                "playbooks/group_vars", "playbooks/host_vars",
            )):
                raise ValueError("Committed playbook variable overlays cannot be staged")
            path = deployment_root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(payload)
            path.chmod(0o700 if mode == b"100755" else 0o600)
        members.append({
            "path": name, "mode": mode.decode("ascii"),
            "sha256": hashlib.sha256(payload).hexdigest(),
        })
    return sorted(members, key=lambda item: item["path"])
