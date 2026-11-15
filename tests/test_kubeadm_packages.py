"""Exercise the offline package CLI against real signatures and synthetic archives."""

import gzip
import hashlib
import json
import os
import shutil
import subprocess

import pytest

from certweaver.cli import build_parser
from certweaver.errors import ConfigurationError

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not shutil.which("gpg") or not shutil.which("gpgv"),
    reason="POSIX and the GnuPG suite are required",
)
NAMES = ("kubeadm", "kubelet", "kubectl", "cri-tools", "kubernetes-cni")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(scope="module")
def signer(tmp_path_factory):
    root = tmp_path_factory.mktemp("repository-signing")
    home = root / "gnupg"
    home.mkdir(mode=0o700)
    base = ["gpg", "--homedir", str(home), "--batch"]
    subprocess.run(
        [
            *base,
            "--passphrase",
            "",
            "--quick-generate-key",
            "CertWeaver test repository",
            "ed25519",
            "sign",
            "1d",
        ],
        check=True,
        capture_output=True,
        timeout=20,
    )
    info = subprocess.check_output([*base, "--with-colons", "--list-keys"], text=True)
    fingerprint = next(
        line.split(":")[9] for line in info.splitlines() if line.startswith("fpr:")
    )
    keyring = root / "test.gpg"
    # The isolated home contains exactly one test key.
    with keyring.open("wb") as output:
        subprocess.run([*base, "--export"], stdout=output, check=True, timeout=20)
    return base, keyring, fingerprint


@pytest.mark.parametrize(
    ("os_name", "architecture", "arch", "problem"),
    [
        ("ubuntu-26.04", "x86_64", "amd64", None),
        ("ubuntu-26.04", "aarch64", "arm64", None),
        ("rocky-10", "x86_64", "x86_64", None),
        ("rocky-10", "aarch64", "aarch64", None),
        ("ubuntu-26.04", "x86_64", "amd64", "payload"),
        ("ubuntu-26.04", "x86_64", "amd64", "symlink"),
        ("ubuntu-26.04", "aarch64", "arm64", "version"),
        ("rocky-10", "x86_64", "x86_64", "fingerprint"),
        ("rocky-10", "aarch64", "aarch64", "metadata-pin"),
        ("rocky-10", "x86_64", "x86_64", "signature"),
        ("rocky-10", "x86_64", "x86_64", "index"),
    ],
)
def test_offline_approval_chain(tmp_path, signer, capsys, os_name, architecture, arch, problem):
    base, keyring, fingerprint = signer
    rpm = os_name == "rocky-10"
    (tmp_path / arch).mkdir()
    metadata_dir = tmp_path / "repodata" if rpm else tmp_path
    if rpm:
        metadata_dir.mkdir()
    version = "1.36.5-1.1"
    packages = []
    for name in NAMES:
        path = f"{arch}/{name}.{arch}.{'rpm' if rpm else 'deb'}"
        payload = f"synthetic archive for {name}".encode()
        (tmp_path / path).write_bytes(payload)
        package_hash = sha256(payload)
        if rpm:
            packages.append(
                f'<package type="rpm"><name>{name}</name><arch>{arch}</arch>'
                f'<version epoch="0" ver="1.36.5" rel="1.1"/>'
                f'<checksum type="sha256">{package_hash}</checksum>'
                f'<location href="{path}"/><size package="{len(payload)}"/></package>'
            )
        else:
            packages.append(
                f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
                f"Filename: {path}\nSHA256: {package_hash}\nSize: {len(payload)}\n"
            )
    if rpm:
        index = gzip.compress(
            (
                '<metadata xmlns="http://linux.duke.edu/metadata/common">'
                + "".join(packages)
                + "</metadata>"
            ).encode()
        )
        filename = f"repodata/{sha256(index)}-primary.xml.gz"
        signed = metadata_dir / "repomd.xml"
        signed.write_text(
            '<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary">'
            f'<checksum type="sha256">{sha256(index)}</checksum>'
            f'<location href="{filename}"/><size>{len(index)}</size></data></repomd>'
        )
        subprocess.run(
            [*base, "--armor", "--detach-sign", str(signed)],
            capture_output=True,
            check=True,
        )
    else:
        index = gzip.compress("\n".join(packages).encode())
        filename = "Packages.gz"
        release = tmp_path / "Release"
        release.write_text(
            f"Origin: Synthetic\nSHA256:\n {sha256(index)} {len(index)} {filename}\n"
        )
        signed = tmp_path / "InRelease"
        subprocess.run(
            [*base, "--output", str(signed), "--clearsign", str(release)],
            capture_output=True,
            check=True,
        )
    (tmp_path / filename).write_bytes(index)
    checksum = sha256(signed.read_bytes())
    if problem in {"payload", "symlink"}:
        package = next((tmp_path / arch).glob("kubeadm.*"))
        if problem == "payload":
            package.write_bytes(b"invalid archive")
        else:
            target = package.with_suffix(".other")
            package.rename(target)
            package.symlink_to(target)
    if problem == "index":
        (tmp_path / filename).write_bytes(index + b"extra")
    if problem == "signature":
        signed.with_suffix(".xml.asc").write_bytes(b"invalid signature")
    args = [
        "kubeadm-verify-packages",
        str(tmp_path),
        "--os",
        os_name,
        "--architecture",
        architecture,
        "--kubernetes-version",
        "v1.36.5",
        "--keyring",
        str(keyring),
        "--signing-fingerprint",
        "0" * 40 if problem == "fingerprint" else fingerprint,
        "--metadata-sha256",
        "0" * 64 if problem == "metadata-pin" else checksum,
    ]
    for name in NAMES:
        pin = "1.37.0-1.1" if problem == "version" and name == "kubelet" else version
        args.extend(["--package", f"{name}={pin}"])
    command = build_parser().parse_args(args)
    if problem:
        expected = {
            "payload": "payload differs",
            "symlink": "contains a symlink",
            "version": "match the approved Kubernetes release",
            "fingerprint": "signature did not match",
            "metadata-pin": "metadata does not match",
            "signature": "signature did not match",
            "index": "index differs",
        }
        with pytest.raises(ConfigurationError) as caught:
            command.func(command)
        assert expected[problem] in str(caught.value)
        assert not capsys.readouterr().out
    else:
        assert command.func(command) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["architecture"] == architecture
        assert set(report["packages"]) == set(NAMES)
        assert report["status"] == "KUBEADM_PACKAGE_BYTES_VERIFIED"
