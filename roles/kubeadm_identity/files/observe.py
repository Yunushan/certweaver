#!/usr/bin/env python3
"""Form an unapproved candidate identity from a CA and initial etcd membership."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import ssl
import stat
import subprocess
import sys
from urllib.parse import urlsplit


class IdentityError(Exception):
    pass


def openssl(executable, digest, args, input_bytes):
    if not isinstance(executable, str) or not os.path.isabs(executable):
        raise IdentityError("OpenSSL path must be absolute")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise IdentityError("Invalid OpenSSL SHA-256")
    try:
        fd = os.open(executable, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            details = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(details.st_mode)
                or details.st_uid != os.geteuid()
                or details.st_mode & 0o022
                or not details.st_mode & 0o100
                or details.st_nlink != 1
                or hashlib.file_digest(stream, "sha256").hexdigest() != digest
            ):
                raise IdentityError("OpenSSL identity or permissions are invalid")
            result = subprocess.run(
                [f"/proc/self/fd/{stream.fileno()}", *args],
                pass_fds=(stream.fileno(),),
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=20,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IdentityError("Could not safely execute OpenSSL") from exc
    if result.returncode or not result.stdout or len(result.stdout) > 65536:
        raise IdentityError("OpenSSL rejected the CA certificate or public key")
    return result.stdout


def observe(data):
    try:
        name = data["bootstrapNode"]
        address = data["bootstrapAddress"]
        endpoint = data["apiEndpoint"]
        members = data["membership"]["members"]
        header = data["membership"]["header"]
        cluster_id = header["cluster_id"]
        binary = data["openssl"]
        digest = data["opensslSHA256"]
        pem = base64.b64decode(data["caPEMBase64"], validate=True)
        parsed = urlsplit(endpoint)
        ip = ipaddress.ip_address(address)
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]|[a-z0-9]", name)
            or ".." in name
            or ip.version != 4
            or ip.is_loopback
            or ip.is_multicast
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_reserved
            or parsed.scheme != "https"
            or not parsed.hostname
            or not parsed.port
            or parsed.username
            or parsed.password
            or parsed.path
            or parsed.query
            or parsed.fragment
            or type(cluster_id) is not int
            or cluster_id <= 0
            or not isinstance(members, list)
            or len(members) != 1
        ):
            raise IdentityError("Initial identity inputs do not match the bootstrap profile")
        member = members[0]
        member_id = member["ID"]
        etcd_endpoint = f"https://{ip}:2379"
        if (
            not isinstance(member, dict)
            or type(member_id) is not int
            or member_id <= 0
            or type(header.get("member_id")) is not int
            or header.get("member_id") != member_id
            or member.get("name") != name
            or member.get("isLearner", False) is not False
            or member.get("clientURLs") != [etcd_endpoint]
        ):
            raise IdentityError("Initial etcd membership does not match the bootstrap node")
        text = pem.decode("ascii").strip()
        if not re.fullmatch(
            r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", text
        ):
            raise IdentityError("CA must contain exactly one PEM certificate")
        der = ssl.PEM_cert_to_DER_cert(text)
        public_pem = openssl(binary, digest, ["x509", "-pubkey", "-noout"], pem)
        public_der = openssl(binary, digest, ["pkey", "-pubin", "-outform", "DER"], public_pem)
    except (KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise IdentityError("Invalid CA or initial membership input") from exc
    return {
        "schema": "certweaver.kubeadm-identity-candidate.v1",
        "status": "OBSERVED_NOT_APPROVED",
        "bootstrapNode": name,
        "bootstrapAddress": str(ip),
        "apiEndpoint": endpoint,
        "caCertificateSHA256": hashlib.sha256(der).hexdigest(),
        "caSPKIPin": "sha256:" + hashlib.sha256(public_der).hexdigest(),
        "etcdClusterID": cluster_id,
        "etcdMemberID": member_id,
        "etcdEndpoint": etcd_endpoint,
    }


def main():
    try:
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise IdentityError("Identity input exceeds size limit")
        result = observe(json.loads(raw))
    except (IdentityError, ValueError, TypeError) as exc:
        print(f"identity observation: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
