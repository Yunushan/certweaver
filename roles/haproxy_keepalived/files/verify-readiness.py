"""Verify the pinned HAProxy readiness inputs without changing system state."""

import hashlib
import http.client
import ipaddress
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path("/etc/haproxy/certweaver-readiness")
CONFIG = Path("/etc/haproxy/haproxy.cfg")
LIMIT = 65536
PIN = re.compile(r"[a-f0-9]{64}")
CERT = rb"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n"
KEY = (
    rb"-----BEGIN (?P<key_type>PRIVATE KEY|EC PRIVATE KEY|RSA PRIVATE KEY)-----\n"
    rb"[A-Za-z0-9+/=\n]+-----END (?P=key_type)-----\n"
)


def read_private(path, *, modes, limit):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in modes or not 0 < info.st_size <= limit
        ):
            raise ValueError("Readiness inputs require private root-owned regular files")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if len(data) != info.st_size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    ):
        raise ValueError("Readiness file changed while being read")
    return data


def read(root, digest, suffix):
    if not PIN.fullmatch(digest):
        raise ValueError("Invalid readiness file fingerprint")
    data = read_private(root / (digest + suffix), modes={0o600}, limit=LIMIT)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Readiness file fingerprint differs from the reviewed bytes")
    return data


def verify_rendered_configuration(expected):
    if not PIN.fullmatch(expected):
        raise ValueError("Expected the controller-rendered HAProxy SHA-256")
    config = read_private(CONFIG, modes={0o640}, limit=131072)
    if hashlib.sha256(config).hexdigest() != expected:
        raise ValueError("Installed HAProxy configuration differs from the controller render")


def applied_configuration(expected):
    verify_rendered_configuration(expected)
    marker = read_private(ROOT / "applied", modes={0o600}, limit=64)
    if marker != expected.encode("ascii"):
        raise ValueError("HAProxy requires a verified reload for the controller-rendered SHA-256")
    return expected


def openssl(*argv):
    process = subprocess.run(
        ["/usr/bin/openssl", *argv], stdin=subprocess.DEVNULL, capture_output=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=3, check=False,
    )
    if process.returncode:
        raise ValueError("OpenSSL rejected a readiness certificate or private key")
    return process.stdout


def verify(root, hostname, server_ca_pin, client_ca_pin, client_pin):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,45}", hostname):
        raise ValueError("Invalid readiness identity")
    for directory in (root, root.parent):
        details = directory.lstat()
        if (
            not stat.S_ISDIR(details.st_mode) or details.st_uid != 0
            or details.st_mode & 0o022
        ):
            raise ValueError("Unsafe ownership or permissions on readiness input directories")
    if stat.S_IMODE(root.stat().st_mode) != 0o700:
        raise ValueError("The readiness input directory must have mode 0700")
    server_ca = read(root, server_ca_pin, ".ca.pem")
    client_ca = read(root, client_ca_pin, ".ca.pem")
    client = read(root, client_pin, ".client.pem")
    if not all(re.fullmatch(b"(?:" + CERT + b")+", ca) for ca in (server_ca, client_ca)):
        raise ValueError("Readiness CA files must contain only PEM certificates")
    match = re.fullmatch(b"(" + CERT + b")(" + KEY + b")", client)
    if not match:
        raise ValueError("Readiness client PEM requires one leaf certificate and its private key")
    with tempfile.TemporaryDirectory(prefix="certweaver-readiness-") as scratch:
        area = Path(scratch)
        server, ca, cert, key = (area / name for name in ("server", "ca", "cert", "key"))
        for path, data in ((server, server_ca), (ca, client_ca),
                           (cert, match.group(1)), (key, match.group(2))):
            path.touch(mode=0o600, exist_ok=False)
            path.write_bytes(data)
        # Openssl must parse the serving CA bundle before any proxy changes.
        openssl("crl2pkcs7", "-nocrl", "-certfile", server)
        openssl("verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
                "-CAfile", ca, "-purpose", "sslclient", cert)
        openssl("x509", "-in", cert, "-noout", "-checkend", "3600")
        validity = openssl("x509", "-in", cert, "-noout", "-startdate", "-enddate")
        start, end = (
            datetime.strptime(line.split("=", 1)[1], "%b %d %H:%M:%S %Y %Z")
            for line in validity.decode("ascii").splitlines()
        )
        if end - start > timedelta(days=30):
            raise ValueError("Readiness leaf certificate lifetime exceeds 30 days")
        subject = openssl("x509", "-in", cert, "-noout", "-subject", "-nameopt", "RFC2253")
        if subject.strip() != f"subject=CN=certweaver-haproxy-readyz-{hostname}".encode():
            raise ValueError("Readiness client certificate must identify this proxy and no groups")
        usage = openssl("x509", "-in", cert, "-noout", "-ext", "extendedKeyUsage")
        if [line.strip() for line in usage.splitlines()[1:]] != [
            b"TLS Web Client Authentication"
        ]:
            raise ValueError("Readiness certificate must be restricted to client authentication")
        public_key = openssl("x509", "-in", cert, "-noout", "-pubkey")
        if public_key != openssl("pkey", "-in", key, "-pubout"):
            raise ValueError("Readiness client certificate does not match its private key")


def require_ready_response(tls, server_name):
    if ("DNS", server_name) not in tls.getpeercert().get("subjectAltName", ()):
        raise ValueError("Readiness backend lacks the exact approved DNS SAN")
    tls.sendall(
        (f"GET /readyz HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n")
        .encode("ascii")
    )
    with http.client.HTTPResponse(tls) as response:
        response.begin()
        lengths = response.headers.get_all("Content-Length", [])
        transfer = response.headers.get_all("Transfer-Encoding", [])
        if (
            response.status != 200
            or (lengths, transfer) not in ((["2"], []), ([], ["chunked"]))
            or response.read(3) != b"ok"
        ):
            raise ValueError("Readiness backend did not return HTTP 200 and exactly ok")


def probe_backend(root, server_ca_pin, client_pin, address, server_name):
    address = str(ipaddress.IPv4Address(address))
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(server_name) > 253 or not all(re.fullmatch(label, part)
                                         for part in server_name.split(".")):
        raise ValueError("Readiness probe requires the approved DNS name")
    ca = read(root, server_ca_pin, ".ca.pem")
    client = read(root, client_pin, ".client.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    if context.cert_store_stats()["x509"]:
        raise ValueError("Readiness probe requires an empty initial TLS trust store")
    context.load_verify_locations(cadata=ca.decode("ascii"))
    with tempfile.TemporaryDirectory(prefix="certweaver-readyz-") as scratch:
        pem = Path(scratch) / "client.pem"
        pem.touch(mode=0o600, exist_ok=False)
        pem.write_bytes(client)
        context.load_cert_chain(pem, password=lambda: "")
    with (
        socket.create_connection((address, 6443), timeout=4) as raw,
        context.wrap_socket(raw, server_hostname=server_name) as tls,
    ):
        require_ready_response(tls, server_name)


def main(argv):
    try:
        if len(argv) == 2 and argv[0] == "rendered-config":
            verify_rendered_configuration(argv[1])
            return 0
        if len(argv) == 2 and argv[0] == "applied-config":
            print(applied_configuration(argv[1]))
            return 0
        if len(argv) == 5 and argv[0] == "probe":
            try:
                probe_backend(ROOT, *argv[1:])
            except (OSError, ValueError, http.client.HTTPException):
                print("Cannot verify the authenticated API readiness response", file=sys.stderr)
                return 2
            print("Verified the authenticated API readiness response")
            return 0
        if len(argv) != 4:
            raise ValueError("Expected one reviewed per-proxy identity and three fingerprints")
        verify(ROOT, *argv)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, ValueError) else "Cannot validate readiness inputs"
        print(message, file=sys.stderr)
        return 2
    print("Validated the reviewed HAProxy readiness credentials")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
