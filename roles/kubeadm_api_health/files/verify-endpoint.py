#!/usr/bin/env python3
"""Check the approved Kubernetes API TLS endpoint from a joined node."""

import base64
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys


def approved_ca(data):
    certificate = base64.b64decode(data["caPEM"], validate=True).decode("ascii")
    if not re.fullmatch(
        r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----\n?",
        certificate,
    ):
        raise ValueError("Expected one PEM certificate")
    der = ssl.PEM_cert_to_DER_cert(certificate)
    if hashlib.sha256(der).hexdigest() != data["caSHA256"]:
        raise ValueError("API CA certificate differs from approved identity")
    return certificate, der


def verify(data):
    host, port = data["host"], data["port"]
    certificate, der = approved_ca(data)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.hostname_checks_common_name = False
    context.load_verify_locations(cadata=certificate)
    if (
        context.cert_store_stats()["x509"] != 1
        or context.get_ca_certs(binary_form=True) != [der]
    ):
        raise ValueError("API TLS context must trust only the approved CA certificate")

    node_addresses = set(map(ipaddress.IPv4Address, data["nodeAddresses"]))
    direct = data["direct"]
    if type(direct) is not bool or (direct and ipaddress.IPv4Address(host) not in node_addresses):
        raise ValueError("Expected the approved control-plane address for a direct endpoint")
    targets = {
        row[4] for row in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    }
    if not 1 <= len(targets) <= 8:
        raise ValueError("Expected one to eight IPv4 API endpoint addresses")
    networks = tuple(map(ipaddress.IPv4Network, data["clusterNetworks"]))
    for peer, _ in targets:
        address = ipaddress.IPv4Address(peer)
        if (
            address.is_loopback or address.is_link_local or address.is_multicast
            or address.is_unspecified or address.is_reserved
            or any(address in network for network in networks)
            or (peer != host if direct else address in node_addresses)
        ):
            raise ValueError("The API endpoint resolved to an unapproved address")

    for peer in sorted(targets):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(3)
            connection.connect(peer)
            with context.wrap_socket(connection, server_hostname=host):
                pass


def main():
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise ValueError("API endpoint check input is too large")
        data = json.loads(raw)
        if sys.argv[1:] == ["--ca-only"]:
            approved_ca(data)
        else:
            verify(data)
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit("Kubernetes API endpoint failed approved address or TLS identity verification")


if __name__ == "__main__":
    main()
