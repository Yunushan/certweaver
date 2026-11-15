#!/usr/bin/env python3
"""Query the approved kubeadm DNS Service over UDP and TCP from a joined host."""

import ipaddress
import secrets
import socket
import struct
import sys
import time

_NAME = b"\x0akubernetes\x07default\x03svc\x07cluster\x05local\x00"
_QUESTION = _NAME + b"\x00\x01\x00\x01"  # A, IN
_MAX_RESPONSE = 4096
_TIMEOUT = 3


def _read_exact(connection, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS response timed out")
        connection.settimeout(remaining)
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise ValueError("Incomplete TCP DNS response")
        data.extend(chunk)
    return data


def _check_answer(response, transaction, expected):
    response_id, flags, questions, answers, _, _ = struct.unpack_from("!6H", response)
    offset = 12 + len(_QUESTION)
    if (
        response_id != transaction
        or flags & 0xFA0F != 0x8000  # Response, standard opcode, complete, NOERROR.
        or questions != 1
        or response[12:offset] != _QUESTION
        or not answers
    ):
        raise ValueError("Invalid DNS response to the Kubernetes Service question")

    addresses = set()
    for _ in range(answers):
        if response[offset:offset + 2] == b"\xc0\x0c":
            offset += 2  # A pointer to the echoed question name at byte 12.
        elif response[offset:offset + len(_NAME)] == _NAME:
            offset += len(_NAME)
        else:
            raise ValueError("Unexpected DNS answer name")
        record_type, record_class, _, length = struct.unpack_from("!HHIH", response, offset)
        offset += 10
        if (record_type, record_class, length) != (1, 1, 4) or offset + length > len(response):
            raise ValueError("Unexpected DNS record for the Kubernetes Service")
        addresses.add(bytes(response[offset:offset + length]))
        offset += length
    if addresses != {expected.packed}:
        raise ValueError("DNS returned a different Kubernetes Service IPv4 address")


def probe(server, expected, transport):
    transaction = secrets.randbits(16)
    query = struct.pack("!6H", transaction, 0x0100, 1, 0, 0, 0) + _QUESTION
    with socket.socket(socket.AF_INET, transport) as connection:
        connection.settimeout(_TIMEOUT)
        connection.connect(server)
        if transport == socket.SOCK_DGRAM:
            connection.sendall(query)
            response = connection.recv(_MAX_RESPONSE + 1)
        else:
            connection.sendall(struct.pack("!H", len(query)) + query)
            deadline = time.monotonic() + _TIMEOUT
            size, = struct.unpack("!H", _read_exact(connection, 2, deadline))
            if not 12 <= size <= _MAX_RESPONSE:
                raise ValueError("Invalid TCP DNS response length")
            response = _read_exact(connection, size, deadline)
    if len(response) > _MAX_RESPONSE:
        raise ValueError("DNS response exceeds the probe limit")
    _check_answer(response, transaction, expected)


def verify(service_cidr):
    network = ipaddress.IPv4Network(service_cidr)
    if not 12 <= network.prefixlen <= 28 or str(network) != service_cidr:
        raise ValueError("Expected the approved kubeadm IPv4 Service subnet")
    for transport in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        protocol = "UDP" if transport == socket.SOCK_DGRAM else "TCP"
        try:
            probe((str(network[10]), 53), network[1], transport)
        except (OSError, ValueError, struct.error):
            raise ValueError(f"{protocol} DNS check failed for the Kubernetes Service") from None


def main():
    if len(sys.argv) != 2:
        sys.exit("CoreDNS check requires the approved IPv4 Service subnet")
    try:
        verify(sys.argv[1])
    except ValueError as exc:
        sys.exit(f"CoreDNS check failed: {exc}")
    print("CoreDNS returned the approved Kubernetes Service address over UDP and TCP")


if __name__ == "__main__":
    main()
