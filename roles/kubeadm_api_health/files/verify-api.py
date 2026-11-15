#!/usr/bin/env python3
"""Check a kubeadm API and node using pinned credentials and a pinned kubectl."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import ssl
import stat
import subprocess
import sys
from urllib.parse import urlencode, urlsplit


class HealthError(Exception):
    pass


def _run(executable, digest, arguments, kubeconfig_fd, *, request_body=None):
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
                raise HealthError("kubectl identity or permissions are invalid")
            env = os.environ.copy()
            for key in (
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "KUBECONFIG",
            ):
                env.pop(key, None)
            result = subprocess.run(
                [
                    f"/proc/self/fd/{stream.fileno()}",
                    f"--kubeconfig=/proc/self/fd/{kubeconfig_fd}",
                    *arguments,
                ],
                pass_fds=(stream.fileno(), kubeconfig_fd),
                capture_output=True,
                input=request_body,
                text=True,
                check=False,
                timeout=30,
                env=env,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HealthError("Cannot safely run kubectl") from exc
    if result.returncode or len(result.stdout) > 1024 * 1024:
        raise HealthError("kubectl failed or returned an oversized response")
    return result.stdout


def verify_client_config(config, expected_server, expected_ca_sha256):
    try:
        clusters = config["clusters"]
        users = config["users"]
        contexts = config["contexts"]
        if len(clusters) != 1 or len(users) != 1 or len(contexts) != 1:
            raise HealthError("Kubeconfig must select exactly one context, cluster and user")
        cluster = clusters[0]["cluster"]
        user = users[0]["user"]
        context = contexts[0]
        if (
            config.get("current-context") != context["name"]
            or context["context"]["cluster"] != clusters[0]["name"]
            or context["context"]["user"] != users[0]["name"]
            or cluster.get("server") != expected_server
            or cluster.get("insecure-skip-tls-verify", False) is not False
            or any(
                key in cluster for key in ("proxy-url", "tls-server-name", "certificate-authority")
            )
            or any(
                key in user
                for key in (
                    "exec",
                    "auth-provider",
                    "token",
                    "tokenFile",
                    "username",
                    "password",
                    "client-certificate",
                    "client-key",
                    "as",
                    "as-groups",
                    "as-user-extra",
                )
            )
            or not user.get("client-certificate-data")
            or not user.get("client-key-data")
        ):
            raise HealthError(
                "Kubeconfig identity or TLS settings do not match the approved profile"
            )
        pem = base64.b64decode(cluster["certificate-authority-data"], validate=True).decode("ascii")
        if pem.count("-----BEGIN CERTIFICATE-----") != 1:
            raise HealthError("Kubeconfig must contain exactly one CA certificate")
        certificate = ssl.PEM_cert_to_DER_cert(pem)
        if hashlib.sha256(certificate).hexdigest() != expected_ca_sha256:
            raise HealthError("Kubeconfig CA fingerprint does not match the approved CA")
    except (KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise HealthError("Invalid kubeconfig structure or CA certificate") from exc


def verify_node(node, name, address, version, role, phase):
    try:
        metadata = node["metadata"]
        status = node["status"]
        ready = [entry for entry in status.get("conditions", []) if entry.get("type") == "Ready"]
        addresses = [
            entry.get("address")
            for entry in status.get("addresses", [])
            if entry.get("type") == "InternalIP"
        ]
        labels = metadata.get("labels", {})
        if (
            node.get("apiVersion") != "v1"
            or node.get("kind") != "Node"
            or metadata.get("name") != name
            or metadata.get("deletionTimestamp") is not None
            or address not in addresses
            or status["nodeInfo"]["kubeletVersion"] != version
            or (role == "control-plane" and "node-role.kubernetes.io/control-plane" not in labels)
            or (role == "worker" and "node-role.kubernetes.io/control-plane" in labels)
            or (phase == "ready" and (len(ready) != 1 or ready[0].get("status") != "True"))
        ):
            raise HealthError("Kubernetes node identity, version, role or readiness does not match")
    except (KeyError, TypeError, AttributeError) as exc:
        raise HealthError("Invalid Kubernetes node response") from exc


def _cleanup_inputs(cleanup):
    if not isinstance(cleanup, dict) or set(cleanup) != {"bootstrapToken", "uploadSecretUID"}:
        raise HealthError("Invalid credential cleanup inputs")
    token = cleanup["bootstrapToken"]
    upload_uid = cleanup["uploadSecretUID"]
    if (
        not isinstance(token, str)
        or not re.fullmatch(r"[a-z0-9]{6}\.[a-z0-9]{16}", token)
        or (
            upload_uid is not None
            and (
                not isinstance(upload_uid, str)
                or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", upload_uid)
            )
        )
    ):
        raise HealthError("Invalid credential cleanup inputs")
    return token.split(".", 1), upload_uid


def _find_secret(run, name):
    selector = urlencode({"fieldSelector": f"metadata.name={name}"})
    result = json.loads(run(["get", f"--raw=/api/v1/namespaces/kube-system/secrets?{selector}"]))
    if result.get("kind") != "SecretList" or result.get("apiVersion") != "v1":
        raise HealthError("Unexpected Kubernetes Secret list response")
    items = result["items"]
    if not isinstance(items, list) or len(items) > 1 or result["metadata"].get("continue"):
        raise HealthError("Unexpected Kubernetes Secret list response")
    if not items:
        return None
    secret = items[0]
    meta = secret["metadata"]
    if (
        secret.get("kind", "Secret") != "Secret"
        or meta.get("name") != name
        or meta.get("namespace") != "kube-system"
        or not isinstance(meta.get("uid"), str)
        or not meta["uid"]
        or not isinstance(meta.get("resourceVersion"), str)
        or not meta["resourceVersion"]
    ):
        raise HealthError("Unexpected Kubernetes Secret identity")
    return secret


def _revoke_join_credentials(run, token_parts, upload_uid):
    token_id, token_secret = token_parts
    token_name = f"bootstrap-token-{token_id}"
    token = _find_secret(run, token_name)
    upload = _find_secret(run, "kubeadm-certs") if upload_uid is not None else None
    if token is not None and (
        token.get("type") != "bootstrap.kubernetes.io/token"
        or token["data"].get("token-id") != base64.b64encode(token_id.encode()).decode()
        or not hmac.compare_digest(
            token["data"].get("token-secret", ""),
            base64.b64encode(token_secret.encode()).decode(),
        )
    ):
        raise HealthError("Bootstrap token Secret does not match the approved credential")
    if upload is not None and (
        upload["metadata"]["uid"] != upload_uid or upload.get("type") != "Opaque"
    ):
        raise HealthError("Certificate upload Secret does not match the approved identity")

    changed = False
    for secret in (token, upload):
        if secret is None:
            continue
        metadata = secret["metadata"]
        path = f"/api/v1/namespaces/kube-system/secrets/{metadata['name']}"
        options = {
            "apiVersion": "v1",
            "kind": "DeleteOptions",
            "preconditions": {
                "uid": metadata["uid"],
                "resourceVersion": metadata["resourceVersion"],
            },
        }
        run(["delete", f"--raw={path}", "-f", "-"], request_body=json.dumps(options))
        changed = True

    if _find_secret(run, token_name) is not None or (
        upload_uid is not None and _find_secret(run, "kubeadm-certs") is not None
    ):
        raise HealthError("Approved credential cleanup did not converge")
    return changed


def _verify_node_networks(fetch, expected, pod_network):
    listing = fetch("/api/v1/nodes")
    try:
        items = listing["items"]
        if (
            listing["apiVersion"] != "v1"
            or listing["kind"] != "NodeList"
            or listing.get("metadata", {}).get("continue")
            or not isinstance(items, list)
            or len(items) != len(expected)
            or {item["metadata"]["name"] for item in items} != set(expected)
        ):
            raise HealthError("Kubernetes node list does not match the approved fleet")
        allocated = set()
        for item in items:
            name = item["metadata"]["name"]
            if item["metadata"].get("deletionTimestamp") is not None:
                raise HealthError(f"Approved kubeadm node {name} is terminating")
            spec = item.get("spec", {})
            primary = spec.get("podCIDR")
            if not isinstance(primary, str) or spec.get("podCIDRs") != [primary]:
                raise HealthError(f"Node {name} must have exactly one IPv4 pod CIDR")
            subnet = ipaddress.IPv4Network(primary)
            if (
                str(subnet) != primary or subnet.prefixlen != 24
                or not subnet.subnet_of(pod_network) or subnet in allocated
            ):
                raise HealthError(f"Node {name} must have a unique /24 in the reviewed pod CIDR")
            allocated.add(subnet)
    except (AttributeError, KeyError, TypeError) as exc:
        raise HealthError("Malformed Kubernetes node list") from exc
    except ValueError as exc:
        raise HealthError("Kubernetes returned an invalid IPv4 node pod CIDR") from exc


def _verify_service_address(fetch, namespace, name, address):
    service = fetch(f"/api/v1/namespaces/{namespace}/services/{name}")
    try:
        metadata = service["metadata"]
        spec = service["spec"]
        if (
            service["apiVersion"] != "v1"
            or service["kind"] != "Service"
            or metadata.get("namespace") != namespace
            or metadata.get("name") != name
            or metadata.get("deletionTimestamp") is not None
            or spec.get("clusterIP") != address
            or spec.get("clusterIPs") != [address]
            or spec.get("ipFamilies") != ["IPv4"]
        ):
            raise HealthError(
                f"The {namespace}/{name} Service does not match the reviewed IPv4 range"
            )
        return service
    except (AttributeError, KeyError, TypeError) as exc:
        raise HealthError("Malformed Kubernetes Service response") from exc


def _verify_dns_endpoints(fetch, service, pod_network, node_names, replicas):
    query = urlencode({"labelSelector": "kubernetes.io/service-name=kube-dns"})
    slices = fetch(f"/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices?{query}")
    dns_ports = {("dns", "UDP", 53), ("dns-tcp", "TCP", 53)}
    try:
        uid = service["metadata"]["uid"]
        if (
            not isinstance(uid, str) or not uid
            or service["spec"].get("publishNotReadyAddresses", False) is not False
            or not dns_ports.issubset(
                (port["name"], port["protocol"], port["port"]) for port in service["spec"]["ports"]
            )
            or slices["apiVersion"] != "discovery.k8s.io/v1"
            or slices["kind"] != "EndpointSliceList"
            or slices.get("metadata", {}).get("continue")
            or not isinstance(slices["items"], list)
        ):
            raise HealthError("The CoreDNS Service or EndpointSlice list is invalid")

        ready_addresses = {}
        for item in slices["items"]:
            metadata = item["metadata"]
            labels = metadata["labels"]
            if (
                item["addressType"] != "IPv4"
                or metadata["namespace"] != "kube-system"
                or labels.get("kubernetes.io/service-name") != "kube-dns"
                or labels.get("endpointslice.kubernetes.io/managed-by")
                != "endpointslice-controller.k8s.io"
                or not any(
                    owner.get("uid") == uid and owner.get("kind") == "Service"
                    and owner.get("apiVersion") == "v1" and owner.get("name") == "kube-dns"
                    and owner.get("controller") is True
                    for owner in metadata["ownerReferences"]
                )
            ):
                raise HealthError("CoreDNS has a foreign or non-IPv4 EndpointSlice")
            if metadata.get("deletionTimestamp") is not None:
                continue
            ready = [
                endpoint for endpoint in item["endpoints"]
                if endpoint["conditions"].get("ready") is True
            ]
            if ready and not dns_ports.issubset(
                (port["name"], port["protocol"], port["port"]) for port in item["ports"]
            ):
                raise HealthError("CoreDNS is missing a ready TCP or UDP DNS port")
            for endpoint in ready:
                conditions = endpoint["conditions"]
                ref = endpoint["targetRef"]
                address, = endpoint["addresses"]
                if (
                    conditions.get("serving") is not True
                    or conditions.get("terminating") is not False
                    or not isinstance(address, str)
                    or ipaddress.IPv4Address(address) not in pod_network
                    or endpoint.get("nodeName") not in node_names
                    or ref.get("kind") != "Pod" or ref.get("namespace") != "kube-system"
                    or not isinstance(ref.get("uid"), str) or not ref["uid"]
                ):
                    raise HealthError("CoreDNS has an invalid ready DNS endpoint")
                if ready_addresses.setdefault(address, ref["uid"]) != ref["uid"]:
                    raise HealthError("CoreDNS reports conflicting pod identities for an address")
        if len(set(ready_addresses.values())) < replicas:
            raise HealthError("CoreDNS lacks ready IPv4 endpoints for its available replicas")
    except (KeyError, AttributeError, TypeError, ValueError) as exc:
        raise HealthError("Malformed CoreDNS Service or EndpointSlice response") from exc


def _network_ranges(data):
    try:
        pod_value = data["systemPodCIDR"]
        service_value = data["systemServiceCIDR"]
        pod = ipaddress.IPv4Network(pod_value)
        service = ipaddress.IPv4Network(service_value)
        if (
            str(pod) != pod_value
            or str(service) != service_value
            or pod.prefixlen > 24
            or not 12 <= service.prefixlen <= 28
            or pod.overlaps(service)
        ):
            raise ValueError("invalid network ranges")
        return pod, service
    except (KeyError, TypeError, ValueError) as exc:
        raise HealthError(
            "System network verification requires the approved IPv4 pod and Service CIDRs"
        ) from exc


def _verify_rollout(fetch, kind, namespace, name, node_count=None):
    """Require a complete rollout of the current workload generation."""
    daemon_set = kind == "DaemonSet"
    resource = "daemonsets" if daemon_set else "deployments"
    workload = fetch(f"/apis/apps/v1/namespaces/{namespace}/{resource}/{name}")
    try:
        metadata = workload.get("metadata", {})
        status = workload.get("status", {})
        generation = metadata.get("generation")
        if daemon_set:
            expected = node_count
            counters = (
                "desiredNumberScheduled", "currentNumberScheduled", "updatedNumberScheduled",
                "numberReady", "numberAvailable",
            )
        else:
            expected = workload.get("spec", {}).get("replicas", 1)
            counters = ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas")
        if (
            workload.get("apiVersion") != "apps/v1"
            or workload.get("kind") != kind
            or metadata.get("namespace") != namespace
            or metadata.get("name") != name
            or metadata.get("deletionTimestamp") is not None
            or type(generation) is not int
            or generation < 1
            or type(status.get("observedGeneration")) is not int
            or status["observedGeneration"] != generation
            or type(expected) is not int
            or expected < 1
            or any(
                type(status.get(field)) is not int or status[field] != expected
                for field in counters
            )
            or (daemon_set and (
                type(status.get("numberMisscheduled")) is not int
                or status["numberMisscheduled"] != 0
            ))
        ):
            raise HealthError(f"The {name} rollout is incomplete")
        return workload
    except (AttributeError, TypeError) as exc:
        raise HealthError(f"The {name} rollout returned a malformed workload") from exc


def _verify_cni_agent(fetch, agent, node_count):
    workload = _verify_rollout(fetch, "DaemonSet", agent["namespace"], agent["name"], node_count)
    try:
        pod = workload["spec"]["template"]["spec"]
        for group in ("containers", "initContainers"):
            entries = pod.get(group, [])
            actual = {item["name"]: item["image"] for item in entries}
            if len(actual) != len(entries) or actual != agent[group]:
                raise HealthError("The CNI agent pod template does not match the approved images")
    except (KeyError, AttributeError, TypeError) as exc:
        raise HealthError("The CNI agent pod template is malformed") from exc


def _validate_cni_agent(agent):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (
        not isinstance(agent, dict)
        or set(agent) != {"namespace", "name", "containers", "initContainers"}
        or any(not isinstance(agent[key], str) or not re.fullmatch(label, agent[key])
               for key in ("namespace", "name"))
        or not agent["containers"]
    ):
        raise HealthError("Invalid CNI agent rollout inputs")
    for group in ("containers", "initContainers"):
        images = agent[group]
        if (
            not isinstance(images, dict)
            or len(images) > 64
            or any(
                not isinstance(name, str) or not re.fullmatch(label, name)
                or not isinstance(image, str)
                or not re.fullmatch(r"[^\s@]+@sha256:[a-f0-9]{64}", image)
                for name, image in images.items()
            )
        ):
            raise HealthError("Invalid CNI agent rollout inputs")


def check(data, *, kubeconfig_path="/etc/kubernetes/admin.conf"):
    try:
        executable = data["kubectl"]
        digest = data["kubectlSHA256"]
        server = data["server"]
        ca_digest = data["caCertificateSHA256"]
        name = data["node"]
        address = data["address"]
        version = data["version"]
        role = data["role"]
        phase = data["phase"]
        direct_backend = data.get("directBackend", False)
        cleanup = _cleanup_inputs(data["cleanup"]) if "cleanup" in data else None
        network_nodes = data.get("systemNetworkNodes")
        cni_agent = data.get("cniAgent")
        if "cniAgent" in data:
            _validate_cni_agent(cni_agent)
        observe_upload = data.get("observeUploadSecret", False)
        if type(observe_upload) is not bool or (
            observe_upload
            and (cleanup is not None or (role, phase) != ("control-plane", "registered"))
        ):
            raise HealthError("Invalid upload credential observation request")
        parsed = urlsplit(server)
        if (
            not isinstance(executable, str)
            or not os.path.isabs(executable)
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(ca_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", ca_digest)
            or parsed.scheme != "https"
            or not parsed.hostname
            or not parsed.port
            or parsed.username
            or parsed.password
            or parsed.path
            or parsed.query
            or parsed.fragment
            or not isinstance(name, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]|[a-z0-9]", name)
            or ".." in name
            or ipaddress.ip_address(address).version != 4
            or not isinstance(version, str)
            or not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", version)
            or role not in ("worker", "control-plane")
            or phase not in ("registered", "ready")
            or (cleanup is not None and (role, phase) != ("control-plane", "ready"))
            or type(direct_backend) is not bool
            or (
                direct_backend
                and (role != "control-plane" or cleanup is not None or observe_upload)
            )
            or ("systemNetworkNodes" in data and (
                not isinstance(network_nodes, list) or not network_nodes
                or any(
                    not isinstance(member, str)
                    or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]|[a-z0-9]", member)
                    or ".." in member
                    for member in network_nodes
                )
                or len(set(network_nodes)) != len(network_nodes) or name not in network_nodes
                or (role, phase) != ("control-plane", "ready")
                or direct_backend or cleanup is not None
            ))
            or ("cniAgent" in data and network_nodes is None)
        ):
            raise HealthError("Invalid API health profile")
    except (KeyError, TypeError, ValueError) as exc:
        raise HealthError("Invalid API health profile") from exc
    if network_nodes is not None:
        pod_network, service_network = _network_ranges(data)
    try:
        fd = os.open(kubeconfig_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as kubeconfig:
            details = os.fstat(kubeconfig.fileno())
            if (
                not stat.S_ISREG(details.st_mode)
                or details.st_uid != os.geteuid()
                or details.st_mode & 0o077
                or details.st_nlink != 1
            ):
                raise HealthError("Kubeconfig ownership or permissions are unsafe")
            descriptor = kubeconfig.fileno()
            config = json.loads(
                _run(
                    executable,
                    digest,
                    ["config", "view", "--minify", "--raw", "-o", "json"],
                    descriptor,
                )
            )
            verify_client_config(config, server, ca_digest)
            common = ["--request-timeout=10s", "get"]
            if direct_backend:
                common.insert(0, f"--server=https://{address}:6443")
            if _run(executable, digest, [*common, "--raw=/readyz"], descriptor).strip() != "ok":
                raise HealthError("Kubernetes API is not ready")
            api_version = json.loads(
                _run(executable, digest, [*common, "--raw=/version"], descriptor)
            )
            if api_version.get("gitVersion") != version:
                raise HealthError("Kubernetes API version does not match")
            node = json.loads(
                _run(executable, digest, [*common, f"--raw=/api/v1/nodes/{name}"], descriptor)
            )
            verify_node(node, name, address, version, role, phase)
            if network_nodes is not None:
                def fetch(path):
                    return json.loads(
                        _run(executable, digest, [*common, f"--raw={path}"], descriptor)
                    )

                _verify_node_networks(fetch, network_nodes, pod_network)
                _verify_service_address(fetch, "default", "kubernetes", str(service_network[1]))
                dns_service = _verify_service_address(
                    fetch, "kube-system", "kube-dns", str(service_network[10])
                )
                dns = _verify_rollout(fetch, "Deployment", "kube-system", "coredns")
                _verify_dns_endpoints(
                    fetch, dns_service, pod_network, set(network_nodes),
                    dns.get("spec", {}).get("replicas", 1),
                )
                _verify_rollout(fetch, "DaemonSet", "kube-system", "kube-proxy", len(network_nodes))
                if cni_agent is not None:
                    _verify_cni_agent(fetch, cni_agent, len(network_nodes))
            if observe_upload:
                secret = _find_secret(
                    lambda args: _run(
                        executable, digest, ["--request-timeout=10s", *args], descriptor
                    ),
                    "kubeadm-certs",
                )
                if secret is None or secret.get("type") != "Opaque":
                    raise HealthError("The kubeadm certificate upload Secret is unavailable")
                uid = secret["metadata"]["uid"]
                if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", uid):
                    raise HealthError("Invalid kubeadm certificate upload Secret UID")
                return uid
            if cleanup is not None:

                def request(arguments, *, request_body=None):
                    return _run(
                        executable,
                        digest,
                        ["--request-timeout=10s", *arguments],
                        descriptor,
                        request_body=request_body,
                    )

                return _revoke_join_credentials(request, *cleanup)
    except OSError as exc:
        raise HealthError("Cannot safely open kubeconfig") from exc


def main():
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise HealthError("API health input exceeds size limit")
        changed = check(json.loads(raw))
    except HealthError as exc:
        print(f"API verification: {exc}", file=sys.stderr)
        return 2
    except (ValueError, TypeError, AttributeError, KeyError):
        print("API verification: malformed input or response", file=sys.stderr)
        return 2
    if isinstance(changed, str):
        print(changed)
    elif changed is None:
        print("Authenticated Kubernetes API and node check passed")
    else:
        print(
            "Revoked approved join credentials"
            if changed
            else "Approved join credentials are absent"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
