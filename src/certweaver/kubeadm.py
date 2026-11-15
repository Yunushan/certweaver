"""Offline kubeadm topology validation and configuration rendering.

This module deliberately does not provision hosts or write bootstrap secrets.
Callers must keep the returned configuration private and remove it after use.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Any

import yaml

from .errors import ConfigurationError
from .installation import IMAGE

_NAME = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*\Z")
_VERSION = re.compile(r"v1\.(?:3[1-9]|[4-9][0-9])\.\d+\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"[a-z0-9]{6}\.[a-z0-9]{16}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
# Kubelet resolves tag@digest using the digest. Keep the supplied spelling in
# the exact allowlist while validating the repository against the shared rule.
_CNI_IMAGE_TAG = re.compile(r":[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(?=@sha256:)")
_KUBE_PROXY_MODES = ("iptables", "nftables")
_UNUSABLE_CLUSTER_NETWORKS = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3")
)


def _fail(message: str) -> None:
    raise ConfigurationError(f"kubeadm: {message}")


def _name(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) > 253 or not _NAME.fullmatch(value):
        _fail(f"{label} must be a lowercase DNS name")
    if any(len(part) > 63 for part in value.split(".")):
        _fail(f"{label} DNS label is too long")
    return value


def _ipv4(value: Any, label: str) -> ipaddress.IPv4Address:
    if not isinstance(value, str):
        _fail(f"{label} must be an IPv4 address string")
    try:
        address = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        _fail(f"{label} must be an IPv4 address")
    if not isinstance(address, ipaddress.IPv4Address) or (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        _fail(f"{label} must be a usable unicast IPv4 address")
    return address


def _validate_proxy_mode(mode: Any, version: str) -> None:
    if mode not in _KUBE_PROXY_MODES:
        _fail("kubeProxyMode must be iptables or nftables")
    if mode == "nftables" and int(version.split(".")[1]) < 33:
        _fail("nftables kube-proxy requires Kubernetes v1.33 or later")


def validate_topology(profile: dict[str, Any]) -> None:
    """Reject ambiguous or unsafe inputs before rendering kubeadm configuration."""
    if not isinstance(profile, dict):
        _fail("profile must be a mapping")
    version = profile.get("kubernetesVersion")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        _fail("kubernetesVersion must be an exact v1.31 or later patch release")
    if "kubeProxyMode" in profile:
        _validate_proxy_mode(profile["kubeProxyMode"], version)
    nodes = profile.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        _fail("nodes must be a nonempty list")
    names: set[str] = set()
    addresses: set[str] = set()
    control_planes = 0
    for node in nodes:
        if not isinstance(node, dict):
            _fail("every node must be a mapping")
        name = _name(node.get("name"), "node name")
        if name in {"all", "ungrouped", "localhost"}:
            _fail("node name conflicts with Ansible's reserved inventory names")
        address = str(_ipv4(node.get("address"), "node address"))
        if name in names or address in addresses:
            _fail("node names and addresses must be unique")
        names.add(name)
        addresses.add(address)
        if not isinstance(node.get("os"), str) or node["os"] not in {"rocky-10", "ubuntu-26.04"}:
            _fail("node OS must be rocky-10 or ubuntu-26.04")
        if not isinstance(node.get("role"), str) or node["role"] not in {"control-plane", "worker"}:
            _fail("node role must be control-plane or worker")
        if "sshUser" in node and (
            not isinstance(node["sshUser"], str)
            or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}\$?", node["sshUser"])
        ):
            _fail("sshUser must be a valid Linux account name")
        if "sshPort" in node and (
            isinstance(node["sshPort"], bool)
            or not isinstance(node["sshPort"], int)
            or not 1 <= node["sshPort"] <= 65535
        ):
            _fail("sshPort must be an integer from 1 to 65535")
        control_planes += node["role"] == "control-plane"
    if nodes[0]["role"] != "control-plane":
        _fail("the first node must be the bootstrap control plane")
    if control_planes != 1 and (control_planes < 3 or control_planes % 2 == 0):
        _fail("stacked-etcd HA requires an odd number of at least three control planes")
    schedule_control_plane = profile.get("allowControlPlaneWorkloads", False)
    if not isinstance(schedule_control_plane, bool):
        _fail("allowControlPlaneWorkloads must be a boolean")
    if schedule_control_plane and control_planes != len(nodes):
        _fail("allowControlPlaneWorkloads is only supported on clusters without worker nodes")
    if not isinstance(profile.get("podCIDR"), str) or not isinstance(
        profile.get("serviceCIDR"), str
    ):
        _fail("podCIDR and serviceCIDR must be canonical IPv4 networks")
    try:
        pod = ipaddress.ip_network(profile.get("podCIDR"), strict=True)
        service = ipaddress.ip_network(profile.get("serviceCIDR"), strict=True)
    except (TypeError, ValueError):
        _fail("podCIDR and serviceCIDR must be canonical IPv4 networks")
    if pod.version != 4 or service.version != 4 or pod.overlaps(service):
        _fail("pod and service networks must be non-overlapping IPv4 networks")
    # kubeadm's default allocates a /24 per node and allows a 16-bit difference.
    if not 8 <= pod.prefixlen <= 24 or 2 ** (24 - pod.prefixlen) < len(nodes):
        _fail("podCIDR must be /8 through /24 and supply a /24 for each node")
    if not 12 <= service.prefixlen <= 28:
        _fail("serviceCIDR must be /12 through /28 for kubeadm")
    if any(network.overlaps(reserved) for network in (pod, service)
           for reserved in _UNUSABLE_CLUSTER_NETWORKS):
        _fail("pod and service networks must use unicast IPv4 ranges")
    if any(
        ipaddress.ip_address(addr) in pod or ipaddress.ip_address(addr) in service
        for addr in addresses
    ):
        _fail("node addresses must not overlap pod or service networks")
    lb = profile.get("loadBalancer")
    if (
        not isinstance(lb, dict)
        or not isinstance(lb.get("type"), str)
        or lb["type"] not in {"none", "external", "managed"}
    ):
        _fail("loadBalancer.type must be none, external or managed")
    if (control_planes == 1) != (lb["type"] == "none"):
        _fail("single control plane requires no load balancer; HA requires one")
    endpoint = lb.get("endpoint")
    try:
        endpoint_ip = _ipv4(endpoint, "endpoint")
    except ConfigurationError:
        if lb["type"] == "managed":
            _fail("managed load balancer endpoint must be a floating IPv4 address")
        _name(endpoint, "endpoint")
        if all(part.isdigit() for part in endpoint.split(".")):
            _fail("endpoint is not a valid IPv4 address")
        endpoint_ip = None
    if endpoint_ip and (endpoint_ip in pod or endpoint_ip in service):
        _fail("endpoint must not overlap pod or service networks")
    if lb["type"] == "external" and str(endpoint_ip) in addresses:
        _fail("external load balancer endpoint must differ from every node address")
    if lb["type"] == "none" and str(endpoint_ip) != nodes[0]["address"]:
        _fail("single-node endpoint must be the bootstrap control-plane address")
    if lb["type"] == "none" and lb.get("port") != 6443:
        _fail("single-node endpoint must use the local API server port 6443")
    if lb["type"] == "managed":
        if str(endpoint_ip) in addresses:
            _fail("managed floating IP must differ from every node address")
        if not isinstance(lb.get("interface"), str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]{1,15}", lb["interface"]
        ):
            _fail("managed load balancer requires a valid network interface")
        if type(lb.get("vipPrefix")) is not int or not 1 <= lb["vipPrefix"] <= 30:
            _fail("managed load balancer requires a VIP prefix length from 1 to 30")
        if type(lb.get("virtualRouterID")) is not int or not 1 <= lb["virtualRouterID"] <= 255:
            _fail("managed load balancer requires a VRRP router ID from 1 to 255")
        if control_planes > 100:
            _fail("managed load balancer supports at most 100 control-plane nodes")
        vip_network = ipaddress.ip_network(f"{endpoint_ip}/{lb['vipPrefix']}", strict=False)
        if endpoint_ip in (vip_network.network_address, vip_network.broadcast_address):
            _fail("managed VIP must not be the subnet network or broadcast address")
        for node in nodes:
            if node["role"] != "control-plane":
                continue
            node_address = ipaddress.ip_address(node["address"])
            if node_address not in vip_network or node_address in (
                vip_network.network_address,
                vip_network.broadcast_address,
            ):
                _fail("managed load balancer control planes must share the VIP subnet")
            interface = node.get("lbInterface", lb["interface"])
            if not isinstance(interface, str) or not re.fullmatch(
                r"[A-Za-z0-9_.-]{1,15}", interface
            ):
                _fail("managed load balancer requires valid per-node interfaces")
        # Avoid conflicts with common Kubernetes, etcd, SSH and NodePort listeners.
        reserved = {22, 2379, 2380, 6443, 10248, 10249, 10250, 10256, 10257, 10259}
        reserved.update(
            node.get("sshPort", 22) for node in nodes if node["role"] == "control-plane"
        )
        if type(lb.get("port")) is int and (lb["port"] in reserved or 30000 <= lb["port"] <= 32767):
            _fail("managed proxy port collides with a reserved host or Kubernetes port")
    port = lb.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        _fail("load balancer port must be an integer from 1 to 65535")
    cni = profile.get("cni")
    if (
        not isinstance(cni, dict)
        or not isinstance(cni.get("type"), str)
        or cni["type"] not in {"cilium", "calico", "custom"}
    ):
        _fail("cni.type must be cilium, calico or custom")
    if not isinstance(cni.get("manifest"), str) or not cni["manifest"]:
        _fail("cni.manifest must name a locally supplied manifest")
    if not isinstance(cni.get("sha256"), str) or not _SHA256.fullmatch(cni["sha256"]):
        _fail("cni.sha256 must be a lowercase SHA-256 digest")
    cri = profile.get("criSocket")
    if (
        not isinstance(cri, str)
        or not re.fullmatch(r"unix:///[A-Za-z0-9_./-]+", cri)
        or any(part in {"", ".", ".."} for part in cri[len("unix:///"):].split("/"))
    ):
        _fail("criSocket must be a canonical absolute unix socket URI")


def verify_cni_manifest(profile: dict[str, Any]) -> bytes:
    """Read the exact local manifest and verify its operator-supplied digest."""
    validate_topology(profile)
    try:
        content = Path(profile["cni"]["manifest"]).read_bytes()
    except OSError as exc:
        raise ConfigurationError(f"kubeadm: cannot read CNI manifest: {exc}") from exc
    if hashlib.sha256(content).hexdigest() != profile["cni"]["sha256"]:
        _fail("CNI manifest SHA-256 mismatch")
    return content


def render_managed_load_balancer(
    profile: dict[str, Any], node_name: str, *, api_readiness: bool = False
) -> dict[str, str]:
    """Render dedicated HAProxy and unicast Keepalived configuration for one control plane."""
    validate_topology(profile)
    lb = profile["loadBalancer"]
    if lb["type"] != "managed":
        _fail("managed load-balancer rendering requires the managed topology")
    nodes = [node for node in profile["nodes"] if node["role"] == "control-plane"]
    names = [node["name"] for node in nodes]
    if node_name not in names:
        _fail("managed load balancer node must be an approved control plane")
    index = names.index(node_name)
    node = nodes[index]
    interface = node.get("lbInterface", lb["interface"])
    haproxy = [
        "global",
        "    maxconn 4096",
        "    stats socket /run/certweaver-kubeadm-haproxy/observe.sock mode 600 level operator",
        "",
        "defaults",
        "    mode tcp",
        "    timeout connect 5s",
        "    timeout client 1m",
        "    timeout server 1m",
        "",
        "frontend kube_api",
        f"    bind {lb['endpoint']}:{lb['port']}",
        "    default_backend kube_api_servers",
        "",
        "backend kube_api_servers",
        "    balance roundrobin",
    ]
    if api_readiness:
        # Kubeadm adds this DNS SAN to every API serving certificate. Only the
        # health checks use TLS here. Client traffic stays end-to-end TLS.
        haproxy.extend([
            "    option httpchk",
            "    http-check send meth GET uri /readyz ver HTTP/1.1 hdr Host kubernetes",
            "    http-check expect status 200",
        ])
        check_tls = (
            " check-ssl check-sni kubernetes verify required verifyhost kubernetes"
            " ca-file /etc/certweaver/kubeadm-lb/api-ca.crt"
        )
    else:
        haproxy.append("    option tcp-check")
        check_tls = ""
    haproxy.extend(
        f"    server {peer['name']} {peer['address']}:6443 check inter 2s fall 3 rise 2{check_tls}"
        for peer in nodes
    )
    keepalived = [
        "global_defs {",
        "    enable_script_security",
        "    script_user root",
        "}",
        "",
        "vrrp_script check_certweaver_haproxy {",
        '    script "/usr/bin/systemctl is-active --quiet certweaver-kubeadm-haproxy.service"',
        "    interval 2",
        "    timeout 2",
        "    fall 2",
        "    rise 2",
        "    weight 0",
        "}",
        "",
        "vrrp_instance CERTWEAVER_KUBEADM {",
        "    state BACKUP",
        f"    interface {interface}",
        f"    virtual_router_id {lb['virtualRouterID']}",
        f"    priority {200 - index}",
        "    advert_int 1",
        "    version 3",
        "    nopreempt",
        "    track_src_ip",
        f"    unicast_src_ip {node['address']}",
        "    unicast_fault_no_peer",
        "    unicast_ttl 255",
        "    unicast_peer {",
    ]
    keepalived.extend(
        f"        {peer['address']} min_ttl 255 max_ttl 255"
        for peer in nodes
        if peer["name"] != node_name
    )
    keepalived.extend(
        [
            "    }",
            "    virtual_ipaddress {",
            f"        {lb['endpoint']}/{lb['vipPrefix']} dev {interface}",
            "    }",
            "    track_script {",
            "        check_certweaver_haproxy",
            "    }",
            "}",
        ]
    )
    return {"haproxy": "\n".join(haproxy) + "\n", "keepalived": "\n".join(keepalived) + "\n"}


def _is_cni_image(reference: str) -> bool:
    # Find a tag only in the last path component so registry ports stay intact.
    registry_and_path, slash, image = reference.rpartition("/")
    untagged = registry_and_path + slash + _CNI_IMAGE_TAG.sub("", image)
    return IMAGE.fullmatch(untagged) is not None


def inspect_cni_artifact(
    kind: str, manifest: str, digest: str, approved_images: list[str], allow_empty: bool = False,
    *, include_network_config: bool = False,
) -> dict[str, Any]:
    """Bind a reviewed CNI manifest and its explicit pod images to operator inputs.

    This is not provenance verification or a full analysis of custom controllers.
    """
    if kind not in ("cilium", "calico", "custom"):
        _fail("unsupported CNI selection")
    try:
        encoded = manifest.encode("utf-8") if isinstance(manifest, str) else b""
    except UnicodeError:
        _fail("invalid CNI manifest encoding")
    if not encoded or len(encoded) > 16 * 1024 * 1024:
        _fail("invalid CNI manifest size")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        _fail("invalid CNI manifest SHA-256")
    if hashlib.sha256(encoded).hexdigest() != digest:
        _fail("CNI manifest SHA-256 mismatch")
    if (
        not isinstance(approved_images, list)
        or (not approved_images and not allow_empty)
        or any(
            not isinstance(image, str) or not _is_cni_image(image) for image in approved_images
        )
        or len(set(approved_images)) != len(approved_images)
    ):
        _fail("approved CNI images must be unique fully qualified digest references")

    class UniqueLoader(yaml.SafeLoader):
        pass

    def unique_mapping(loader, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                _fail("CNI manifest contains duplicate or non-string keys")
            result[key] = loader.construct_object(value_node, deep=deep)
        return result

    UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)
    images: set[str] = set()
    crds: set[str] = set()
    discoveries: list[dict[str, str]] = []
    daemon_sets: list[dict[str, Any]] = []
    network_config: list[dict[str, Any]] = []
    custom_definitions: list[dict[str, Any]] = []
    resource_types: set[tuple[str, str]] = set()
    crd_resources: set[int] = set()
    entries = 0

    def visit(value, depth=0, schema=False):
        nonlocal entries
        entries += 1
        if depth > 100 or entries > 200000:
            _fail("CNI manifest exceeds inspection limits")
        schema = schema or id(value) in crd_resources
        if isinstance(value, dict):
            for key, child in value.items():
                if not schema and key in {"containers", "initContainers", "ephemeralContainers"}:
                    if not isinstance(child, list):
                        _fail("CNI pod containers must be a list")
                    for container in child:
                        image = container.get("image") if isinstance(container, dict) else None
                        if not isinstance(image, str) or not _is_cni_image(image):
                            _fail("CNI pod images must use fully qualified digests")
                        images.add(image)
                visit(child, depth + 1, schema)
        elif isinstance(value, list):
            for child in value:
                visit(child, depth + 1, schema)

    def collect_resources(resource):
        if (
            not isinstance(resource, dict)
            or not isinstance(resource.get("apiVersion"), str)
            or not resource["apiVersion"]
            or not isinstance(resource.get("kind"), str)
            or not resource["kind"]
        ):
            _fail("CNI manifest documents and list items must be Kubernetes resources")
        if resource["kind"] == "List":
            items = resource.get("items")
            if not isinstance(items, list):
                _fail("CNI List must have an items list")
            for item in items:
                collect_resources(item)
            return
        resource_types.add((resource["apiVersion"], resource["kind"]))
        if resource["apiVersion"] == "apps/v1" and resource["kind"] == "DaemonSet":
            metadata = resource.get("metadata")
            if isinstance(metadata, dict):
                daemon_sets.append({
                    "namespace": metadata.get("namespace"),
                    "name": metadata.get("name"),
                    "spec": resource.get("spec"),
                })
        elif include_network_config and (resource.get("apiVersion"), resource.get("kind")) in (
            ("v1", "ConfigMap"), ("projectcalico.org/v3", "IPPool"),
            ("crd.projectcalico.org/v1", "IPPool"),
        ):
            network_config.append(resource)
        elif resource.get("kind") == "CustomResourceDefinition":
            metadata = resource.get("metadata")
            name = metadata.get("name") if isinstance(metadata, dict) else None
            spec = resource.get("spec")
            spec = spec if isinstance(spec, dict) else {}
            group = spec.get("group")
            names = spec.get("names")
            plural = names.get("plural") if isinstance(names, dict) else None
            custom_kind = names.get("kind") if isinstance(names, dict) else None
            versions = spec.get("versions")
            if (
                resource.get("apiVersion") != "apiextensions.k8s.io/v1"
                or not isinstance(name, str)
                or len(name) > 253
                or not _NAME.fullmatch(name)
                or any(len(label) > 63 for label in name.split("."))
                or name in crds
                or not isinstance(group, str)
                or len(group) > 253
                or not _NAME.fullmatch(group)
                or any(len(label) > 63 for label in group.split("."))
                or not isinstance(plural, str)
                or len(plural) > 63
                or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", plural)
                or not isinstance(custom_kind, str)
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,62}", custom_kind)
                or name != f"{plural}.{group}"
                or not isinstance(versions, list)
                or not versions
                or len(versions) > 32
            ):
                _fail("CNI CRDs require unique valid apiextensions.k8s.io/v1 names")
            served = set()
            version_names = set()
            for version in versions:
                if not isinstance(version, dict) or not isinstance(version.get("served"), bool):
                    _fail("CNI CRD versions must explicitly declare whether they are served")
                version_name = version.get("name")
                if (
                    not isinstance(version_name, str)
                    or len(version_name) > 63
                    or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", version_name)
                ):
                    _fail("CNI CRD version name is invalid")
                if version_name in version_names:
                    _fail("CNI CRD version names must be unique")
                version_names.add(version_name)
                if version["served"]:
                    served.add(version_name)
                    discoveries.append(
                        {"groupVersion": f"{group}/{version_name}", "resource": plural}
                    )
            if not served:
                _fail("CNI CRD must have at least one served version")
            crds.add(name)
            crd_resources.add(id(resource))
            custom_definitions.append(
                {"group": group, "kind": custom_kind, "served": sorted(served)}
            )

    try:
        for event in yaml.parse(manifest):
            if isinstance(event, yaml.events.AliasEvent) or getattr(event, "anchor", None):
                _fail("CNI manifests must not use YAML aliases or anchors")
        docs = [doc for doc in yaml.load_all(manifest, Loader=UniqueLoader) if doc is not None]
        if not docs:
            _fail("CNI manifest contains no resources")
        for document in docs:
            collect_resources(document)
            visit(document)
    except (yaml.YAMLError, RecursionError, UnicodeError):
        raise ConfigurationError("kubeadm: invalid CNI manifest") from None
    if images != set(approved_images):
        _fail("CNI manifest images do not exactly match the approved image set")
    return {
        "images": sorted(images),
        "crds": sorted(crds),
        "daemonSets": daemon_sets,
        "customDefinitions": custom_definitions,
        "resourceTypes": [list(resource_type) for resource_type in sorted(resource_types)],
        **({"networkConfig": network_config} if include_network_config else {}),
        "discoveries": sorted(
            discoveries, key=lambda item: (item["groupVersion"], item["resource"])
        ),
    }


def validate_cni_stage_order(stages: list[dict[str, Any]]) -> bool:
    """Require bundled custom types to be discoverable before their first use."""
    definitions: dict[tuple[str, str], tuple[int, set[str]]] = {}
    crd_names: set[str] = set()
    for index, stage in enumerate(stages):
        if crd_names.intersection(stage["crds"]):
            _fail("CNI stages repeat a CRD definition")
        crd_names.update(stage["crds"])
        for definition in stage["customDefinitions"]:
            key = (definition["group"], definition["kind"])
            if key in definitions:
                _fail("CNI stages repeat a CRD group and kind")
            definitions[key] = (index, set(definition["served"]))

    for index, stage in enumerate(stages):
        for api_version, kind in stage["resourceTypes"]:
            group, _, version = api_version.partition("/")
            definition = definitions.get((group, kind))
            if definition:
                definition_stage, served = definition
                if definition_stage >= index:
                    _fail(f"CNI resource {api_version} {kind} requires its CRD in an earlier stage")
                if version not in served:
                    _fail(
                        f"CNI resource {api_version} {kind} uses a version its CRD does not serve"
                    )
    return True


def validate_cni_artifact(
    kind: str, manifest: str, digest: str, approved_images: list[str]
) -> bool:
    inspect_cni_artifact(kind, manifest, digest, approved_images)
    return True


def preflight_inventory(profile: dict[str, Any]) -> dict[str, Any]:
    """Build an Ansible inventory for the read-only preflight, without secrets."""
    validate_topology(profile)
    hosts: dict[str, Any] = {}
    control_planes: dict[str, Any] = {}
    control_plane_joiners: dict[str, Any] = {}
    workers: dict[str, Any] = {}
    preceding_members: dict[str, str] = {}
    for node in profile["nodes"]:
        host: dict[str, Any] = {
            "ansible_host": node["address"],
            "certweaver_kubeadm_expected_os": node["os"],
            "certweaver_kubeadm_expected_address": node["address"],
            "certweaver_kubeadm_expected_role": node["role"],
        }
        if "sshUser" in node:
            host["ansible_user"] = node["sshUser"]
        if "sshPort" in node:
            host["ansible_port"] = node["sshPort"]
        if node["role"] == "control-plane" and profile["loadBalancer"]["type"] == "managed":
            host["certweaver_kubeadm_lb_interface"] = node.get(
                "lbInterface", profile["loadBalancer"]["interface"]
            )
        if node["role"] == "control-plane":
            after = {**preceding_members, node["name"]: f"https://{node['address']}:2379"}
            if preceding_members:
                host["certweaver_etcd_expected_members_before"] = dict(preceding_members)
                host["certweaver_etcd_expected_members_after"] = after
                control_plane_joiners[node["name"]] = {}
            preceding_members = after
        hosts[node["name"]] = host
        (control_planes if node["role"] == "control-plane" else workers)[node["name"]] = {}
    for name in (*workers, profile["nodes"][0]["name"]):
        hosts[name]["certweaver_etcd_expected_members"] = dict(preceding_members)
    common = {
        "certweaver_kubeadm_expected_endpoint": (
            f"{profile['loadBalancer']['endpoint']}:{profile['loadBalancer']['port']}"
        ),
        "certweaver_kubeadm_expected_server": (
            f"https://{profile['loadBalancer']['endpoint']}:{profile['loadBalancer']['port']}"
        ),
        "certweaver_kubeadm_expected_version": profile["kubernetesVersion"],
        "certweaver_kubeadm_expected_san": profile["loadBalancer"]["endpoint"],
        "certweaver_kubeadm_pod_cidr": profile["podCIDR"],
        "certweaver_kubeadm_service_cidr": profile["serviceCIDR"],
        "certweaver_kubeadm_cri_socket": profile["criSocket"],
        "certweaver_kubeadm_cni_type": profile["cni"]["type"],
        "certweaver_kubeadm_cni_manifest_path": profile["cni"]["manifest"],
        "certweaver_kubeadm_cni_manifest_sha256": profile["cni"]["sha256"],
        "certweaver_kubeadm_allow_control_plane_workloads": profile.get(
            "allowControlPlaneWorkloads", False
        ),
    }
    if "kubeProxyMode" in profile:
        common["certweaver_kubeadm_proxy_mode"] = profile["kubeProxyMode"]
    if profile["loadBalancer"]["type"] == "managed":
        node_fields = ("name", "address", "role", "os", "lbInterface")
        common["certweaver_kubeadm_lb_profile"] = {
            "kubernetesVersion": profile["kubernetesVersion"],
            "nodes": [
                {field: node[field] for field in node_fields if field in node}
                for node in profile["nodes"]
            ],
            "podCIDR": profile["podCIDR"],
            "serviceCIDR": profile["serviceCIDR"],
            "loadBalancer": {
                field: profile["loadBalancer"][field]
                for field in (
                    "type", "endpoint", "port", "interface", "vipPrefix", "virtualRouterID"
                )
            },
            "criSocket": profile["criSocket"],
            "cni": {field: profile["cni"][field] for field in ("type", "manifest", "sha256")},
        }
    return {
        "all": {
            "vars": common,
            "children": {
                "kubeadm_nodes": {"hosts": hosts},
                "kubeadm_bootstrap": {"hosts": {profile["nodes"][0]["name"]: {}}},
                "kubeadm_control_planes": {"hosts": control_planes},
                "kubeadm_control_plane_joiners": {"hosts": control_plane_joiners},
                "kubeadm_workers": {"hosts": workers},
            },
        }
    }


def _node_registration(name: str, address: str, cri_socket: str) -> dict[str, Any]:
    return {
        "name": name,
        "criSocket": cri_socket,
        "kubeletExtraArgs": [{"name": "node-ip", "value": address}],
    }


def validate_image_repository(repository: Any) -> bool:
    """Accept a registry and optional repository prefix without a tag or digest."""
    if (
        not isinstance(repository, str)
        or not 1 <= len(repository) <= 220
        or any(part in {"", ".", ".."} for part in repository.split("/"))
        or not IMAGE.fullmatch(f"{repository}/kube-apiserver@sha256:{'0' * 64}")
    ):
        _fail("image repository must name a fully qualified registry or repository prefix")
    return True


def _init_yaml(init: dict, cluster: dict, proxy_mode: str | None) -> str:
    documents = [init, cluster]
    if proxy_mode is not None:
        _validate_proxy_mode(proxy_mode, cluster["kubernetesVersion"])
        documents.append({
            "apiVersion": "kubeproxy.config.k8s.io/v1alpha1",
            "kind": "KubeProxyConfiguration",
            "mode": proxy_mode,
            "metricsBindAddress": "127.0.0.1:10249",
        })
    return yaml.safe_dump_all(documents, sort_keys=False)


def render_init(
    profile: dict[str, Any],
    token: str,
    certificate_key: str | None = None,
    *,
    image_repository: str | None = None,
) -> str:
    """Render kubeadm v1beta4 init documents; the return value contains secrets."""
    validate_topology(profile)
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        _fail("bootstrap token has an invalid format")
    ha = profile["loadBalancer"]["type"] != "none"
    if ha and (not isinstance(certificate_key, str) or not _HEX64.fullmatch(certificate_key)):
        _fail("HA requires a 32-byte hexadecimal certificate key")
    if not ha and certificate_key is not None:
        _fail("certificate key is only used for HA")
    lb = profile["loadBalancer"]
    init: dict[str, Any] = {
        "apiVersion": "kubeadm.k8s.io/v1beta4",
        "kind": "InitConfiguration",
        "bootstrapTokens": [{"token": token, "ttl": "30m0s"}],
        "localAPIEndpoint": {"advertiseAddress": profile["nodes"][0]["address"], "bindPort": 6443},
        "nodeRegistration": _node_registration(
            profile["nodes"][0]["name"], profile["nodes"][0]["address"], profile["criSocket"]
        ),
    }
    if ha:
        init["certificateKey"] = certificate_key
    if profile.get("allowControlPlaneWorkloads", False):
        init["nodeRegistration"]["taints"] = []
    cluster = {
        "apiVersion": "kubeadm.k8s.io/v1beta4",
        "kind": "ClusterConfiguration",
        "kubernetesVersion": profile["kubernetesVersion"],
        "controlPlaneEndpoint": f"{lb['endpoint']}:{lb['port']}",
        "networking": {"podSubnet": profile["podCIDR"], "serviceSubnet": profile["serviceCIDR"]},
        "apiServer": {"certSANs": [lb["endpoint"]]},
    }
    if image_repository is not None:
        validate_image_repository(image_repository)
        cluster["imageRepository"] = image_repository
        init["nodeRegistration"]["imagePullPolicy"] = "Never"
    return _init_yaml(init, cluster, profile.get("kubeProxyMode"))


def validate_init_configuration(configuration: str, expected: dict[str, Any]) -> bool:
    """Require exactly the canonical init documents for the approved topology.

    Exact reconstruction also rejects duplicate YAML keys, anchors and extra fields.
    Callers must suppress both inputs and exceptions in logs.
    """
    try:
        if not isinstance(configuration, str) or len(configuration.encode("utf-8")) > 1024 * 1024:
            _fail("invalid init configuration size")
        documents = list(yaml.safe_load_all(configuration))
        proxy_mode = expected.get("proxyMode")
        if len(documents) != (2 if proxy_mode is None else 3) or not all(
            isinstance(doc, dict) for doc in documents
        ):
            _fail("init configuration has unexpected documents")
        first = documents[0]
        token = first["bootstrapTokens"][0]["token"]
        ha = expected["ha"]
        schedule_control_plane = expected.get("allowControlPlaneWorkloads", False)
        if (not isinstance(token, str) or not _TOKEN.fullmatch(token) or not isinstance(ha, bool)
                or not isinstance(schedule_control_plane, bool)):
            _fail("invalid init token or HA setting")
        fields = (
            "name",
            "address",
            "criSocket",
            "version",
            "endpoint",
            "podCIDR",
            "serviceCIDR",
            "san",
        )
        if any(not isinstance(expected[field], str) for field in fields):
            _fail("invalid expected init profile")
        image_repository = expected.get("imageRepository")
        expected = {**{field: str(expected[field]) for field in fields}, "ha": ha}
        init: dict[str, Any] = {
            "apiVersion": "kubeadm.k8s.io/v1beta4",
            "kind": "InitConfiguration",
            "bootstrapTokens": [{"token": token, "ttl": "30m0s"}],
            "localAPIEndpoint": {"advertiseAddress": expected["address"], "bindPort": 6443},
            "nodeRegistration": _node_registration(
                expected["name"], expected["address"], expected["criSocket"]
            ),
        }
        if ha:
            key = first["certificateKey"]
            if not isinstance(key, str) or not _HEX64.fullmatch(key):
                _fail("invalid init certificate key")
            init["certificateKey"] = key
        if schedule_control_plane:
            init["nodeRegistration"]["taints"] = []
        cluster = {
            "apiVersion": "kubeadm.k8s.io/v1beta4",
            "kind": "ClusterConfiguration",
            "kubernetesVersion": expected["version"],
            "controlPlaneEndpoint": expected["endpoint"],
            "networking": {
                "podSubnet": expected["podCIDR"],
                "serviceSubnet": expected["serviceCIDR"],
            },
            "apiServer": {"certSANs": [expected["san"]]},
        }
        if image_repository is not None:
            validate_image_repository(image_repository)
            cluster["imageRepository"] = image_repository
            init["nodeRegistration"]["imagePullPolicy"] = "Never"
        if configuration != _init_yaml(init, cluster, proxy_mode):
            _fail("init configuration does not match the approved canonical profile")
    except (KeyError, TypeError, IndexError, UnicodeError, yaml.YAMLError):
        raise ConfigurationError("kubeadm: invalid init configuration") from None
    return True


def render_join(
    profile: dict[str, Any],
    node_name: str,
    token: str,
    ca_pin: str,
    certificate_key: str | None = None,
    *,
    preloaded_images: bool = False,
) -> str:
    """Render a secret-bearing, CA-pinned join configuration without writing it."""
    validate_topology(profile)
    nodes = {node["name"]: node for node in profile["nodes"][1:]}
    if node_name not in nodes:
        _fail("join node must be a non-bootstrap member of the topology")
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        _fail("bootstrap token has an invalid format")
    if not isinstance(ca_pin, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", ca_pin):
        _fail("CA pin must be a SHA-256 public-key digest")
    if not isinstance(preloaded_images, bool):
        _fail("preloaded_images must be a boolean")
    node = nodes[node_name]
    lb = profile["loadBalancer"]
    join: dict[str, Any] = {
        "apiVersion": "kubeadm.k8s.io/v1beta4",
        "kind": "JoinConfiguration",
        "discovery": {
            "bootstrapToken": {
                "apiServerEndpoint": f"{lb['endpoint']}:{lb['port']}",
                "token": token,
                "caCertHashes": [ca_pin],
            }
        },
        "nodeRegistration": _node_registration(node_name, node["address"], profile["criSocket"]),
    }
    if preloaded_images:
        join["nodeRegistration"]["imagePullPolicy"] = "Never"
    if node["role"] == "control-plane":
        if not isinstance(certificate_key, str) or not _HEX64.fullmatch(certificate_key):
            _fail("control-plane join requires a 32-byte hexadecimal certificate key")
        if profile.get("allowControlPlaneWorkloads", False):
            join["nodeRegistration"]["taints"] = []
        join["controlPlane"] = {
            "localAPIEndpoint": {"advertiseAddress": node["address"], "bindPort": 6443},
            "certificateKey": certificate_key,
        }
    elif certificate_key is not None:
        _fail("worker join must not receive a certificate key")
    return yaml.safe_dump(join, sort_keys=False)
