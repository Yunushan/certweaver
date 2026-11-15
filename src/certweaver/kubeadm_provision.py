"""Controller workflow for fresh kubeadm provisioning and explicit identity review."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

from .config import validate_config
from .errors import ConfigurationError
from .kubeadm import (
    inspect_cni_artifact,
    preflight_inventory,
    render_init,
    render_join,
    render_managed_load_balancer,
    validate_cni_stage_order,
    validate_image_repository,
)
from .render import inventory_from_config
from .ssh_host_keys import pinned_ssh_args, snapshot_ssh_host_keys

_HEX = re.compile(r"[a-f0-9]{64}")
_UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_TOKEN = re.compile(r"[a-z0-9]{6}\.[a-z0-9]{16}")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TOOLS = {
    "kubeadm": ("kubeadm_binary", "kubeadm_binary_sha256"),
    "kubelet": ("kubelet_binary", "kubelet_binary_sha256"),
    "kubectl": ("kubectl_path", "kubectl_sha256"),
    "crictl": ("kubeadm_crictl_path", "kubeadm_crictl_sha256"),
    "etcdctl": ("etcdctl_path", "etcdctl_sha256"),
    "openssl": ("openssl_path", "openssl_sha256"),
}
_PACKAGE_TOOLS = ("kubeadm", "kubelet", "kubectl", "crictl")
_PACKAGE_PATHS = {name: f"/usr/bin/{name}" for name in _PACKAGE_TOOLS}
_MAX_CNI_STAGE = 16 * 1024 * 1024
_NATIVE_PACKAGES = ("kubeadm", "kubelet", "kubectl", "cri-tools", "kubernetes-cni")


def _reject(message):
    raise ConfigurationError(f"kubeadm provisioning: {message}")


def _mapping(record, required, label, optional=()):
    if not isinstance(record, dict) or not set(required) <= record.keys() <= (
        set(required) | set(optional)
    ):
        _reject(f"{label} requires fields {', '.join(sorted(required))}")
    return record


def _sha(value):
    return isinstance(value, str) and _HEX.fullmatch(value) is not None


def _posix_path(value):
    return (
        isinstance(value, str)
        and re.fullmatch(r"/[A-Za-z0-9_./+ -]+", value) is not None
        and not set(value[1:].split("/")) & {"", ".", ".."}
        and "{{" not in value
    )


def _cni_stages(profile, base):
    cni = profile["cni"]
    _mapping(
        cni, {"type", "manifest", "sha256"}, "cni", {"approvedImages", "stages", "agentDaemonSet"}
    )
    specs = cni.get("stages")
    if specs is None:
        specs = [{
            "path": cni["manifest"], "sha256": cni["sha256"],
            "approvedImages": cni.get("approvedImages"),
        }]
    elif (
        "approvedImages" in cni or not isinstance(specs, list) or not 1 <= len(specs) <= 8
        or not isinstance(specs[0], dict)
        or specs[0].get("path") != cni["manifest"] or specs[0].get("sha256") != cni["sha256"]
    ):
        _reject("CNI stages must start with the principal manifest and its digest")
    snapshots, review, inspections, paths, daemon_sets = [], [], [], set(), []
    network_config = []
    total_images = 0
    for stage in specs:
        _mapping(stage, {"path", "sha256", "approvedImages"}, "CNI stage")
        if not isinstance(stage["path"], str) or not stage["path"]:
            _reject("CNI stage requires an artifact path")
        path = (base / stage["path"]).resolve(strict=True)
        if not path.is_file() or path in paths:
            _reject("CNI stage must refer to a unique regular file")
        paths.add(path)
        with path.open("rb") as artifact:
            raw = artifact.read(_MAX_CNI_STAGE + 1)
        try:
            manifest = raw.decode("utf-8")
        except UnicodeError:
            _reject("CNI stage must be UTF-8")
        inspection = inspect_cni_artifact(
            cni["type"], manifest, stage["sha256"], stage["approvedImages"], True,
            include_network_config=True,
        )
        inspections.append(inspection)
        daemon_sets.extend(inspection["daemonSets"])
        network_config.extend(inspection["networkConfig"])
        total_images += len(inspection["images"])
        snapshots.append((stage, raw))
        review.append({
            "path": stage["path"], "sha256": stage["sha256"],
            "images": inspection["images"], "crds": inspection["crds"],
        })
    if not total_images:
        _reject("CNI stages must declare at least one digest-pinned pod image")
    validate_cni_stage_order(inspections)
    return snapshots, review, _cni_agent(profile, daemon_sets, network_config)


def _cni_agent(profile, daemon_sets, network_config):
    cni = profile["cni"]
    target = cni.get("agentDaemonSet")
    if "agentDaemonSet" in cni:
        _mapping(target, {"namespace", "name"}, "CNI agent DaemonSet")
    elif cni["type"] != "custom":
        target = {
            "namespace": "kube-system",
            "name": "cilium" if cni["type"] == "cilium" else "calico-node",
        }
    elif len(daemon_sets) == 1:
        target = {
            "namespace": daemon_sets[0]["namespace"] or "default", "name": daemon_sets[0]["name"]
        }
    else:
        _reject("custom CNI with multiple or no DaemonSets requires a reviewed agentDaemonSet")
    if any(not isinstance(value, str) or not _DNS_LABEL.fullmatch(value)
           for value in target.values()):
        _reject("CNI agent DaemonSet requires a DNS-label name and namespace")
    matches = [
        daemon for daemon in daemon_sets
        if (daemon["namespace"] or "default", daemon["name"])
        == (target["namespace"], target["name"])
    ]
    if len(matches) != 1:
        _reject("the reviewed manifests must declare exactly one matching CNI agent DaemonSet")
    try:
        pod = matches[0]["spec"]["template"]["spec"]
        containers = {
            group: {item["name"]: item["image"] for item in pod.get(group, [])}
            for group in ("containers", "initContainers")
        }
        if not containers["containers"] or any(
            len(images) != len(pod.get(group, []))
            or any(not isinstance(name, str) or not _DNS_LABEL.fullmatch(name) for name in images)
            for group, images in containers.items()
        ):
            _reject("the CNI agent requires uniquely named, digest-pinned pod containers")
    except (KeyError, TypeError, AttributeError):
        _reject("the CNI agent requires uniquely named, digest-pinned pod containers")
    if sum(len(images) for images in containers.values()) > 64:
        _reject("the CNI agent DaemonSet exceeds the health check container limit")
    if pod.get("hostNetwork") is not True:
        _reject("the CNI agent DaemonSet requires hostNetwork to start before pod networking")
    _check_cni_agent_placement(profile, pod)
    if not profile.get("allowControlPlaneWorkloads", False):
        tolerations = pod.get("tolerations", [])
        if not isinstance(tolerations, list) or not any(
            isinstance(item, dict)
            and item.get("effect", "") in ("", "NoSchedule")
            and (
                (item.get("operator") == "Exists"
                 and item.get("key", "") in ("", "node-role.kubernetes.io/control-plane"))
                or (item.get("operator", "Equal") == "Equal"
                    and item.get("key") == "node-role.kubernetes.io/control-plane"
                    and item.get("value", "") == "")
            )
            for item in tolerations
        ):
            _reject("the CNI agent must tolerate the kubeadm control-plane NoSchedule taint")
    if cni["type"] == "cilium":
        _check_cilium_config(target["namespace"], network_config)
    if cni["type"] == "calico":
        _check_calico_config(profile, pod, network_config)
    return {**target, **containers}


def _check_cni_agent_placement(profile, pod):
    selector = pod.get("nodeSelector", {})
    if not isinstance(selector, dict) or any(
        not isinstance(key, str) or not isinstance(value, str)
        for key, value in selector.items()
    ):
        _reject("the CNI agent nodeSelector must map label names to strings")
    if selector.get("kubernetes.io/os", "linux") != "linux":
        _reject("the CNI agent nodeSelector must admit Linux nodes")
    if "node-role.kubernetes.io/control-plane" in selector and (
        selector["node-role.kubernetes.io/control-plane"] != ""
        or any(node["role"] == "worker" for node in profile["nodes"])
    ):
        _reject("the CNI agent nodeSelector excludes approved kubeadm nodes")
    if "nodeName" in pod and (
        len(profile["nodes"]) != 1 or pod["nodeName"] != profile["nodes"][0]["name"]
    ):
        _reject("the CNI agent must be able to run on every approved kubeadm node")


def _check_cilium_config(namespace, network_config):
    settings = []
    for resource in network_config:
        metadata = resource.get("metadata")
        if (
            resource["kind"] == "ConfigMap"
            and isinstance(metadata, dict)
            and metadata.get("namespace", "default") == namespace
            and metadata.get("name") == "cilium-config"
        ):
            settings.append(resource.get("data"))
    required = {
        "ipam": "kubernetes", "kube-proxy-replacement": "false",
        "enable-ipv4": "true", "enable-ipv6": "false",
    }
    if len(settings) != 1 or not isinstance(settings[0], dict) or any(
        settings[0].get(key) != value for key, value in required.items()
    ):
        _reject("Cilium requires a cilium-config with Kubernetes IPAM, IPv4 only and kube-proxy")


def _check_calico_config(profile, pod, network_config):
    region = ipaddress.IPv4Network(profile["podCIDR"])
    agent = next((item for item in pod["containers"] if item["name"] == "calico-node"), None)
    if agent is None or not isinstance(agent.get("env", []), list):
        _reject("Calico requires the calico-node container with a valid environment")
    relevant = {"CALICO_IPV4POOL_CIDR", "FELIX_BPFENABLED", "FELIX_NFTABLESMODE"}
    env = {}
    for setting in agent.get("env", []):
        if not isinstance(setting, dict) or not isinstance(setting.get("name"), str):
            _reject("Calico node environment entries require a name")
        name = setting["name"]
        if name in relevant:
            if name in env or not isinstance(setting.get("value"), str) or "valueFrom" in setting:
                _reject("Calico pool and dataplane overrides must use unique literal values")
            env[name] = setting["value"]
    if env.get("FELIX_BPFENABLED", "false").lower() != "false":
        _reject("Calico eBPF service handling conflicts with this kube-proxy workflow")
    nft_mode = profile.get("kubeProxyMode") == "nftables"
    compatible_modes = {"enabled", "auto"} if nft_mode else {"disabled", "auto"}
    felix_mode = env.get("FELIX_NFTABLESMODE", "" if nft_mode else "disabled").lower()
    if felix_mode not in compatible_modes:
        _reject("Calico FELIX_NFTABLESMODE must match the selected kube-proxy mode")
    pools = []
    for resource in network_config:
        if resource["kind"] == "IPPool":
            spec = resource.get("spec")
            if not isinstance(spec, dict):
                _reject("Calico IPPools require a spec mapping")
            pools.append(spec.get("cidr"))
    if "CALICO_IPV4POOL_CIDR" in env:
        pools.append(env["CALICO_IPV4POOL_CIDR"])
    try:
        if any(not isinstance(pool, str) or not ipaddress.IPv4Network(pool).subnet_of(region)
               for pool in pools):
            _reject("Calico IPv4 pools must be inside podCIDR")
    except ValueError:
        _reject("Calico IPv4 pools require canonical IPv4 CIDRs")


def _image_policy(settings, nodes):
    policy = _mapping(settings, {"repository", "digests"}, "Kubernetes image policy")
    repository = policy["repository"]
    validate_image_repository(repository)
    digests = policy["digests"]
    if not isinstance(digests, dict) or not 1 <= len(digests) <= 16:
        _reject("Kubernetes image policy requires the image list from the approved kubeadm version")
    for image, digest in digests.items():
        if not isinstance(image, str) or not image.startswith(f"{repository}/") or not _sha(digest):
            _reject("Kubernetes images require exact repository tags and lowercase SHA-256 digests")
        path, separator, tag = image.rpartition(":")
        if (
            not separator
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}", tag)
            or not path.startswith(f"{repository}/")
        ):
            _reject("Kubernetes images must use a fully qualified version tag")
        validate_image_repository(path)
    pauses = [image for image in digests if image.rsplit("/", 1)[-1].startswith("pause:")]
    if len(pauses) != 1:
        _reject("Kubernetes image policy requires one pinned pause image")
    pause = pauses[0]
    sandbox = f"{pause.rsplit(':', 1)[0]}@sha256:{digests[pause]}"
    for node in nodes.values():
        if "runtime" in node and node["runtime"]["pins"].get("sandboxImage") not in (
            sandbox, f"{pause}@sha256:{digests[pause]}",
        ):
            _reject("the managed runtime sandbox image must match the reviewed pause digest")
    return policy


def _host_inputs(node, settings, managed, bootstrap):
    fields = {"tools"}
    if managed and node["role"] == "control-plane":
        fields.add("managedLB")
    _mapping(settings, fields, "node provisioning record", {"packages", "runtime"})
    package = settings.get("packages")
    if "packages" in settings:
        _mapping(
            package, {"directory", "keyring", "signingFingerprint", "metadataSHA256",
                      "versions", "binarySHA256"}, "native package bundle"
        )
        for field in ("directory", "keyring"):
            if not _posix_path(package[field]):
                _reject("native package bundle paths must be absolute controller paths")
        if (
            not _sha(package["metadataSHA256"])
            or not isinstance(package["signingFingerprint"], str)
            or not re.fullmatch(r"[A-F0-9]{40}|[A-F0-9]{64}", package["signingFingerprint"])
        ):
            _reject("native package metadata and signer require exact pins")
        _mapping(package["binarySHA256"], _PACKAGE_TOOLS, "native package executable hashes")
        versions = _mapping(package["versions"], _NATIVE_PACKAGES, "native package versions")
        if any(
            not isinstance(version, str) or not re.fullmatch(
                r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~_-]{0,79}", version
            )
            for version in versions.values()
        ):
            _reject("native packages require exact package release strings")
    needed = set() if package else set(_PACKAGE_TOOLS)
    if bootstrap:
        needed.update(("etcdctl", "openssl"))
    tools = _mapping(settings["tools"], needed, "node tools")
    host = {}
    if package:
        host["certweaver_kubeadm_packages"] = package
        tools = {**tools, **{
            name: {"path": path, "sha256": package["binarySHA256"][name]}
            for name, path in _PACKAGE_PATHS.items()
        }}
    for name, tool in tools.items():
        _mapping(tool, {"path", "sha256"}, "tool pin")
        if not _posix_path(tool["path"]) or not _sha(tool["sha256"]):
            _reject("node tools require canonical absolute paths and SHA-256 pins")
        path_var, sha_var = _TOOLS[name]
        host[f"certweaver_{path_var}"] = tool["path"]
        host[f"certweaver_{sha_var}"] = tool["sha256"]
    if "runtime" in settings:
        runtime = _mapping(
            settings["runtime"], {"directory", "architecture", "pins"}, "containerd bundle"
        )
        if not _posix_path(runtime["directory"]) or runtime["architecture"] not in (
            "x86_64", "aarch64"
        ):
            _reject("runtime requires an absolute controller path and supported architecture")
        _mapping(
            runtime["pins"], {"containerdVersion", "runcVersion", "binarySHA256", "sandboxImage"},
            "managed runtime pins",
        )
        host["certweaver_kubeadm_runtime_bundle"] = runtime
    if "managedLB" in fields:
        lb = _mapping(settings["managedLB"], {"haproxySHA256", "keepalivedSHA256"}, "managed LB")
        for name in ("haproxy", "keepalived"):
            if not _sha(lb[f"{name}SHA256"]):
                _reject("managed load-balancer executable pins must be SHA-256 digests")
            host[f"certweaver_kubeadm_lb_{name}_sha256"] = lb[f"{name}SHA256"]
    return host


def _addons_inventory(config, profile):
    validate_config(config, for_deployment=True).require_ok()
    spec = config["spec"]
    platform = spec["platform"]
    if (
        spec["mode"] != "existing-kubernetes"
        or platform.get("existingKubeconfig") != "/etc/kubernetes/admin.conf"
        or platform.get("fetchKubeconfig", False)
    ):
        _reject("add-ons require existing-kubernetes mode and the local kubeadm admin.conf")
    cluster_nodes = {node["name"]: node for node in profile["nodes"]}
    operators = platform["nodes"]
    if not operators or operators[0]["name"] != profile["nodes"][0]["name"]:
        _reject("the first add-on operator must be the bootstrap control plane")
    if (
        not any(node["role"] == "worker" for node in profile["nodes"])
        and not profile.get("allowControlPlaneWorkloads", False)
    ):
        _reject("add-ons on clusters without workers require explicit control-plane scheduling")
    if len(profile["nodes"]) == 1:
        for addon in ("certManager", "approverPolicy", "trustManager", "traefik"):
            settings = spec.get("addons", {}).get(addon, {})
            if settings.get("enabled") and settings.get("highAvailability", True):
                _reject("enabled single-node add-ons require explicit single-replica settings")
    for operator in operators:
        node = cluster_nodes.get(operator["name"])
        if node is None or {"connection", "winrmPort", "winrmTransport"} & operator.keys() or (
            operator["address"],
            operator.get("ansibleUser", operator.get("sshUser", "rocky")),
            operator.get("sshPort", 22),
        ) != (
            node["address"], node.get("sshUser", "rocky" if node["os"] == "rocky-10" else "ubuntu"),
            node.get("sshPort", 22),
        ):
            _reject("add-on operators must match reviewed kubeadm node SSH identities")
    return inventory_from_config(config)


def _canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def _reject_templates(value):
    if isinstance(value, str) and any(marker in value for marker in ("{{", "{%", "{#")):
        _reject("Ansible template expressions are forbidden in provisioning inputs")
    if isinstance(value, dict):
        for key, item in value.items():
            _reject_templates(key)
            _reject_templates(item)
    elif isinstance(value, list):
        for item in value:
            _reject_templates(item)


def _private_dir(path, *, create=False):
    if create:
        path.mkdir(mode=0o700)
    details = path.lstat()
    if (
        not stat.S_ISDIR(details.st_mode) or details.st_uid != os.geteuid()
        or stat.S_IMODE(details.st_mode) != 0o700 or path.resolve() != path
    ):
        _reject("state directory must be a canonical mode-0700 directory owned by the controller")


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_file(path, content):
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb"
    ) as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    _sync_directory(path.parent)


def _private_read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or not 0 < info.st_size <= 65536
        ):
            _reject("unsafe private state file")
        data = stream.read(65537)
        if len(data) != info.st_size:
            _reject("private state file changed while being read")
    return data


def _read_identity(path, approval, profile, ha):
    raw = _private_read(path)
    if not _sha(approval) or hashlib.sha256(raw).hexdigest() != approval:
        _reject("the explicit identity approval digest does not match the observed candidate")
    expected = {
        "schema": "certweaver.kubeadm-identity-candidate.v1",
        "status": "OBSERVED_NOT_APPROVED",
        "bootstrapNode": profile["nodes"][0]["name"],
        "bootstrapAddress": profile["nodes"][0]["address"],
        "apiEndpoint": f"https://{profile['loadBalancer']['endpoint']}:{profile['loadBalancer']['port']}",
        "etcdEndpoint": f"https://{profile['nodes'][0]['address']}:2379",
    }
    fields = {*expected, "caCertificateSHA256", "caSPKIPin", "etcdClusterID", "etcdMemberID"}
    if ha:
        fields.add("uploadSecretUID")
    identity = _mapping(json.loads(raw), fields, "observed identity candidate")
    if (
        any(identity[name] != value for name, value in expected.items())
        or not _sha(identity["caCertificateSHA256"])
        or not isinstance(identity["caSPKIPin"], str)
        or not re.fullmatch(r"sha256:[a-f0-9]{64}", identity["caSPKIPin"])
        or any(type(identity[k]) is not int or not 0 < identity[k] < 2**64
               for k in ("etcdClusterID", "etcdMemberID"))
        or (ha and (
            not isinstance(identity["uploadSecretUID"], str)
            or not _UID.fullmatch(identity["uploadSecretUID"])
        ))
    ):
        _reject("the observed identity does not match the approved topology")
    return identity


def _bind_cluster_identity(common, identity, cni_agent):
    common.update({
        "certweaver_kubeadm_ca_certificate_sha256": identity["caCertificateSHA256"],
        "certweaver_kubeadm_expected_ca_pin": identity["caSPKIPin"],
        "certweaver_etcd_expected_cluster_id": identity["etcdClusterID"],
        "certweaver_kubeadm_cni_agent": cni_agent,
    })


def _credentials(ha):
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    token_id = "".join(secrets.choice(alphabet) for _ in range(6))
    secret = "".join(secrets.choice(alphabet) for _ in range(16))
    return {"token": f"{token_id}.{secret}", "key": secrets.token_hex(32) if ha else None}


def _provisioning_hashes(root, include_addons):
    package = Path(__file__).parent
    paths = [root / "ansible.cfg", package / "ssh_host_keys.py", *package.glob("kubeadm*.py")]
    paths.extend((root / "playbooks").glob("kubeadm-*.yml"))
    paths.extend((root / "roles").glob("kubeadm_*/**/*"))
    if include_addons:
        paths.extend((root / "roles").rglob("*"))
        paths.extend((root / "kubernetes").rglob("*"))
        paths.append(root / "playbooks/addons.yml")
    return {
        (
            "python/" + path.name if path.parent == package else path.relative_to(root).as_posix()
        ): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(set(paths))
        if path.is_file() and "__pycache__" not in path.parts
    }


def provision(
    profile, config_path, *, phase, state, approval, addons, root, environment,
    ssh_known_hosts=None,
):
    """Provision a fresh kubeadm cluster or recheck a completed attempt."""
    _reject_templates(profile)
    _mapping(
        profile,
        {"kubernetesVersion", "nodes", "podCIDR", "serviceCIDR", "loadBalancer", "criSocket",
         "cni", "provisioning"},
        "provisioning profile",
        {"allowControlPlaneWorkloads", "kubeProxyMode", "__source_path__"},
    )
    profile = {"kubeProxyMode": "iptables", **profile}
    inventory = preflight_inventory(profile)
    children = inventory["all"]["children"]
    hosts = children["kubeadm_nodes"]["hosts"]
    common = inventory["all"]["vars"]
    common["ansible_ssh_common_args"] = "-o StrictHostKeyChecking=yes"
    lb_type = profile["loadBalancer"]["type"]
    lb_fields = {"type", "endpoint", "port"}
    if lb_type == "managed":
        lb_fields.update(("interface", "vipPrefix", "virtualRouterID"))
    _mapping(profile["loadBalancer"], lb_fields, "loadBalancer")
    ha = lb_type != "none"
    settings = _mapping(
        profile["provisioning"], {"nodes"}, "provisioning",
        {"kubernetesImages", "sshKnownHostsSHA256"},
    )
    ssh_pin = settings.get("sshKnownHostsSHA256")
    if "sshKnownHostsSHA256" in settings and not _sha(ssh_pin):
        _reject("sshKnownHostsSHA256 requires a lowercase SHA-256")
    if ssh_known_hosts is not None and ssh_pin is None:
        _reject("--ssh-known-hosts requires provisioning.sshKnownHostsSHA256")
    if ssh_pin is not None and phase != "plan" and ssh_known_hosts is None:
        _reject("the reviewed SSH host-key file is required via --ssh-known-hosts")
    _mapping(settings["nodes"], hosts, "provisioning nodes")
    for index, node in enumerate(profile["nodes"]):
        _mapping(node, {"name", "address", "role", "os"}, "node",
                 {"sshUser", "sshPort", "lbInterface"})
        host = hosts[node["name"]]
        host.update(_host_inputs(
            node, settings["nodes"][node["name"]], lb_type == "managed", index == 0
        ))
        default_user = "rocky" if node["os"] == "rocky-10" else "ubuntu"
        host["ansible_user"] = node.get("sshUser", default_user)
        host["ansible_port"] = node.get("sshPort", 22)
        host["ansible_connection"] = "ssh"
        host["ansible_python_interpreter"] = "/usr/bin/python3"
        if index == 0:
            for key in ("certweaver_etcdctl_path", "certweaver_etcdctl_sha256"):
                common[key] = host.pop(key)
            for key in ("path", "sha256"):
                common[f"certweaver_kubeadm_api_kubectl_{key}"] = host[f"certweaver_kubectl_{key}"]
    images = None
    if "kubernetesImages" in settings:
        images = _image_policy(settings["kubernetesImages"], settings["nodes"])
        common["certweaver_kubeadm_images"] = images
    cni, cni_review, cni_agent = _cni_stages(profile, config_path.resolve().parent)
    addon_inventory = _addons_inventory(addons, profile) if addons else None
    _reject_templates(addon_inventory)
    if not children["kubeadm_workers"]["hosts"] and not profile.get("allowControlPlaneWorkloads"):
        _reject("clusters without workers require allowControlPlaneWorkloads: true for system DNS")
    common["certweaver_kubeadm_observe_ha_upload"] = ha
    preflight = ["kubeadm-prepare-hosts"]
    if lb_type == "external":
        preflight.insert(0, "kubeadm-endpoint-preflight")
    choice = list(preflight)
    if lb_type == "managed":
        choice.extend(("kubeadm-managed-lb", "kubeadm-endpoint-preflight"))
        bootstrap_name = profile["nodes"][0]["name"]
        bootstrap_proxy = render_managed_load_balancer(profile, bootstrap_name)["haproxy"]
        common["certweaver_kubeadm_lb_bootstrap_config_sha256"] = hashlib.sha256(
            bootstrap_proxy.encode()
        ).hexdigest()
        common["certweaver_kubeadm_lb_ready_config"] = render_managed_load_balancer(
            profile, bootstrap_name, api_readiness=True
        )["haproxy"]
    if ha:
        common["certweaver_kubeadm_endpoint_host"] = profile["loadBalancer"]["endpoint"]
        common["certweaver_kubeadm_endpoint_port"] = profile["loadBalancer"]["port"]
        common["certweaver_kubeadm_endpoint_type"] = lb_type
        common["certweaver_kubeadm_endpoint_node_addresses"] = [
            node["address"] for node in profile["nodes"]
        ]
    start = [*choice, "kubeadm-bootstrap", "kubeadm-observe-identity"]
    end = ["kubeadm-cni"]
    if ha:
        end.append("kubeadm-control-plane-join")
    if children["kubeadm_workers"]["hosts"]:
        end.append("kubeadm-worker-join")
    end.append("kubeadm-revoke-join-credentials")
    after_cleanup = ["kubeadm-verify-endpoint"]
    if lb_type == "managed":
        after_cleanup.insert(0, "kubeadm-activate-lb-readiness")
    finish_plan = [*end, *after_cleanup]
    if addon_inventory:
        finish_plan.append("addons")
    verify_plan = ["kubeadm-verify-cluster", "kubeadm-verify-endpoint"]
    if lb_type == "managed":
        verify_plan.insert(0, "kubeadm-endpoint-preflight")
    if any(
        not (root / "playbooks" / f"{name}.yml").is_file()
        for name in (*start, *finish_plan, *verify_plan)
    ):
        _reject("a required provisioning playbook is missing from this installation")
    subject = hashlib.sha256(_canonical({
        "profile": {k: v for k, v in profile.items() if k != "__source_path__"},
        "cni": [str((config_path.resolve().parent / item["path"]).resolve()) for item, _ in cni],
        "addons": addon_inventory,
        "assets": _provisioning_hashes(root, bool(addon_inventory)),
    })).hexdigest()
    if phase == "plan":
        if ssh_known_hosts is not None and snapshot_ssh_host_keys(
            ssh_known_hosts, hosts, None
        ) != ssh_pin:
            _reject("SSH known_hosts SHA-256 differs from the reviewed profile")
        print(json.dumps({
            "subjectSHA256": subject,
            "topology": {
                "kubernetesVersion": profile["kubernetesVersion"],
                "loadBalancer": profile["loadBalancer"],
                "nodes": [
                    {
                        "name": node["name"], "address": node["address"], "os": node["os"],
                        "role": node["role"],
                        "sshUser": hosts[node["name"]]["ansible_user"],
                        "sshPort": hosts[node["name"]]["ansible_port"],
                        **({"lbInterface": hosts[node["name"]]["certweaver_kubeadm_lb_interface"]}
                           if lb_type == "managed" and node["role"] == "control-plane" else {}),
                    }
                    for node in profile["nodes"]
                ],
                "podCIDR": profile["podCIDR"],
                "serviceCIDR": profile["serviceCIDR"],
                "criSocket": profile["criSocket"],
            },
            "preflight": preflight,
            "prepare": ["kubeadm-prepare-hosts"],
            "begin": start,
            "finish": finish_plan,
            "verify": verify_plan,
            "allowControlPlaneWorkloads": profile.get("allowControlPlaneWorkloads", False),
            "kubeProxyMode": profile["kubeProxyMode"],
            "kubernetesImages": images,
            "sshKnownHostsSHA256": ssh_pin,
            "sshKnownHostsVerified": ssh_known_hosts is not None,
            "cni": {
                "type": profile["cni"]["type"], "stages": cni_review, "agentDaemonSet": cni_agent,
            },
            "executionAuthorized": False,
        }, indent=2))
        return 0

    if phase not in {"preflight", "prepare", "begin", "finish", "verify"}:
        _reject("invalid provisioning phase")
    if sys.platform != "linux":
        _reject("execution requires a Linux Ansible controller")
    executable = shutil.which("ansible-playbook")
    if not executable:
        _reject("ansible-playbook is required")
    with tempfile.TemporaryDirectory(prefix="certweaver-kubeadm-") as temporary:
        work = Path(temporary)
        if ssh_known_hosts is not None:
            snapshot = work / "known_hosts"
            if not _posix_path(str(snapshot)):
                _reject("SSH host-key snapshots require a safe absolute temporary path")
            if snapshot_ssh_host_keys(ssh_known_hosts, hosts, snapshot) != ssh_pin:
                _reject("SSH known_hosts SHA-256 differs from the reviewed profile")
            environment = {
                **environment,
                "ANSIBLE_INVENTORY_ENABLED": "yaml",
                "ANSIBLE_SSH_ARGS": pinned_ssh_args(snapshot),
                "ANSIBLE_SSH_EXECUTABLE": "/usr/bin/ssh",
                "ANSIBLE_LOG_PATH": "",
            }

        if phase in {"preflight", "prepare"}:
            check = phase == "preflight"
            common.update({
                "certweaver_kubeadm_host_preparation_authorized": not check,
                "certweaver_kubeadm_endpoint_authorized": False,
            })
            inventory_path = work / "inventory.yml"
            _private_file(inventory_path, yaml.safe_dump(inventory, sort_keys=False).encode())
            for name in preflight if check else ["kubeadm-prepare-hosts"]:
                print(f"{'Checking' if check else 'Running'} {name}", flush=True)
                result = subprocess.run(
                    [executable, "-i", str(inventory_path), str(root / f"playbooks/{name}.yml"),
                     *(["--check"] if check else [])],
                    check=False, env=environment,
                )
                if result.returncode:
                    return result.returncode
            if check:
                print("Host preflight passed. Cluster operation remains unverified.")
            else:
                print("Host preparation completed. Load any reviewed images before bootstrap.")
            return 0

        state = state.absolute()
        if not _posix_path(str(state)) or state.parent.resolve(strict=True) != state.parent:
            _reject("state directory must have a canonical existing parent and a safe path")
        identity_path = state / "identity-candidate.json"
        record_path = state / "attempt.json"
        completion_path = state / "completed.json"
        completion = _canonical({
            "schema": "certweaver.kubeadm-completed.v1",
            "subjectSHA256": subject,
            "identitySHA256": approval,
        })
        if phase == "verify":
            _private_dir(state)
            try:
                completed = _private_read(completion_path)
            except FileNotFoundError:
                _reject("verify requires an attempt that completed finish successfully")
            if completed != completion:
                _reject("the completed attempt does not match the reviewed subject and identity")
            identity = _read_identity(identity_path, approval, profile, ha)
            _bind_cluster_identity(common, identity, cni_agent)
            common["certweaver_kubeadm_endpoint_authorized"] = True
            inventory_path = work / "verify-inventory.yml"
            _private_file(inventory_path, yaml.safe_dump(inventory, sort_keys=False).encode())
            for name in verify_plan:
                print(f"Checking {name}", flush=True)
                result = subprocess.run(
                    [executable, "-i", str(inventory_path), str(root / f"playbooks/{name}.yml")],
                    check=False, env=environment,
                )
                if result.returncode:
                    return result.returncode
            print("Approved kubeadm cluster, API, kube-proxy mode and DNS verified.")
            return 0

        common.update({f"certweaver_kubeadm_{action}_authorized": True for action in (
            "host_preparation", "lb", "endpoint", "orchestration", "bootstrap",
            "identity_observation", "cni", "join", "credential_cleanup",
        )})
        if phase == "begin":
            _private_dir(state, create=True)
            _sync_directory(state.parent)
            common["certweaver_kubeadm_identity_candidate_path"] = str(identity_path)
        else:
            _private_dir(state)
            record = _mapping(json.loads(_private_read(record_path)),
                              {"subject", "token", "key", "created"}, "private attempt record")
            if (
                record["subject"] != subject or not _TOKEN.fullmatch(str(record["token"]))
                or (not _sha(record["key"]) if ha else record["key"] is not None)
            ):
                _reject("attempt credentials do not match the reviewed profile")
            if (
                type(record["created"]) is not int
                or not 0 <= int(time.time()) - record["created"] < 1800
            ):
                _reject("the attempt's bootstrap credentials are expired or have an invalid time")
            identity = _read_identity(identity_path, approval, profile, ha)
            _bind_cluster_identity(common, identity, cni_agent)
            bootstrap = hosts[profile["nodes"][0]["name"]]
            bootstrap["certweaver_kubeadm_bootstrap_token"] = record["token"]
            if ha:
                bootstrap["certweaver_kubeadm_upload_secret_uid"] = identity["uploadSecretUID"]
            for node in profile["nodes"][1:]:
                hosts[node["name"]]["certweaver_kubeadm_join_configuration"] = yaml.safe_load(
                    render_join(
                        profile, node["name"], record["token"], identity["caSPKIPin"],
                        record["key"] if node["role"] == "control-plane" else None,
                        preloaded_images=images is not None,
                    )
                )
            _private_file(state / "finish-started", _canonical({"identitySHA256": approval}))

        stages = []
        for index, (stage, raw) in enumerate(cni):
            snapshot = work / f"cni-{index}.yml"
            _private_file(snapshot, raw)
            stages.append({**stage, "path": str(snapshot)})
        common["certweaver_kubeadm_cni_stages"] = stages
        inventory_path = work / "inventory.yml"
        _private_file(inventory_path, yaml.safe_dump(inventory, sort_keys=False).encode())
        for name in start if phase == "begin" else end:
            if name == "kubeadm-bootstrap":
                credentials = _credentials(ha)
                _private_file(record_path, _canonical({
                    "subject": subject, "created": int(time.time()), **credentials,
                }))
                hosts[profile["nodes"][0]["name"]].update({
                    "certweaver_kubeadm_init_configuration": render_init(
                        profile, credentials["token"], credentials["key"],
                        image_repository=images["repository"] if images is not None else None,
                    ),
                    "certweaver_kubeadm_upload_certs": ha,
                })
                inventory_path = work / "bootstrap-inventory.yml"
                _private_file(inventory_path, yaml.safe_dump(inventory, sort_keys=False).encode())
            elif name == "kubeadm-observe-identity":
                inventory_path = work / "inventory.yml"
            print(f"Running {name}", flush=True)
            result = subprocess.run(
                [executable, "-i", str(inventory_path), str(root / f"playbooks/{name}.yml")],
                check=False, env=environment,
            )
            if result.returncode:
                print("Provisioning stopped at the failed phase. Inspect the private attempt.")
                return result.returncode
        if phase == "begin":
            observed = hashlib.sha256(_private_read(identity_path)).hexdigest()
            print(f"Review {identity_path} before continuing with --approve-identity {observed}")
            return 0
        record_path.unlink()
        _sync_directory(state)
        inventory_path.unlink()
        del bootstrap["certweaver_kubeadm_bootstrap_token"]
        bootstrap.pop("certweaver_kubeadm_upload_secret_uid", None)
        for host in hosts.values():
            host.pop("certweaver_kubeadm_join_configuration", None)
        endpoint_inventory_path = work / "endpoint-inventory.yml"
        _private_file(endpoint_inventory_path, yaml.safe_dump(inventory, sort_keys=False).encode())
        for name in after_cleanup:
            print(f"Running {name}", flush=True)
            result = subprocess.run(
                [executable, "-i", str(endpoint_inventory_path),
                 str(root / f"playbooks/{name}.yml")],
                check=False, env=environment,
            )
            if result.returncode:
                print("API endpoint finalization failed. Inspect the private attempt.")
                return result.returncode
        if addon_inventory:
            addon_inventory["all"]["vars"]["ansible_ssh_common_args"] = (
                common["ansible_ssh_common_args"]
            )
            addon_path = work / "addons-inventory.yml"
            _private_file(addon_path, yaml.safe_dump(addon_inventory, sort_keys=False).encode())
            print("Running addons", flush=True)
            result = subprocess.run(
                [executable, "-i", str(addon_path), str(root / "playbooks/addons.yml")],
                check=False, env=environment,
            )
            if result.returncode:
                return result.returncode
        _private_file(completion_path, completion)
    return 0
