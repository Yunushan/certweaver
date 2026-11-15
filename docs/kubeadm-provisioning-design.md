# Kubeadm provisioning: implementation work in progress

CertWeaver includes a staged kubeadm provisioning command for fresh hosts.
Its controller sequence has offline verification. Representative clusters
are still required to qualify it for production use. The
`existing-kubernetes` mode independently installs add-ons into an existing cluster.

## Staged provisioning command

From a Linux Ansible controller with approved SSH host keys and sudo access,
use a reviewed profile and a new, private attempt directory. Run
`certweaver kubeadm-provision plan -c PROFILE.yml` to review the workflow locally.
It verifies the exact CNI bytes and image allowlists and prints the approved
node and endpoint settings, ordered playbooks, subject SHA-256, and each CNI
stage's SHA-256, approved images and CRDs without invoking Ansible.

Start with the [single-node](../examples/kubeadm/single-node.example.yml),
[external-load-balancer HA](../examples/kubeadm/external-ha.example.yml)
or [managed HAProxy and Keepalived](../examples/kubeadm/managed-ha.example.yml)
topology. Add the reviewed provisioning inputs and CNI artifact pins
described below before running the plan.

Use `certweaver kubeadm-provision preflight -c PROFILE.yml` for read-only checks
against the inventory through SSH. It reviews declared package, runtime and CNI
inputs, checks fleet prerequisites and, for external HA, probes the approved
endpoint from every node. It uses Ansible check mode without an attempt directory
or a bootstrap token. On hosts using preinstalled software, it checks the
approved tool file digests and loaded kubelet unit, and checks ownership and
permissions of the existing CRI socket and its parent directories. The
bootstrap node also needs the pinned etcdctl and OpenSSL executables when
native Kubernetes packages will be installed by CertWeaver.
Managed HA preflight checks the installed proxy binaries,
local interface, nonlocal bind configuration, and unused managed VIP and port.
Before the services start, the VIP check covers the inventory hosts.
The preflight does not establish runtime, cluster or failover readiness.

The following commands change the target environment and require authorization.

```sh
certweaver kubeadm-provision begin -c PROFILE.yml --state /private/kubeadm-attempt
certweaver kubeadm-provision finish -c PROFILE.yml --state /private/kubeadm-attempt \
  --approve-identity REVIEWED_IDENTITY_CANDIDATE_SHA256
```

### Bind SSH host keys to the reviewed profile

Obtain the server public keys over an authenticated administrative channel.
Build a protected OpenSSH known_hosts file with the approved inventory IPv4
addresses and keys. For a nonstandard SSH port use the literal address format
`[IP]:PORT`. Cover every control plane and worker in the profile. Record the
file's SHA-256 as `provisioning.sshKnownHostsSHA256`.

```sh
certweaver kubeadm-provision plan -c PROFILE.yml --ssh-known-hosts APPROVED_HOST_KEYS
```

The plan can also display a configured hash without opening the file.
`sshKnownHostsVerified` shows whether planning read and checked the file. Use
the same `--ssh-known-hosts` input for preflight, prepare, begin and finish
when the profile has a pin. Ansible then uses only a private copy of the
verified bytes for server identity, including during optional add-on
installation. This mode connects directly to the declared node addresses,
ignores local SSH configuration and known-hosts fallbacks, and disables reuse
of existing SSH control connections. The normal SSH agent and default client
identity files remain available for user authentication. Configure direct
reachability from the Linux controller before preflight.

Profiles without a pin keep using the controller's strict OpenSSH host-key
checking and its existing configuration. Finish must use the same reviewed
profile as begin. If you upgrade the provisioning code or rotate a host key
during an attempt, inspect the partial state through the recovery procedure
before proceeding.

### Verify preloaded Kubernetes images

Profiles can set `provisioning.kubernetesImages` with a fully qualified
`repository` and a `digests` mapping from every exact image tag to its
lowercase 64-character SHA-256. Generate the tag list with the approved
kubeadm binary using `kubeadm config images list --kubernetes-version VERSION
--image-repository REPOSITORY`. Use the mirror's kubeadm-derived image paths,
including those for CoreDNS and etcd. Review the image manifests and platform
coverage, and retain the digest of each manifest or multi-platform index that
the runtime reports under the reviewed repository.

On hosts where CertWeaver installs the runtime, run `certweaver kubeadm-provision
prepare -c PROFILE.yml` first. This prepares the fresh host fleet, including
declared runtime and native packages. It leaves load-balanced services and
cluster bootstrap for the next phase. Preload the approved images in the
selected CRI so it can resolve both each reviewed tag and its matching digest
reference locally. Control planes require the entire list. Workers require
pause, kube-proxy and CoreDNS. For a managed runtime bundle, set its
`pins.sandboxImage` to the matching digest reference for pause. For a
preinstalled runtime, review its effective sandbox configuration separately.

The bootstrap fleet check and each join compare the approved image list with the
pinned kubeadm binary and verify the tags and digests through the selected CRI
socket. Init writes the reviewed image repository and init and join set
kubeadm's preflight image pull policy to `Never`. Kubelet still consumes
kubeadm's tagged static pod and add-on images. Use immutable mirror tags and
control network fallback and local image updates throughout the cluster's
lifetime. Profiles without this policy continue to use kubeadm's default image
repository and pull policy. CNI manifests and their image digests are reviewed
separately. [Kubeadm image repository configuration](https://kubernetes.io/docs/reference/setup-tools/kubeadm/kubeadm-init/#using-custom-images).

Use the same `--addons-config` file in both phases when installing CertWeaver
add-ons. The file uses the existing-kubernetes schema and must specify
`/etc/kubernetes/admin.conf` on the bootstrap operator, disable kubeconfig
export, and list only reviewed kubeadm nodes with matching SSH identities.
Set `allowControlPlaneWorkloads: true` on clusters without workers so that
kubeadm's CoreDNS can schedule. This includes standalone nodes and stacked-etcd
HA clusters consisting entirely of control planes, whether or not CertWeaver
add-ons are enabled. For a one-node deployment, also select single replicas
for enabled add-ons that expose replica settings.
Before add-on installation, the workflow checks that the Kubernetes API lists
exactly the approved inventory nodes, each with a unique IPv4 /24 inside the
reviewed pod CIDR. The default Kubernetes Service and the CoreDNS Service must
have the IPv4 ClusterIPs kubeadm derives at offsets 1 and 10 from the reviewed
Service CIDR. The workflow then waits for the current CoreDNS Deployment,
kube-proxy DaemonSet and reviewed CNI agent DaemonSet rollouts. Both DaemonSets
must cover the full fleet. The CNI pod template must retain the exact reviewed
image reference for every regular and init container.
The CoreDNS Service must publish TCP and UDP port 53. Kubernetes must also
publish ready IPv4 EndpointSlice targets, with at least one distinct pod for
each available CoreDNS replica and targets on approved nodes in the pod network.
After these API status checks, every joined node checks that the local kube-proxy
reports the approved proxy mode on its loopback-only metrics listener
(`127.0.0.1:10249`). It then queries the CoreDNS Service
on UDP and TCP port 53. The query for `kubernetes.default.svc.cluster.local`
must return the reviewed Kubernetes Service IPv4 address. This exercises the
host-to-ClusterIP DNS path. Pod-to-pod routing, workload DNS and other Service
traffic still require live qualification.

Add a `provisioning.nodes` mapping to the topology with one entry per node name.
Each entry requires a `tools` mapping. For preinstalled Kubernetes binaries,
include `kubeadm`, `kubelet`, `kubectl` and `crictl`, each with an absolute
remote `path` and lowercase `sha256`. For a native signed `packages` bundle
as described below, those four pins come from the bundle and use `/usr/bin`.
The bootstrap node's `tools` also includes pinned `etcdctl` and `openssl`.
The optional `runtime` mapping uses the pinned containerd bundle described
below. Without it, prepare the approved CRI through the host baseline.
Managed HA control planes also require a `managedLB` mapping with
`haproxySHA256` and `keepalivedSHA256` for the preinstalled executables.
Use `cni.approvedImages` for one manifest or `cni.stages` for the ordered
stages documented below. Stage paths are resolved relative to the profile.
The plan prints the CNI agent identity and its image pins for review. Cilium
defaults to `kube-system/cilium` and manifest-based Calico to
`kube-system/calico-node`. Use `cni.agentDaemonSet: {namespace: NAME, name: NAME}`
for a different identity or to select the node agent in a custom bundle with
multiple DaemonSets. A custom bundle containing one DaemonSet uses it by default.
The agent must be declared in the reviewed manifest bytes. This path requires
direct control of the agent manifest and its image pins.

Begin prepares the fleet and runs the selected HA load-balancer steps before
bootstrap. Before changing packages, directories or services, Ansible checks
the entire fleet for active swap and existing Kubernetes, etcd or CNI state.
During preparation, hosts using an already running container runtime must
report CRI RuntimeReady and the systemd cgroup driver before provisioning
continues. If the reviewed package bundle supplies the CRI client, this check
uses that client immediately after installation.
It also checks for at least 1,700 MiB of memory visible to the OS on every node
and two available CPUs on each control plane. Allocate at least 2 GiB of RAM
per node, plus headroom for its intended workloads.
Fleet preflight and the immediate bootstrap recheck inspect the filesystems
that will hold the Kubernetes configuration, kubelet and CNI data, temporary
files and, on control planes, stacked etcd. The managed runtime, native
package and managed load-balancer paths add their installation locations.
Each required filesystem must be writable and have available blocks and,
where counted, inodes. If a directory will be created by provisioning, the
check uses its nearest existing parent. This check runs in Ansible check
mode. Size the actual volumes for the approved images, workloads and etcd
growth separately.
The fleet's sampled clocks must fall within 60 seconds of the time window
measured on the controller. Configure synchronized time on the controller and
nodes before running the check.
The fleet also rejects listening TCP sockets on the kubelet and kube-proxy
ports 10248, 10249, 10250 and 10256. Control planes additionally check API, etcd, controller
manager and scheduler ports 6443, 2379, 2380, 10257 and 10259.
It also verifies cgroup v2, IPv4 forwarding, distinct machine IDs, enforcing
SELinux on Rocky Linux, and enabled AppArmor on Ubuntu. The plan checks that
the pod subnet has one /24 for every node, and that the Service subnet fits
kubeadm's /12 through /28 range. Fleet preflight rejects pod or Service
subnets that overlap any directly attached IPv4 subnet. These prerequisites
are rechecked immediately before bootstrap. On fleets with more than one node,
the check also looks up a kernel route from each approved node address to
every peer without sending packets. Validate packet delivery, the wider routed
address space, and CNI-specific MTU and firewall rules on the real network.
[Kubernetes host requirements](https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/install-kubeadm/#before-you-begin).
After each successful init or join, the workflow enables the validated
kubelet service for startup on subsequent boots.
The endpoint probe resolves IPv4 and rejects addresses that overlap
node, pod, or service addresses. For external HA, it checks TCP reachability
and accepts connection refusal before the API starts. For managed HA, it
requires the VIP listener to accept a connection, exactly one VIP assignment
in inventory, and a control-plane owner on the approved interface and prefix.
This samples ownership per node over a short interval. Finish checks readiness
through the shared endpoint and verifies each HA backend directly on 6443
with the same approved CA before revoking the join credentials. The external
load balancer needs a reviewed TCP forwarding and health-monitor configuration.
Test each backend from the load balancer and exercise failover during qualification.
[Kubeadm HA endpoint requirements](https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/high-availability/).

Begin generates a short-lived token just before bootstrap and saves
`identity-candidate.json` after observing the first control plane. Review
the API endpoint, CA fingerprint, SPKI pin, etcd IDs and, for HA, the upload
Secret UID before supplying the candidate file's exact SHA-256. Finish
checks that the topology and add-on settings are unchanged, installs the
reviewed CNI, joins nodes in sequence, verifies API and etcd health, and
revokes the bound join credentials. The token is valid for 30 minutes from
bootstrap. Keep the state directory on restricted controller storage.
After credential cleanup and the rollout checks pass, the controller removes
its credentials file. A separate check then verifies the API TLS handshake
from every control-plane and worker node against every locally resolved IPv4
address. Each node uses only the public CA whose fingerprint was approved at
bootstrap and verifies the configured API hostname or IP. It refuses to
connect if its TLS context already trusts any other certificate. This step needs
no Kubernetes client credentials. Every node also checks the CoreDNS Service
on both transports. A failed API or DNS check stops the workflow before add-ons.
On managed HA, both dedicated services must be active on every control plane.
HAProxy uses TCP checks for the initial bootstrap, when the approved CA is
unavailable. After joining and credential cleanup, finish verifies the public
CA fingerprint and validates the final configuration on every proxy. It
restarts HAProxy one control plane at a time before optional add-ons. Each
proxy then requires HTTP 200 from `GET /readyz` over TLS for each API backend,
checking the CA and the `kubernetes` DNS SAN generated by kubeadm. These
checks use the default Kubernetes access for `/readyz` and carry no credentials.
Kubernetes client traffic passes through the proxy with end-to-end TLS.
CertWeaver checks the installed configuration and CA and reads the exact
backend addresses, health results and weights through the private local
HAProxy runtime socket. A failure on a standby proxy also stops finish.
Keepalived stays running across the serial proxy restarts. The initial
transition can interrupt short-lived client connections or move the VIP.
Measure takeover, eviction and recovery during live qualification.
A failed or interrupted phase requires inspection and a reviewed recovery
procedure. The command refuses an automatic finish retry to avoid replaying
an ambiguous transition. It does not reset or delete cluster state.

## Recheck a completed cluster

After finish completes, CertWeaver records the provisioning subject and
approved identity digest in a private, credential-free `completed.json`.
To recheck after a reboot or maintenance, use the same profile, implementation,
state directory, approved identity digest and any original `--addons-config`.
If the profile pins SSH host keys, pass the reviewed `--ssh-known-hosts` file as
for the other remote phases.

```sh
certweaver kubeadm-provision verify -c PROFILE.yml --state /private/kubeadm-attempt \
  --approve-identity REVIEWED_IDENTITY_CANDIDATE_SHA256 \
  --ssh-known-hosts /private/approved_known_hosts
```

Verification uses the existing bootstrap administrator kubeconfig and the
approved API CA and etcd cluster ID. It checks stacked etcd membership and
endpoint health, node addresses and readiness, direct HA API backends,
assigned pod CIDRs and Service IPs, and the CoreDNS, kube-proxy and selected CNI
agent rollouts. From every inventory node it checks TLS to each resolved shared
API endpoint, checks the mode reported by the local kube-proxy process, and sends
DNS queries to the CoreDNS Service. For managed HA it
also checks every proxy's running backend pool and samples VIP ownership and
interface placement. The command can be repeated and
does not use bootstrap tokens, join nodes, or apply Kubernetes resources. It
stages temporary verifier files for the read-only checks. An earlier attempt
without a completion record cannot use this command. Workload DNS lookups,
pod routing, failover and the certificate lifecycle still need live exercises.

## Offline building blocks implemented

The internal `certweaver.kubeadm` module validates an initial IPv4 topology,
verifies an operator-provided CNI manifest against its SHA-256 digest, and
renders kubeadm v1beta4 init and CA-pinned join documents in memory. It models
single-control-plane and stacked-etcd HA, external or managed endpoints, both
requested OS families, and Cilium, Calico or custom manifest selections.
Bootstrap and join set the approved node address in the kubelet configuration,
including on multi-interface hosts. Join also binds the CRI socket to inventory.
The manifest digest verifies the supplied bytes only: it does not establish
publisher provenance, image integrity, CNI compatibility or safe content.
Synthetic single-node and HA init, control-plane join, and worker join documents
have also passed `kubeadm config validate` with the upstream v1.34.0 Linux
binary after checking its published SHA-256. This confirms configuration API
acceptance for that tool version, not host, CNI, runtime or cluster operation.

The CLI can also render a preflight inventory on its own. Generated
documents contain bootstrap credentials and must not be logged or stored in
unprotected files. The modeled versions and OS names are not a statement of
tested compatibility. On a cluster without workers, `allowControlPlaneWorkloads: true`
sets `nodeRegistration.taints: []` on bootstrap and every control-plane join.
By default kubeadm applies its control-plane taint, and profiles with workers
retain that isolation. Allowing workloads on control-plane nodes shares their
CPU, memory and storage with application pods. See
`examples/kubeadm/single-node.example.yml` for the setting. Live qualification
still needs to verify scheduling, CNI behavior and resource sizing.
The full acceptance boundaries below remain open.

The separate `kubeadm-preflight.yml` playbook is a read-only early host check,
not an installer or a complete readiness assessment. Each `kubeadm_nodes`
inventory host must provide `certweaver_kubeadm_expected_os` (`rocky-10` or
`ubuntu-26.04`) and `certweaver_kubeadm_expected_address`. It verifies the
observed OS, architecture, systemd, assigned IPv4 address, inactive swap, and
absence of selected Kubernetes, etcd and CNI state. The preflight and locked
bootstrap and join helper allow the package-created static-pod directory and
three specific zero-byte package markers. Every directory and marker must
have the expected type, ownership and permissions. Host preparation protects
known packaged directories shipped with group write enabled. It uses the
same per-node lock as bootstrap and join, checks all candidate directories
before changing permissions, and refuses existing cluster data. Additional
network, runtime,
artifact and cluster-identity checks remain necessary before provisioning.
The bootstrap and join prototypes additionally run a read-only minimum runtime
preflight: the approved CRI path must be canonical, every parent must be a
root-owned directory without group or other write permission or symlinks, and
the root-owned Unix socket must not be world-writable. Consequently a symlinked
path such as `/var/run/...` must be replaced with its canonical `/run/...` path.
IPv4 forwarding must already be enabled, and the initial profile requires cgroup v2.
The prototypes also require a pinned `certweaver_kubeadm_crictl_path` and
`certweaver_kubeadm_crictl_sha256`; they use the selected endpoint to require
the CRI `RuntimeReady` condition and a `SYSTEMD` cgroup driver from the CRI
`RuntimeConfig` RPC before mutation. This initial path rejects runtimes that
do not implement that RPC, including older containerd 1.x versions, even when
their Kubernetes version supports a fallback. `NetworkReady` can be false until
a CNI is installed. Check mode does not run the CRI probe. These checks
have been exercised with upstream crictl v1.34.0 against an isolated mock CRI
v1 server, including ready and unready responses; this is not live runtime
qualification. The optional test requires `CERTWEAVER_TEST_CRICTL` and the
test-only Python `grpcio` package. The checks do not configure the host or
establish runtime provenance, atomic socket identity between inspection and
connection, firewall reachability, or the effective kubelet configuration on a
running cluster. Socket group membership must be reviewed separately.
Those remain required before production use. The Kubernetes
[runtime prerequisites](https://kubernetes.io/docs/setup/production-environment/container-runtimes/)
describe IPv4 forwarding and the need to align cgroup drivers.

Before bootstrap, the prototype checks all inventory nodes for the selected
host and runtime prerequisites and requires initialized, distinct machine IDs.
It also requires operator-supplied paths and SHA-256 digests for kubeadm and
kubelet on every node; the pinned executables must report the exact selected
Kubernetes version. This initial profile does not accept otherwise supported
version skew. The binary check is repeated before each bootstrap or join.
It checks that the loaded systemd kubelet unit has one `ExecStart` pointing to
the approved kubelet path and that no daemon reload is pending. This does not
prove package provenance, effective kubelet arguments, environment safety or
that the checked file and service remain unchanged before execution. Check
mode checks the loaded unit but does not execute the binary version commands.
It rejects a restricted Ansible host selection rather than bootstrapping only
part of the stated fleet. Machine IDs are not printed; uniqueness does not
prove host identity, hardware independence, or network reachability. The fleet
checks do not make the later bootstrap atomic with respect to external changes.
Check mode does not query CRI readiness and cannot establish fleet readiness.
The prototype also reviews the selected CNI stages, checksums and declared image
pins before bootstrap. CNI apply re-reads and revalidates its inputs; the early
review does not guarantee that files or operator inputs remain unchanged, and
neither review establishes vendor provenance, compatibility, or connectivity.

For an initial inventory, adapt `examples/kubeadm/preflight.example.yml`
and run `certweaver kubeadm-preflight-inventory -c PROFILE.yml > inventory.yml`.
This command only validates the profile shape and emits inventory; it does not
read or verify the CNI manifest, contact hosts, or authorize deployment. The
example addresses, path and digest are placeholders and cannot be deployed.
The inventory can be reviewed before separately running the preflight playbook
against approved hosts. Host key verification and appropriate SSH credentials
remain the operator's responsibility.

## Verify staged Kubernetes packages offline

Run `certweaver kubeadm-verify-packages --help` on a POSIX controller with
GnuPG's `gpgv`. The command consumes local files and writes a JSON report to
stdout. It requires an approved binary OpenPGP public keyring, the full primary
signer fingerprint, and the SHA-256 of the approved `InRelease` for Ubuntu or
`repodata/repomd.xml` for Rocky. The staged Ubuntu directory contains
`InRelease`, `Packages.gz`, and the named architecture's packages. The Rocky
directory contains the detached `repodata/repomd.xml.asc`, the signed index's
referenced primary gzip file, and the architecture's packages.

Pass the OS, architecture, exact Kubernetes version and five
`--package NAME=VERSION` arguments for kubeadm, kubelet, kubectl, cri-tools
and kubernetes-cni. Include the distribution package release and any nonzero
epoch. The verifier checks the signature against the approved signer and
checks the signed metadata, index, architecture, exact versions, and every
selected archive's size and SHA-256. Review the key and snapshot through the
project's trust process before approving their pins. The JSON records byte
verification at the time it ran.

### Prepare the verified packages on the fleet

The internal `kubeadm-prepare-hosts.yml` playbook accepts
`certweaver_kubeadm_packages` in inventory or reviewed host variables. The
mapping contains `directory`, `keyring`, `signingFingerprint`,
`metadataSHA256`, `versions` keyed by the same five package names, and
`binarySHA256` keyed by `kubeadm`, `kubelet`, `kubectl`, and `crictl`.
Use absolute controller paths and supply the approved binary digests for
each OS and architecture. The observed Ansible architecture selects the
matching package records. Check mode validates host facts and the declared
controller bundle. A future execution requires explicit
`certweaver_kubeadm_host_preparation_authorized: true` and the complete fleet.

The transaction rechecks each privately staged archive and its native
identity, and accepts existing packages only at the exact reviewed version.
Ubuntu requires a clean dpkg database and an offline apt simulation containing
exactly the missing packages, then installs the staged files with dpkg.
Rocky verifies package signatures using the host's preapproved RPM keyring and
uses an install-only transaction with a native simulation first. Both verify
installed package identities and binary digests. The playbook reloads unit
definitions and checks the kubelet executable and version. Native package
scriptlets run as designed by the signed packages.

Supply the native package dependencies through the reviewed host baseline.
An interrupted package-manager transaction requires inspection and recovery
using the native tools. The playbook accepts already prepared hosts with no
package mapping and checks or protects their package-created directories.

### Prepare containerd from a pinned bundle

On a fresh host, the same internal playbook can stage and prepare a managed
containerd 2.4+ runtime with runc. Set `certweaver_kubeadm_runtime_bundle` in
reviewed host variables using the following fields.

| Field | Required value |
| --- | --- |
| `architecture` | `x86_64` or `aarch64`, matching the target node |
| `directory` | Absolute canonical controller directory containing the three regular files named below |
| `pins.containerdVersion` | Exact stable containerd 2.4 or later 2.x version, without the `v` prefix |
| `pins.runcVersion` | Exact stable runc 1.x version, without the `v` prefix, approved with the selected containerd build |
| `pins.binarySHA256` | Lowercase SHA-256 for `containerd`, `containerd-shim-runc-v2`, and `runc` |
| `pins.sandboxImage` | Fully qualified sandbox image pinned with `@sha256:...`, approved for the node architecture and Kubernetes version |

Use the canonical `certweaver_kubeadm_cri_socket` value
`unix:///run/containerd/containerd.sock`. Supply the verified native package
bundle or a pinned preinstalled `crictl`. Obtain and review the upstream
release archives, signer or attestation evidence, and sandbox image before
deriving the binary pins. The runtime playbook checks the approved binary
bytes and native ELF architecture. It does not download dependencies or
verify publisher attestations. [Upstream containerd installation](https://github.com/containerd/containerd/blob/v2.4.2/docs/getting-started.md).

The playbook verifies all declared bundles in check mode. Authorized host
preparation also checks the actual daemon, shim and runc release outputs and
the effective containerd v4 configuration before installing files. It
configures systemd cgroups, a local root-owned CRI endpoint, CNI paths, the
pinned sandbox image, and SELinux support on Rocky Linux. It requires cgroup
v2, IPv4 forwarding, enforcing SELinux with the runtime file-label policy on
Rocky Linux, and enabled AppArmor on Ubuntu. Prepare those prerequisites
through the reviewed OS baseline. This path does not edit firewall, swap,
kernel settings or security policy.

The transaction refuses foreign runtime files, unit overrides and pre-existing
Kubernetes state, then checks the exact running systemd process and probes
the CRI with the pinned client. An exact retry on a fresh node can complete a
partial file installation. It will not overwrite a changed file or restart a
running runtime to reconcile differences. For an interrupted service start
that leaves a socket or conflicting state, inspect the service manually.
Operator-managed runtimes remain an option through the separate preflight
checks. Live systemd, kernel policy, sandbox pulls, runtime recovery, and CNI
connectivity on both distributions still require host qualification.

For the managed HA topology, `examples/kubeadm/managed-ha.example.yml` illustrates
the required IPv4 VIP, prefix, VRRP ID, interface and dedicated API port.
`certweaver kubeadm-lb-config -c PROFILE --node NAME --component haproxy` (or
`keepalived`) renders a configuration locally. The internal
`kubeadm-managed-lb.yml` prototype first checks every control-plane host, then
serializes initial installation under the shared transition lock. It requires
explicit authorization, pinned preinstalled binaries, a preconfigured nonlocal
bind setting, and unused dedicated paths, services and port. It deliberately
requires fresh dedicated paths. The Keepalived service uses a private
systemd-managed runtime directory for both PID files and keeps the rest of
`/run` read-only inside the service. The
three example configurations passed Ubuntu Keepalived 2.3.4's configuration
checker in a disposable internal-network container with a stand-in systemctl;
this did not run VRRP or test the actual service. Live VRRP failover and
recovery, SELinux behavior, package compatibility and end-to-end testing on
both operating systems remain required. The optional direct validator test
uses `CERTWEAVER_TEST_KEEPALIVED` and `CERTWEAVER_TEST_KEEPALIVED_INTERFACE`.
The install prototype refuses a missing or unsafe systemctl and uses a strict
configuration validator: a skipped file, disabled tracking script, warning or
nonzero checker exit fails installation. It does not establish that tracking
works under the target systemd and SELinux policies.
An interrupted installation or rejected configuration can leave a dedicated
directory or configuration file behind. A subsequent run refuses this state;
safe inspection and recovery require a separately reviewed procedure.

An internal `kubeadm_bootstrap` role and helper implement a first bootstrap
operation for an explicitly authorized fresh node. The internal
`kubeadm-bootstrap.yml` prototype uses the shared lock and binds canonical init
configuration to the approved topology.
They check a pinned executable and version, refuse
existing state and concurrent runs, validate the configuration, and suppress
bootstrap output. Synthetic tests cover private temporary configuration and
normal failure cleanup. A forced process termination can leave a root-only
temporary directory in `/run`. Interrupted runs require operator inspection.

The separate internal `kubeadm-observe-identity.yml` prototype can record a
candidate after bootstrap, under the shared transition lock. It derives the
SHA-256 fingerprint of the CA certificate, the kubeadm SPKI pin, and the initial
etcd cluster and member IDs, using explicitly pinned tools and local mutual TLS.
The operator must supply an absolute, unused candidate filename in a private
controller-owned directory. The file is created once with mode `0600` and is
marked `OBSERVED_NOT_APPROVED`; it never authorizes a join. An operator must
independently verify the candidate and explicitly provide approved values to
the subsequent health and join steps. Synthetic tests do not establish trust
in a live bootstrap host, its CA, its etcd service, or the operator's channel.

The internal `kubeadm_join` role and shared helper accept a JSON envelope with
the join configuration and separately supplied expected node name, address,
role, endpoint and CA SPKI pin. The helper rejects unpinned discovery and role or
identity mismatches before calling kubeadm. The prototype requires the
separate credential cleanup step after the joins. Interruption recovery and
live qualification remain open.

An internal `kubeadm_etcd_health` role checks a pinned etcdctl binary and
compares linearizable local membership with a separately supplied cluster ID
and exact member-to-HTTPS-endpoint mapping before contacting the approved
peers. It then requires every expected endpoint to report the correct member
identity, a common leader, and healthy consensus. It has only been tested
against synthetic etcdctl output.
In check mode it does not query etcd or establish health. A real endpoint
health probe makes a linearizable consensus request; it is not a substitute
for a backup, failover test, or independently established cluster identity.

The internal `kubeadm_api_health` role checks an explicitly pinned kubectl,
protected kubeconfig, API endpoint and SHA-256 fingerprint of the CA
certificate in DER form. It checks the API server version and node identity,
with separate `registered` and `ready` phases for before and after CNI setup.
The CA certificate fingerprint used here is distinct from kubeadm discovery's
SPKI pin; both must be obtained and approved from the intended cluster. This
role is not qualified against a live API server. In check mode it does not query
the API or establish readiness.

The internal `kubeadm-control-plane-join.yml` prototype sequences control-plane
joins one at a time, checking each existing control-plane node is Ready and
etcd membership is healthy before each join, then checking the new node is
Ready and expanded etcd membership is healthy afterward. Ready is not proof
of end-to-end CNI connectivity. Cooperating
controllers acquire an exclusive lock on the bootstrap host for each transition.
The lock is owner-checked and is not automatically broken if a controller is
interrupted. Before any manual recovery, an operator must establish that no
controller is active and inspect the cluster and lock state; no automatic lock
deletion or cluster reset is provided. The lock does not fence non-cooperating
actors and is unavailable if the bootstrap host is down. The sequence and lock
have been tested with synthetic Ansible roles. The CLI calls these plays
after the explicit identity review. Failure recovery and live qualification
remain open.

The internal `kubeadm-worker-join.yml` prototype uses the same lock, requires
all approved control planes to report Ready and etcd membership to be healthy,
then checks each newly joined worker for Ready before proceeding. Node Ready
alone does not prove pod-to-pod networking or certificate workflows. The worker
sequence has only been exercised with synthetic Ansible roles and must not be
used as a supported installation path until the remaining controls are complete.

The internal `kubeadm-revoke-join-credentials.yml` prototype verifies that
all inventory nodes are Ready and approved etcd membership is healthy under
the shared lock. It then verifies and revokes the explicitly supplied
bootstrap token against the pinned API. HA also requires the approved UID of
the `kubeadm-certs` upload Secret, recorded for this run before starting
the joins. The token enters through protected Ansible input and stdin.
Deletion requires that the observed UID and resource version still match.
Already-absent credentials satisfy cleanup, and the operation checks that each
specified credential is absent before reporting success. A conflict or partial
failure requires inspection and an explicit rerun. Credential cleanup leaves
already-issued node certificates valid for normal operation.

The internal `kubeadm-cni.yml` prototype accepts an operator-reviewed,
locally supplied manifest for the selected Cilium, Calico or custom CNI. It
checks the exact manifest SHA-256 and requires its explicit pod-container images
to match an approved digest-pinned image set before submitting the manifest to
the pinned API under the shared lock. A successful apply and Node Ready do not
prove CNI connectivity. The scanner cannot establish artifact provenance or
identify images generated indirectly by arbitrary custom controllers. The
full image reference must appear in the approved list, including any version
tag preceding its digest. Kubernetes uses the digest to pull the image when
both are present. The prototype can submit up to eight separately pinned
stages and waits for each
stage's CRDs to become Established and appear in API discovery before the next
stage. Each submission uses a fresh private kubectl discovery cache. Kubernetes
[documents CRD establishment and discovery](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/).
It validates all stage bytes and explicit image lists before applying the
first stage. A custom resource whose CRD is in the bundle must use a served
version and appear in a later stage, after that CRD is established and
discoverable. It does
not provide rollback after partial apply. No CNI versions, vendor manifests,
image sets, or OS/version combinations have yet been live-qualified. Operators
must independently review those inputs and not treat the prototype as a
production installation path.

For staged inputs, `certweaver_kubeadm_cni_stages` is an ordered list of
mappings with exactly `path`, `sha256`, and `approvedImages` fields. A CRD-only
stage may use an empty image list, but the complete sequence must include at
least one approved digest-pinned pod image. The controller reads each path and
captures the verified bytes before any cluster mutation. An omitted stage list
uses the existing single-manifest path, checksum, and approved-image inputs.

## Review the CNI inputs

Choose a CNI release that supports the exact Kubernetes version, OS kernel and
architecture of the fleet. Align IPAM with the approved pod CIDR and retain the
kubeadm-managed kube-proxy. The profile defaults to `kubeProxyMode: iptables`.
Choose `kubeProxyMode: nftables` for Kubernetes v1.33 or newer when the selected
CNI and host baseline support it. Preflight requires Linux 5.13 or later
and `nft` 1.0.1 or later. Review the host firewall policy and qualify
NodePort reachability and address selection. The selected proxy mode
is included in the plan and bound to the kubeadm init configuration.
[Kubernetes Service proxy modes](https://kubernetes.io/docs/reference/networking/virtual-ips/).

The selected CNI DaemonSet must use host networking so its agent can start
before pod networking. Its scheduling rules must admit every approved node.
Planning rejects common incompatible settings, including a Windows-only node
selector, a control-plane-only selector on a fleet with workers, and a fixed
node name on a multi-node fleet. Review other selectors and required affinity
against the actual node labels. On profiles retaining the control-plane taint,
the DaemonSet must tolerate `node-role.kubernetes.io/control-plane:NoSchedule`.

| CNI | Input to review |
| --- | --- |
| Cilium | Render the verified Helm chart with `ipam.mode=kubernetes`, `kubeProxyReplacement=false`, IPv4 enabled and IPv6 disabled. Use `operator.replicas=1` on a single node. On HA, choose a replica count and scheduling rules that suit the number of eligible nodes. Export the YAML and record every full image reference. |
| Calico | Stage the Kubernetes datastore CRDs first, then the manifest-based workload. If supplied, the explicit IPv4 pools must fit in the approved pod CIDR. For nftables, set `FELIX_NFTABLESMODE` to `Enabled` or `Auto` on a release supporting that setting. Keep Felix eBPF service handling disabled. |
| Custom | Supply the exact reviewed manifests in dependency order. Review IPAM, kube-proxy compatibility, kernel settings and images created by custom controllers. |

[Cilium Helm installation](https://docs.cilium.io/en/stable/installation/k8s-install-helm/)
and [Calico on-premises installation](https://docs.tigera.io/calico/latest/getting-started/kubernetes/self-managed-onprem/onpremises).

## Requested initial scope

- One control plane or an HA control plane with stacked etcd and optional worker
  nodes, initially targeting Rocky Linux 10 and Ubuntu 26.04 LTS.
- HA with either a separately managed API load balancer or CertWeaver-managed
  HAProxy and Keepalived. Single-node operation must not be described as HA.
- Cilium, Calico and an operator-supplied verified CNI manifest are requested.
  Exact versions, immutable artifact digests, configuration, API compatibility,
  image inputs and support decisions are required for each selected path.
- The existing add-on and adapter installation paths, with explicit single-node
  versus multi-replica controller settings and independently reviewed inputs.

## Required implementation and acceptance boundaries

1. Define a typed topology and reject duplicate node identities, unsupported
   operating systems or architectures, invalid CIDRs, unsafe endpoint/port
   collisions, even or undersized HA control-plane sets, and ambiguous node
   roles. Model control-plane and worker nodes separately; do not infer cluster
   topology from the number of operator hosts.
2. Specify and verify exact Kubernetes, container-runtime, package-repository,
   signing-key, image and CNI identities. Validate systemd/cgroup-driver
   compatibility, swap, required kernel settings, SELinux or AppArmor, time,
   DNS, storage and host networking on both selected operating systems. Never
   disable certificate validation, signature checks, SELinux or firewall policy
   to make installation pass.
3. For HA, verify the approved load-balancer endpoint and each backend before
   changing control-plane nodes. A co-located proxy must not collide with the
   API server's local bind address. Ensure firewall policy covers the actual
   topology and selected CNI without opening administrative ports globally.
4. Generate kubeadm configuration using the supported API for the selected
   Kubernetes release. Bind certificate SANs, advertise addresses, CRI socket,
   pod/service networks and control-plane endpoint to validated inputs. Treat
   bootstrap tokens, CA pins and certificate-upload keys as secrets: no command
   line exposure, logs, diffs, persisted world-readable files, or unverified
   discovery. Limit secret lifetimes, clean temporary files and revoke tokens.
5. Fail before mutation on partial, foreign or ambiguous existing cluster state.
   Verify cluster and node identity on rerun; never run `kubeadm reset` or delete
   cluster data automatically. Sequence control-plane joins with authenticated
   API, node and etcd-quorum checks; register workers separately and verify node
   readiness and CNI before add-ons. Check mode must not claim readiness or
   execute mutating bootstrap commands.
6. Define safe, version-aware upgrades, disruption budgets, drains, backups,
   restore, rollback limitations and failure recovery. No implicit downgrade or
   unsupported version skip. Require independently recoverable etcd and PKI
   material and explicit authorization before fault or recovery exercises.
7. Test config rejection, inventory and command rendering, secret redaction,
   checked partial-state handling, idempotent rerun, node identity, failover,
   serial ordering, all package resources, and actual role behavior with
   isolated fixtures. Validate pinned CNI and add-on charts offline. Qualify
   clean install, rerun, update, recovery, API failover and consumer certificate
   lifecycle on real single-node and HA clusters for both selected OS families.

The official Kubernetes documentation describes the [kubeadm HA
prerequisites](https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/high-availability/),
[configuration API](https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/),
and [network ports](https://kubernetes.io/docs/reference/networking/ports-and-protocols/).
Compatibility and security properties must be rechecked against the actual
chosen Kubernetes, runtime, CNI and operating-system versions.
