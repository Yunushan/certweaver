# Deployment modes

| Mode | Cluster lifecycle | Typical target |
|---|---|---|
| `rke2-ha` | Managed | Three-plus Rocky/RHEL-like servers |
| `k3s-ha` | Managed | Smaller edge or constrained HA platform |
| `existing-kubernetes` | Unmanaged | Existing RKE2/Kubernetes/OpenShift cluster |
| `standalone` | None | Linux CA/client hosts |
| `docker` | None | Docker/Podman profiles and integration labs |
| `raw` | None | Explicit host installer tasks |
| `windows` | None | IIS/Windows certificate automation |

Changing mode is declarative, but adapters remain limited to their real upstream target platforms. The CLI rejects invalid combinations.

## Provision fresh Kubernetes with kubeadm

`certweaver kubeadm-provision` provides a staged fresh-cluster workflow for
single-node and stacked-etcd HA topologies. It accepts Rocky Linux 10 and
Ubuntu 26.04 nodes, an external TCP load balancer or managed HAProxy and
Keepalived for HA, and reviewed Cilium, Calico or custom CNI manifests.
Start with the local plan command. See the
[kubeadm profile and qualification requirements](kubeadm-provisioning-design.md).

## Existing Kubernetes: single-node and HA

`existing-kubernetes` installs into an already running cluster; it does not
create, upgrade, or repair that cluster. The configured nodes are Linux operator
hosts used to run the installation, not a declaration of the cluster's
control-plane or worker count. The first operator host performs cluster-wide
chart installation. Its `existingKubeconfig` must point to the intended cluster
and its identity, permissions, Kubernetes/client versions, CNI, storage and
network access must be reviewed separately.

For a single-node development or staging cluster, see
[`existing-kubernetes-single.yml`](../examples/configs/existing-kubernetes-single.yml).
It explicitly sets `highAvailability: false` for cert-manager, approver-policy,
trust-manager and Traefik: each controller, cert-manager webhook and CA injector
uses one replica, and their disruption budgets are disabled. This is not an HA
configuration. An enabled component defaults to the
existing HA values if its flag is omitted; use `true` for the reviewed
multi-replica settings shown in
[`existing-kubernetes.yml`](../examples/configs/existing-kubernetes.yml).
Replica count alone does not establish HA: verify schedulable failure domains,
storage, ingress, disruption behavior and failover against the target cluster.

Kubeadm control-plane nodes are tainted by default. Provide a suitable schedulable
node or explicitly review the cluster's scheduling policy before installing
workloads; CertWeaver does not remove control-plane taints. A supplied kubeconfig
and selected cluster are privileged deployment inputs, and must be validated
before execution. No example grants permission to deploy or asserts that a live
single-node or HA cluster has been qualified.

## Pin cert-manager images

For a reviewed cluster install, set `spec.versions.certManagerImageDigests`
to the exact `sha256:` references for `controller`, `webhook`, `cainjector`,
`startupapicheck`, and `acmesolver`. Supply all five as lowercase digests.
Use a reviewed image index that covers the target architectures or the
matching platform digest for a single-architecture fleet. Verify the digest
against the component repository selected by the chart.

The same cert-manager role consumes these values for RKE2, K3s and existing
Kubernetes. The controller passes the solver image digest to HTTP-01 solver
Pods when it creates them. Chart versions and archive checksums remain
separate inputs. A version update needs a fresh review of the chart, image
digests and rendered values. Omitting the map uses the chart's image defaults.
