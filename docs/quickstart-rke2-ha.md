# RKE2 HA quick start

The examples target a fresh cluster. Review the dated
[platform baseline and ingress ownership contract](platform-baseline.md) first.
An existing 1.33 cluster needs reviewed sequential minor upgrades and an ingress
migration plan; the new example is not a direct upgrade instruction.

1. Provision three clean Rocky Linux 9 hosts with static addresses, synchronized time, forward/reverse DNS, and distinct failure domains where possible.
2. Reserve an unused floating VIP on the same subnet as the three managed server addresses. Confirm the prefix and that the network permits unicast VRRP.
3. Copy `config/certweaver.example.yml`, then replace the addresses, prefix, DNS names, SSH user, interface names, management CIDRs, and ingress CIDRs. A per-node interface overrides the shared interface. The load-balancer role checks that the reviewed node address and prefix are present on that interface before installing its packages or configuring services.
4. Generate the RKE2 token, Keepalived auth, and S3 snapshot configuration files under `secrets/`, relative to the copied YAML. Use the repository's eight-character hexadecimal Keepalived example. Follow `docs/operations.md` for the S3 file format and the operator-approved SELinux prerequisite.
   For a fresh deployment where RKE2 generates the CA, give the controller
   the short server password. Peer nodes receive the CA-pinned token from the
   bootstrap server over SSH after startup. CertWeaver matches the
   credential, including the CA pin when the controller input is already
   a secure token. Keep the server token paired with its etcd backup in
   restricted custody. [RKE2 server tokens](https://docs.rke2.io/security/token).
5. Run `certweaver validate`, `certweaver doctor`, `certweaver plan`, then `certweaver deploy`.
   RKE2 uses each inventory IPv4 address for the Kubernetes node and the
   API server's advertised address. After reconciling a server, CertWeaver
   checks that its Kubernetes Node reports exactly that internal address.
   Before reconciling an existing cluster with different internal addresses,
   review the routing and maintenance impact. [RKE2 server settings](https://docs.rke2.io/reference/server_config).

   Before running add-ons with the managed load balancer, the playbook checks
   that the full fleet sees one VIP owner on the approved interface and
   prefix. Each server must reach the registration frontend and verify
   readiness over TLS at the shared Kubernetes API. The local and shared
   API must present the same system namespace identity across the fleet.
   The VIP owner also checks TLS, API readiness and that identity on each
   inventory backend directly on port 6443. A listener that accepts TCP
   but cannot serve these requests blocks add-on installation.
   Qualify failover, timed recovery, and access from the management network
   separately during staging.
6. Install Prometheus Operator, enable `addons.monitoring.prometheusRules`, and reconcile add-ons. Review and apply an issuer manifest with the intended solver or internal CA settings; reserved issuer automation flags remain false.
7. Verify nodes, off-host snapshots, restore, HA failover, webhook availability, approval policies, alert delivery, and certificate issuance in staging. Collect and review the evidence bundle before production approval.

Use an Ansible Vault/SOPS-backed workflow instead of ordinary local secret files in CI.

## Record HAProxy backend transitions during staging

Run the sampler as root on each managed HAProxy node that could own the VIP.
Repeat the backend flag for every reviewed RKE2 server, using the names from
the approved inventory. Set a sample count and interval that cover the
approved baseline, fault, and recovery window.

~~~sh
sudo /usr/local/sbin/capture-certweaver-api-backends \
  --observer rke2-staging-01 \
  --backend rke2-staging-01 --backend rke2-staging-02 --backend rke2-staging-03 \
  --samples 120 --interval 1 > haproxy-rke2-staging-01.jsonl
~~~

The sampler reads a private, user-level HAProxy runtime socket. Each
JSON line contains UTC sample times, routing state and last check status
for each approved API backend, failed check and down-transition counters,
and time since the last state change. Keep the output and the exact rendered
HAProxy configuration in the restricted evidence store. Align the timestamps
with the VIP owner and authenticated client observations. Retain output from
all nodes if VIP ownership changes and record any collector failure or
HAProxy restart so a partial capture is apparent.

The default HAProxy checks cover TCP listener reachability. Enable the API
readiness policy below to qualify failed-member removal when the API still
accepts TCP but fails its readiness check.

### Enable authenticated Kubernetes API readiness checks

For a fresh staged RKE2 fleet, freeze the VIP DNS name under
`spec.platform.vip.dnsName` before the installation run. Once the cluster is
running, prepare a separate JSON policy with the exact SHA-256 digests of
the server and client CA PEM files and a separate SHA-256 of the client PEM
for each inventory server. Use the frozen VIP DNS name. The initial
installation and the later activation can use the same assessment and base
YAML. Each uses a separately approved inventory and execution digest.

~~~json
{
  "serverName": "api.staging.example.org",
  "serverCaSHA256": "<sha256-of-reviewed-serving-ca-pem>",
  "clientCaSHA256": "<sha256-of-reviewed-client-signing-ca-pem>",
  "clientPEMSHA256": {
    "rke2-staging-01": "<sha256-of-first-client-pem>",
    "rke2-staging-02": "<sha256-of-second-client-pem>",
    "rke2-staging-03": "<sha256-of-third-client-pem>"
  }
}
~~~

After the initial bootstrap has generated and verified the cluster trust,
use the separately reviewed certificate issuance procedure. Issue one
client-auth-only leaf per proxy with CN `certweaver-haproxy-readyz-NODE_NAME`
and no organizations. Request a short lifetime. The verifier requires a
valid signing chain, at least one hour remaining and a total lifetime of
at most 30 days. Bind the named **User** subjects through RBAC to a ClusterRole
with only `verbs: [get]` and `nonResourceURLs: [/readyz]`. Verify the user
cannot read Kubernetes objects or alter policy. Ordinary authenticated
discovery permissions may still apply. Never use the admin or server
certificate as the probe credential.

Provision the reviewed CA PEM files and each proxy's own client certificate
followed by its unencrypted private key in `/etc/haproxy/certweaver-readiness`.
The directory must be root-owned mode 0700, and each file root-owned mode
0600. Use `SHA256.ca.pem` for the CA files and `SHA256.client.pem` for the
client PEM, with the exact lowercase digest replacing SHA256. Retain the
previous unexpired artifacts during rotation. This feature verifies supplied
credentials and changes HAProxy configuration. Issuance, file distribution,
renewal scheduling and expiry alerts remain operator-managed.

In a protected directory, render the activation inventory from the frozen
base YAML and the separate readiness policy. Review that inventory, including
all proxy-specific pins. Run the staging checker with the activation selector,
the same committed source and verified provenance, the reviewed host keys,
and the existing staging directory.

~~~sh
certweaver render-inventory -c BASE.yml -o ACTIVATION-INVENTORY.yml \
  --rke2-readiness-config READINESS.json
certweaver staging-check STAGING_DIR --rke2-readiness \
  --config BASE.yml --inventory ACTIVATION-INVENTORY.yml \
  --rke2-readiness-config READINESS.json \
  --source-checkout SOURCE --provenance-inputs PROVENANCE.json \
  --ssh-known-hosts KNOWN_HOSTS --json
~~~

Record its scope digest and execution, deployment and SSH pins in the
dedicated run plan. Once the reviewed package and separate run decisions
have been issued, use the approved launcher and a new private evidence
directory during the authorized window.

~~~sh
certweaver deploy -c BASE.yml -i ACTIVATION-INVENTORY.yml \
  --rke2-readiness --staging-directory STAGING_DIR \
  --rke2-readiness-config READINESS.json \
  --source-checkout SOURCE --provenance-inputs PROVENANCE.json \
  --authority-config AUTHORITY.json --run-plan ACTIVATION-RUN.json \
  --ssh-known-hosts KNOWN_HOSTS --staging-evidence-dir NEW_EVIDENCE_DIR
~~~

The dedicated playbook validates those files, observes the existing VIP and
cluster identity, and checks every backend from every proxy using its own
mTLS readiness identity before changing any configuration. Then it reconciles
HAProxy one proxy at a time and requires each backend to report Layer 7 UP
before proceeding to the next proxy. Client traffic stays TCP/TLS passthrough.
Registration, ingress, RKE2 configuration and add-ons retain their current
settings during this activation. Preserve the approved configuration and
inventory, exact playbook targeting, known hosts, receipt and transcript.
For each proxy the controller computes SHA-256 from the rendered bytes it
installs. The readiness role checks the installed bytes before and after a
reload and records that SHA-256 only after both verification and reload have
succeeded. The transcript pairs the verified fingerprint with the healthy
backend pool. Use that digest to compare the exact configuration captured
for HA-04. Retain the bytes separately for independent replay.

To rotate, stage the new private files under new digests and reconcile with
updated pins before the old leaf expires. A failed reload or failed per-proxy health gate stops the serial play. Retry after inspecting the running proxy and config. A reload
receipt is recorded only after the service command and post-reload check succeed.
An existing 40-character reload marker causes one verified reload on each
proxy during the next authorized activation, which replaces the marker with
the new SHA-256. The final fleet gate requires every proxy to observe the
approved backend set UP with Layer 7 health. Rehearse a failed or interrupted
rotation on staging before relying on it for production, and preserve the last
valid reviewed configuration and key for the authorized rollback window.

[Kubernetes client CSR signer](https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/#kubernetes-signers)
and [HAProxy HTTP health checks](https://docs.haproxy.org/2.8/configuration.html#http-check%20connect).

### Replay the HA-04 fault evidence

Reserve a separate HA-04 run after authenticated readiness activation. Review
one policy JSON containing the frozen base configuration SHA-256, exact node
addresses and API VIP, approved DNS name, server CA and proxy client PEM pins,
kube-system namespace UID, exact rendered configuration SHA-256 for each proxy,
the authorized target for each fault, and the sampling, removal, reinsertion,
request and client failure budgets.
Before approving the staging scope, the objective owners must record the HA-04
limits in the assessment. Keep the normal availability and other component
targets in their respective objective text. Add one line for each field below
to the specified objective's `target`. Each line uses
`HA-04 FIELD=INTEGER` with the exact value from the fault policy.

| Approved objective | HA-04 fields |
| --- | --- |
| `apiAvailability` | `maxSampleGapMs`, `maxClientGapMs`, `maxRequestMs`, `maxFailedClientProbes` |
| `componentRecoveryBudget` | `maxRemovalMs`, `maxReinsertionMs` |

Use milliseconds for durations and a count of failed probes per case for
`maxFailedClientProbes`. Record the approved populations, measurement windows
and collection procedure in the objective metadata. The staging checker and
the evaluator require all six values to match the approved policy exactly.
Once these budgets are declared, each HA-04 acceptance criterion must cite
replayed evidence from its verification run.

Obtain the
policy digest with **certweaver rke2-ha04-policy POLICY.json**. Include that
digest on a dedicated **rke2Ha04PolicySha256=...** line in the run outcome.
Supply **staging-check --ha04-policy POLICY.json** with the run plan and
the approved staging package, source and provenance. With separate readiness
inputs, also supply **--rke2-readiness-config READINESS.json** and the rendered
activation inventory. The checker compares the fault policy with the activation
inventory before validating the run approval.

Collect every proxy's original sampler output and the original rendered
configuration. Use the updated sampler installed by readiness activation.
On the controller, prepare one binding per observer using the same run plan
and assessment verified through the staging authority. Compare the binding's
configuration SHA-256 with the activation transcript for that proxy.

```sh
certweaver rke2-ha04-proxy-binding POLICY.json --observer rke2-staging-01 \
  --run-plan RUN.json --assessment ASSESSMENT.json > proxy-rke2-staging-01.json
```

Copy each binding to its matching proxy through the authenticated staging
connection and set its owner to root and mode to 0600. During the run, use the
approved sample count and interval for each fault case. Replace the example
interval with one below the policy's maximum sample gap.

```sh
sudo /usr/local/sbin/capture-certweaver-api-backends \
  --observer rke2-staging-01 --run-binding /run/proxy-rke2-staging-01.json \
  --samples 120 --interval-ms 1000 > haproxy-rke2-staging-01.jsonl
```

The binding supplies the backend set and per-proxy configuration pin. The
sampler checks the run window before querying. It requires both the protected
configuration bytes and the reload marker to match the approved SHA-256 before
and after each HAProxy statistics query. The resulting rows
record the exact run, policy SHA-256 and HAProxy process ID. A change in
configuration or process ID during a case invalidates that proxy's timeline.
Independent reviewers still verify which configuration the process loaded.

From a representative client, run **certweaver rke2-ha04-client
POLICY.json --ca CA.pem --certificate CLIENT.pem --private-key CLIENT.key
--samples N --interval-ms MILLISECONDS --run-plan RUN.json
--assessment ASSESSMENT.json**. Use the run plan and assessment already
verified through the staging authority. The client checks the policy and
scope against those files, checks that the schedule fits the run window,
and records the run identity and policy SHA-256 in every sample. Production
replay requires those fields. Grant that identity permission to
get the kube-system namespace by name for this probe. The
probe verifies that its TLS trust store contains exactly the approved server
CA bundle, checks for the exact reviewed DNS SAN in the server certificate,
and checks the namespace UID from the API over the VIP. It records failed
attempts and makes no application-level retries. Keep the client key out of the evidence. Retain
the actor, direct fault observations, and original logs for independent review.

Put the original configuration and log files under a protected directory.
Create a source manifest in that directory with **proxyConfigs** keyed by
observer and **cases** with **STOPPED** and **UNREADY** entries. Each case
records **startedAt**, **faultStartedAt**, **faultClearedAt**, and **finishedAt**.
During each fault, run **certweaver rke2-ha04-probe POLICY.json --fault STOPPED
--run-plan RUN.json --assessment ASSESSMENT.json --ca CA.pem
--certificate READY-PROBE.pem --private-key READY-PROBE.key** and
retain the JSON output. Use **--fault UNREADY** for the other case. Use a
reviewed client identity permitted to GET **/readyz** and an approved network
path to the selected backend on TCP 6443. This probe also enforces the exact
approved CA bundle and requires a matching DNS SAN. The stopped case requires an
explicit connection refusal. The unready case requires a 5xx from the backend
over mutual TLS. A timeout or TLS error does not establish either condition.

Keep sampling through the approved fault period. After every proxy has recorded
the target as down, collect the direct fault probe while the VIP client is
still sampling. Retain subsequent down samples from every proxy before
clearing the fault. The production check needs the direct failure and at least
one verified VIP request entirely between the last proxy's initial down
observation and the earliest of the proxies' final down observations.
Account for measured clock differences when scheduling evidence capture.

Use relative file paths in **proxyConfigs**, **directProbe**, **proxyJsonl**
(keyed by observer), and **clientJsonl**. Capture a healthy baseline and post-recovery period
with a sample before the fault and after recovery. Keep both cases within the
approved run window and retain the source logs and timestamps.

Run **certweaver rke2-ha04-assemble SOURCES.json --policy POLICY.json
--run-plan RUN.json --assessment ASSESSMENT.json --output EVIDENCE.json**.
The command copies the original UTF-8 contents into the envelope, checks them
against the run and frozen objectives, then writes a new evidence file and
reports its SHA-256. An existing output is preserved. A production assessment
requires a v4 envelope with v3 proxy samples, v2 VIP client samples and the
original v2 direct probe for each fault. They must carry the envelope's run
identity and policy SHA-256. Older sampler formats remain available for
diagnostic replay outside production-launch assessments.
The direct probe starts only inside the plan window after
checking the policy and assessment binding. The authenticated run approval
is still checked through staging preflight and enterprise replay. Retain the operator action
records separately for independent review of the cause and restoration.

Run **certweaver rke2-ha04-review EVIDENCE.json --run-plan RUN.json
--assessment ASSESSMENT.json**. A replay recomputes the fault timing and client
budgets. It requires matching configuration fingerprints, Layer 7 health,
and samples from every proxy. Production replay reports the shared exclusion
window and the timestamps of the direct and VIP requests inside it.
The enterprise evaluator accepts this envelope
only for HA-04 and still requires the authenticated decisions and independent
review of the original evidence. Record the direct fault proof, clock sources,
actual active configuration, client vantage point and any configuration or
process changes during the authorized window.
