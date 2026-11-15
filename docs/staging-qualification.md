# Staging inputs and qualification approvals

Use this handoff to prepare the named release and representative staging profile
for the [100-control enterprise assessment](enterprise-production-readiness.md).
The service owner freezes scope and objectives, domain owners supply the access
and operating plans, and independent authorities authorize and review execution.
Production acceptance requires current evidence for every control at level 4.

## Prepare the private input package

Run from the approved controller, using the reviewed candidate and locked
dependencies. Choose a new directory inside an approved restricted location:

```sh
certweaver staging-init -o .certweaver/staging/assessment-01
```

Initialization refuses an existing directory, creates POSIX mode-0700 storage
and mode-0600 files, and leaves all operator decisions unset. On Windows, apply
the organization's restricted directory ACL before storing actual inputs.
Keep this package outside version control and distributable artifacts.

| Generated file | Who completes or uses it |
|---|---|
| `assessment.json` | Service and domain owners fill the subject, 24 objectives, eight applicability decisions and control assignments. Evidence and observations are added only after execution. |
| `staging-inputs.json` | Platform, PKI, recovery and assurance owners supply the references and 100 independent reviewer/procedure assignments below. |
| `staging-inputs.schema.json` | An editor aid. The installed checker uses its own contract, so editing this file cannot weaken validation. |
| `enterprise-assessment.schema.json` | Frozen assessment schema for editor validation; the evaluator uses its installed, digest-pinned schema. |
| `control-plan.json` | Frozen planning reference with all 100 controls, exact acceptance criteria, verification/evidence requirements, gates and freshness policies. Each control's actual procedure must address its complete contract. |
| `approval-checklist.json` | Exact purpose names for 33 scope/objective/applicability decisions, 400 possible control-level purposes, 12 category gates and six release authorities, plus per-record requirements. Final assurance needs 100 level-4 control reviews attesting cumulative requirements; the lower-level purposes support interim scoring. |

Do not put token values, private keys, passwords, kubeconfig contents, S3
credentials or contact details into these JSON files. Use controlled locators;
the checker never dereferences them. Actual configuration and rendered
inventory can also contain sensitive references and need restricted storage.

## Freeze the subject and configuration

Complete every `assessment.json.subject` field except an empty working-tree
patch and explicitly reviewed exclusions. Supply the final commit, release
artifact SHA-256/provenance, configuration/resource/pipeline/packaging digests,
environment fingerprint, profile and policy revisions, trust/tenant/failure
domains, dependency references, compatibility claims and scope approval locator.
The default planning scope is RKE2 HA and explicitly selected issuer/adapters;
the service owner must approve the actual claim before observation.

Derive the three source fingerprints from the exact local Git commit.
This command outputs each selected path, Git mode and SHA-256, and the
canonical group digest. It reads committed blobs without using the index
or working files. It reads the selected blobs in one Git batch and verifies
each response against the object ID, type, and length in the committed tree.
The group digest is SHA-256 over a compact UTF-8 JSON
array sorted by path with sorted object keys.

```sh
certweaver staging-source --checkout /restricted/reviewed-source \
  --commit "$EXACT_SUBJECT_COMMIT"
```

Copy the three group digests into their named assessment fields. Use
`--source-checkout /restricted/reviewed-source` with `staging-check` to
recompute them before requesting or verifying the package decision.
The checker uses the assessment's full commit ID and requires the commit
and selected Git objects to be available locally. Source verification
checks the committed tree. Deployments still require separate checks of
the artifacts and provenance of the bytes used by the controller.

Supply each retained candidate file with
`--artifact-file ARTIFACT_ID /restricted/candidate/FILENAME` to
`staging-check`. Repeat the option for every artifact ID listed under
`subject.releaseArtifacts`. The checker reads only the explicitly supplied
local files and reports `artifactBytesVerified` and the number matched.
A missing or extra mapping, unreadable file, or mismatched SHA-256 prevents
approval lookup. Independently verify provenance against the trusted builder
and release policy and record its locator for each artifact.

To verify signatures in the same preflight, pass
`--provenance-inputs /restricted/staging/provenance-inputs.json` in place
of the individual `--artifact-file` flags. Use a restricted, unique-key
JSON object with these fields. Obtain the expected identities and digests
through the approved review process before running the check.

| Field | Required value |
|---|---|
| `schema` | `certweaver.github-provenance-input.v1` |
| `repository`, `signerWorkflow` | Approved source repository and full signing workflow path |
| `sourceCommit`, `sourceRef`, `signerDigest` | Exact approved source commit and Git ref, and signer workflow commit |
| `verifier`, `verifierSha256` | Absolute local GitHub CLI path and approved binary hash |
| `trustedRoot`, `trustedRootSha256` | Absolute local Sigstore trust-root path and approved file hash |
| `artifacts` | Object keyed by every assessment artifact ID with absolute local `file` and `bundle` paths |
| `hostedRun` | Required for production launch qualification. Supply the approved GitHub `repositoryId`, `runId`, and `runAttempt` as decimal strings from the original hosted records. |
| `stagingRecords` | Required for launch qualification from `main`. Supply absolute paths in `directory` and `approvalPolicy` to the original GitHub run, job and approval records, the three artifact ZIPs, and the reviewed environment policy. |
| `qualification` | Required for a production launch. Supply absolute `file` and `bundle` paths for the signed qualification receipt and its approved `version` label, such as `v0.1.0`. Unless `SHA256SUMS` is already a subject artifact, include `checksums` with its absolute `file` and `bundle` paths. For a production launch supply `originals`, the absolute path to the decrypted qualification originals tar in restricted storage. |

The checker re-verifies the actual bundles and bytes before each authority
lookup. It prints `artifactProvenanceSha256`, a canonical digest of the
verified report, without exposing local paths. Use the same inputs when
requesting and verifying the package decision. For an approved HTTPS
capture, also pass the file and the source checkout to
`internal-https-watch` using `--provenance-inputs` and `--source-checkout`.
When using the GitHub staging signing workflow, include its
`release-evidence/qualification.json` under `qualification`, using the
same retained bundle that covers the candidate. The receipt label
`v0.1.0` must match the assessment's `subject.productVersion` of `0.1.0`
or `v0.1.0`. For a tag-based build the source ref must also match that label.
Launch qualification requires the source repository's
`.github/workflows/release.yml` at the exact assessed commit, using
`refs/heads/main` or the exact version tag.
With a hosted run pin, the checker matches each required attestation's
verified certificate against the same repository ID, run attempt and
event. Retain the original GitHub run and artifact records for independent
review of successful completion and custody. The launch checker replays the
retained staging records against those verified attestations. The replay and
original record digests are included in the report that the staging and
release approvals bind. The independent reviewer still confirms original
response custody and that the approval preceded signing in the exact attempt.
The receipt must name the approved commit, match the full assessed artifact inventory,
report a clean scan of the installed runtime and expanded archives, and retain fresh
database metadata. The checksum manifest must match the signed receipt's digest
and list each assessed payload exactly once with its approved SHA-256. The verifier
checks both attestations. The receipt, checksum manifest and attestation bundle
digests join the report bound to the approval. The verifier matches all eleven
original report members against the authenticated receipt, without extracting them.
It compares the original scanner results with the recorded inventory, finding
counts, scanner identity, observation window and database metadata. It
also reconciles the original build and reproduction reports with each other,
the approved commit, and the assessed wheel and source distribution digests.
It reconstructs the published SBOM from the original Syft report and checks
its exact digest. It also checks the pip inventory and the installed candidate
wheel's digest. The verifier also expands the five verified candidate files
in restricted temporary storage, applies the same safety and size limits as
the scanner inputs, and compares the exact expanded file inventory. The
verifier checks the complete pip dependency inventory and wheel digests against
the applicable pins in the runtime lock blob, using the Python version,
implementation, OS and architecture recorded in the original build and install
reports. It rejects a missing pinned dependency even when the original SBOM
and vulnerability report list the same shortened inventory. The lock blob is
read from the verified Git commit. Its SHA-256 becomes part of the approval
binding. The standalone content replay checks the same wheel pins.
A report that contradicts the signed receipt prevents launch verification.
The production launch verifier requires the signed qualification receipt to
bind both ciphertext and plaintext archive SHA-256 values. The verified
plaintext hash becomes part of the staging and release approval binding.
Decrypt the hosted archive in restricted storage using the approved custodian identity.
Keep the original files in the controlled evidence store and conduct the separate
content replay before independently accepting the scan observations.
[Consumer verification procedure](release-gates.md#artifact-identity-and-provenance).

Prepare the real `certweaver.yml` using the selected example and schema. The
platform owner supplies actual node names/addresses, controller transport and
privilege policy, VIP or approved external LB, interfaces, DNS/time/network
prerequisites, OS/architecture baseline, issuer/consumer configuration, approved
versions and immutable artifact identities. Supply token, Keepalived and backup
credential file references through the approved secret system. The host owner
must decide SELinux/LB prerequisites without disabling protections for the test.

Generate the inventory and inspect both the hosts and effective variables:

```sh
certweaver validate -c /restricted/staging/certweaver.yml
certweaver render-inventory -c /restricted/staging/certweaver.yml \
  -o /restricted/staging/inventory.yml
certweaver staging-check .certweaver/staging/assessment-01 \
  --config /restricted/staging/certweaver.yml \
  --source-checkout /restricted/reviewed-source \
  --inventory /restricted/staging/inventory.yml --json
```

These commands validate and render locally. `staging-check` checks the raw
configuration SHA-256 against `subject.configSha256`, reports the canonical
rendered inventory digest, and compares the supplied inventory's contents
and host and group order with the configuration-derived inventory. Use the
generated static YAML file with literal host aliases. The checker rejects
duplicate YAML keys, aliases, explicit tags and template expressions, and
rejects adjacent `group_vars` and `host_vars` overlays in the inventory and
packaged playbook locations. For a production launch, install the pinned
controller dependencies in the Python environment running CertWeaver.
Preflight asks that environment's `ansible-inventory --list` to parse a
private copy of the reviewed YAML with only the built-in YAML inventory
plugin and ambient Ansible variables and variable plugins excluded. It
checks the host and group order, group membership, and effective inventory
variables. It reports the parser version and a digest without printing the
resolved variables. This offline check exercises inventory parsing. The
checker also reads the deployment entrypoint from the assessed Git commit.
It resolves literal play groups against the checked inventory, rejects
unknown or empty groups, and checks the single bootstrap host and serial
join phases for RKE2 HA and K3s HA. Review the `playbookTargeting` result in
the restricted staging package. It describes an unrestricted top-level
playbook invocation. Actual controller configuration, task and role
conditions, delegation, privilege, transport, limits, tags, and extra
variables still require authorized runner evidence.
[Ansible inventory variables and precedence](https://docs.ansible.com/projects/ansible/latest/inventory_guide/intro_inventory.html).
Copy the reported
inventory digest to `staging-inputs.json.deployment.renderedInventorySha256`
and obtain the applicable scope review. Resolved secret-file paths depend on
the configuration's controller location; changing that location requires a new
inventory review and digest. File credentials, network reachability and
remote hosts require separate verification. Supply the explicit provenance
and authority inputs for those checks.

By default, exit 2 reports incomplete or inconsistent inputs and exit 0
reports complete inputs with an unverified decision. The report always states
`executionAuthorized: false`, `enterprisePointsAwarded: 0` and production
`NOT_APPROVED`. The command does not execute staging or grant authorization.

## Supply the staging references

Every field is required for routing review. For an inapplicable dependency,
provide a controlled, reviewed applicability record as its reference rather
than a placeholder or fabricated service. Authority review establishes whether
that decision satisfies the frozen profile.

| Input section | Required fields and accountable source |
|---|---|
| `deployment` | Platform owner: actual `mode`, `configurationRef`, `inventoryRef`, and canonical `renderedInventorySha256`. |
| `access` | Platform/security/recovery owners: `controllerRef`, `transportAccessRef`, `privilegePolicyRef`, `kubeconfigRef`, `secretSystemRef`, and `independentRecoveryAccessRef` usable when the cluster is unavailable. |
| `topology` | Platform/PKI/recovery owners: `architectureRef`, `hostBaselineRef`, `networkDnsTimePolicyRef`, `loadBalancerPolicyRef`, `selinuxPolicyRef`, `issuerPolicyRef`, `backupTargetRef`, and authorized `notificationTestDestinationRef`. |
| `execution` | Operations/change authority: `runbookRef`, `faultLoadPlanRef`, `recoveryPlanRef`, `stopConditionsRef`, `cleanupPlanRef`, timezone-aware `windowStart`/`windowEnd`, and `authorizationRef`. The checker rejects expired or reversed windows. |
| `assurance` | Independent assurance/security owners: `backendIntegrationRef`, `approvalAuthorityPolicyRef`, `evidenceStoreRef`, `retentionPolicyRef`, `originalEvidenceAccessRef`, and `redactionPolicyRef`. |
| `authorities` | Canonical `actorRef` and distinct `deputyRef` for service owner, PKI authority, security owner, operations owner, independent assessor and change authority. |
| `controlPlans` | For every control, an `independentReviewerRef` distinct from owner/implementer/verifier and a controlled `procedureRef`. Assign owner, implementation author and verifier in the matching assessment control record. |

The report includes `scopeSha256`, `reviewSha256` and `inputPackageSha256`.
The package digest binds the full assessment and staging inputs with approval locator
fields omitted, including `authorizationRef`, to avoid circular references.
Changing targets, plans, assignments, objectives or scope changes the applicable
digest. The authority system must resolve canonical identities, purpose,
payload, validity, revocation and separation of duties; different locator
strings alone cannot establish independence.

### Verify the external execution decision

A complete offline check also emits `executionAuthorizationSha256`. For a
`PRODUCTION_LAUNCH` assessment, pass `--source-checkout` with the assessed
commit and `--provenance-inputs` with bundles for every release artifact and a
current signed qualification receipt. The checker recomputes the committed
deployment, pipeline and packaging fingerprints and withholds the approval
digest and authority lookups until source and provenance pass. Request a new
package decision if an earlier decision used a digest
without the verified provenance report. The
authority uses purpose `staging:execution` and this digest, which binds
`purpose`, `scopeSha256`, `inputPackageSha256`, `inventoryFileSha256` and
the canonical actor IDs in `changeAuthority`,
plus `artifactProvenanceSha256` when provenance preflight is selected and
`qualificationValidUntil` when a signed receipt is present. Production-launch
preflight also binds `effectiveInventorySha256`, which includes the Ansible
Core version and resolved host/group view, and `playbookTargetingSha256`,
which covers the committed play target plan. A parser or targeting change
needs a fresh preflight and new package and run decisions. The digest uses the
evaluator's canonical JSON encoding. Review the exact input
package and inventory before issuing the decision from the authority.
Use stable references to approved revisions for runbooks, recovery and
fault/load plans. The checker binds their locators without opening them.

To verify the existing decision, rerun the exact file check with
`--authority-config /restricted/authority.json`. The authority must identify
the listed change authority or its deputy. Scope, all 24 objectives and
all eight applicability decisions must be authenticated before the execution
decision is issued. The scope decision must come from the listed service
owner or its deputy. Every decision must remain valid through the window
end, and the execution decision must exist by the window start.

With an authority configured, exit 0 means the exact external decision
was verified. `executionWindowOpen` separately reports whether the window
is open. Exit 2 covers missing inputs, unavailable authority, and denied
or mismatched decisions. The report is point-in-time evidence for the
operator. It does not start a run. Keep per-run approvals in the
authority as described in the [evaluator contract](enterprise-evaluator.md).

### Check an individual run before starting

Prepare a unique-key JSON object with `runId`, `procedureRef`,
`operatorRef`, `expectedOutcome`, `subjectBindingSha256`,
`windowStart`, and `windowEnd`. Use the exact `scopeSha256` from
the checked package, a procedure already listed in its control plans, and a
timezone-aware window inside the overall staging window. Use the canonical
operator identity from the approval system. The run ID becomes the key for
the later verification record in the assessment.
For a production-launch assessment, first run `staging-check` on the package
without a run plan. Copy the resulting `executionAuthorizationSha256` into
one line of the run's `expectedOutcome` in the form
`stagingExecutionSha256=HEX`. The individual run decision covers this line.
When a package change, inventory change, or refreshed signed receipt changes
that digest, update the pin and obtain a new run decision.

Include this file as `--run-plan` when running `staging-check`. Run the
offline check first to produce `run.authorizationPurpose` and
`run.authorizationSha256` for the approval request. The change authority or
deputy must issue this decision after the package decision, by the run's
window start, and keep it valid through the run's end. The run approver and
operator must be distinct. Add the controlled locator as `authorizationRef`
to the run plan and verify the existing decisions:

```sh
certweaver staging-check /restricted/staging/assessment-01 \
  --config /restricted/staging/certweaver.yml \
  --inventory /restricted/staging/inventory.yml \
  --source-checkout /restricted/consumer/release-source \
  --provenance-inputs /restricted/staging/provenance-inputs.json \
  --run-plan /restricted/staging/renewal-run.json \
  --authority-config /restricted/authority.json --json
```

With both options supplied, exit 0 requires authenticated package and run
decisions and a run window that is currently open. A signed qualification
receipt must cover the entire run window. A run may end exactly at the
receipt deadline, when its window closes. The overall package can define
a longer planning window. Select an eligible run window before requesting
its decision. The checker withholds the run approval digest when receipt
freshness ends before the proposed run ends. Preserve the checked plan
and report with the run's original results. Copy the verified
`run.stagingExecution` object, planned fields and run authorization locator
to the verification record along with the actual times,
observations and cleanup result. Any change to the planned procedure, operator,
expected outcome, subject or window requires a new decision. The approval
service and the operator remain responsible for authorizing and starting the
actual run.

#### Run the full reviewed deployment

For a full installation, add a second line to the run plan's
`expectedOutcome` with `stagingDeploySha256=HEX`. Obtain that digest from
the same `staging-check` report as the package digest. It binds the run to
the full deployment entrypoint. Use a dedicated installation run and
obtain its authenticated decision before executing this command.

```sh
certweaver deploy \
  -c /restricted/staging/certweaver.yml \
  -i /restricted/staging/inventory.yml \
  --staging-directory /restricted/staging/assessment-01 \
  --source-checkout /restricted/consumer/release-source \
  --provenance-inputs /restricted/staging/provenance-inputs.json \
  --run-plan /restricted/staging/install-run.json \
  --ssh-known-hosts /restricted/staging/known_hosts \
  --staging-evidence-dir /restricted/staging/runs/INSTALL_RUN_ID \
  --authority-config /restricted/authority.json
```

The command changes the approved hosts. It checks the required controller
files, exact inventory bytes, committed playbook and roles, and both decisions.
It runs the full entrypoint from a private local copy, with the committed
privilege settings and without host limits, task tag overrides, or check mode.
For SSH deployments, independently obtain the public host keys for every
reviewed inventory endpoint. Store literal OpenSSH known_hosts records in a
regular file owned by the controller account or root, with no group or other
write permissions. Use one endpoint per record and the port-qualified form
`[address]:port` for nondefault SSH ports. The file accepts literal Ed25519,
RSA and NIST ECDSA keys. Run `staging-check --ssh-known-hosts FILE` to obtain
`sshKnownHostsSha256`. Include that digest on exactly one
`stagingSshKnownHostsSha256=HEX` line in the installation run's
`expectedOutcome` and supply the same file to preflight and deployment.
A host key change requires a newly reviewed file and run decision.

The launcher uses only the checked private copy for host trust, with
strict checking and no global known-hosts fallback, SSH client configuration,
or multiplexed connection. Client credentials remain available through the
approved agent or default key paths. Provide the reviewed controller's runtime
dependencies and collections before requesting the window. Keep secret files
protected under the reviewed access policy. The SSH file input applies to
SSH deployments. Windows uses the separately reviewed WinRM transport.

Use a new evidence directory under an existing protected parent. The
runner writes combined Ansible output directly to `ansible.log`, with
an `attempt.json` before launch and a `receipt.json` after return or a
handled failure with confirmed controller cleanup. The launcher persists
`attempt.json` and its directory entry before starting the command. The
launcher publishes each complete JSON record atomically on the local
filesystem. A record already at the destination remains intact. A private
scratch directory can survive abrupt controller termination. Use the
published record names when collecting evidence. An
attempt without a final receipt requires investigation.
Before dispatch the launcher reserves the reviewed run ID and subject in
`.local/state/certweaver/staging-runs` under the controller account's
home directory. Reusing that run on the same account is rejected even
with a different evidence directory. The private claim records the first
attempt path and scope. Preserve this state through controller recovery.
The launcher syncs the complete claim before publishing it under the run ID
and subject, then syncs the claim directory before dispatch. A controller
exit before publication can leave a private `.pending` file. Published
`.json` records are the dispatch claims. Treat an unreadable or partial
published record from an older launcher as an uncertain prior attempt and
follow the approved recovery procedure.
When an authorized retry is needed after investigation, use its own run ID
and authenticated run decision. The local claim cannot coordinate separate
controller accounts or independent filesystems.

The approved launcher requires a Linux controller with an available systemd
user manager. It uses a private transient scope to stop local Ansible and SSH
workers, including workers in separate sessions, before hashing the
transcript. For an interrupted attempt, read `controllerScopeUnit` in the
protected attempt record. From the same controller account, replace
`SCOPE_UNIT` below with that exact name and inspect the scope before following
the approved stop and cleanup procedure.

```sh
systemctl --user show --property=LoadState --property=ActiveState \
  --property=ControlGroup SCOPE_UNIT
```

Inspect remote state as part of recovery. A command already started on a
target host can continue after the controller scope stops.

Retain the original restricted transcript, receipt, independent host
identity evidence, observations and cleanup outcome. Attach the receipt
and transcript as separate evidence entries for the same verification run.
Use the receipt finish time for its observation timestamp. Mark both as
restricted evidence and obtain independent review of the original bytes.
For SSH runs, register the retained known_hosts snapshot as a third
restricted evidence entry for the same run and procedure. Review the
approved endpoint and key fingerprints independently. The evaluator
matches the snapshot's exact digest and byte count to the receipt, and
matches its digest to the authorized run pin.
Current launcher receipts also retain the exact approved inventory bytes in
`inventory.yml` and the canonical plan bytes in `playbook-targeting.json`.
Both are confined to the restricted evidence directory. Register each file
as separately reviewed evidence for the same run and procedure. The evaluator
compares both digests and byte counts to the receipt and the approved staging
package, which preserves the reviewed host targeting behind the VIP observations.
Get a fresh `stagingDeploySha256` from the current checker when preparing a
new run. Historical receipt verification keeps its original requirements.

The evaluator requires the receipt and matching transcript for a full
deployment run. The receipt covers controller targeting and evidence
integrity. Ansible exit zero alone leaves the remaining live acceptance
criteria and independent review open.

#### Review an RKE2 recovery rehearsal

For a planned RKE2 DR-08 rehearsal, include the recovery manifest SHA-256
in the run's `expectedOutcome` as documented in the
[recovery runbook](operations.md#check-the-retrieved-snapshot-and-measure-the-rehearsal).
Add `--recovery-manifest /restricted/staging/recovery-manifest.json` and
`--recovery-canary /restricted/staging/original-canary.json` to the same
command. The manifest binds the original canary's canonical digest. An
invalid manifest or canary suppresses the run approval digest and skips
authority calls. The valid report includes the manifest digest and both RPO
deadlines. The canary deadline can close the run before the approved window
ends. Check again just before starting.

## Approve all 24 objectives

For each objective, fill `target`, `unitAndWindow`, `measurementRef` and
`ownerApprovalRef` in the assessment. Targets are strings to support multiple
classes, percentiles and models. The input checker requires quantitative content;
the domain reviewer must verify the actual numbers, populations, conditions,
units and measurement semantics before approval.

| Objective key | Required numerical definition |
|---|---|
| `apiAvailability` | Successful eligible requests, denominator, observation window, exclusions and availability threshold. |
| `requestAdmissionDeadline` | Admission percentile/maximum and timing start/end. |
| `reconciliationSchedulingDeadline` | Queue/scheduling delay under normal and approved degraded conditions. |
| `eligibleIssuanceLatency` | Issuance percentile/maximum by issuer and certificate class; define external dependency delays. |
| `consumerCertificateAvailability` | Consumer-observed availability, validation method and observation window. |
| `renewalSafetyByCertificateClass` | Lifetime, renewal start, latest safe adoption and required remaining validity for each class. |
| `maximumInvalidationDelay` | Revocation/distrust/exposure bound and consumer enforcement measurement. |
| `vipFailoverBudget` | Client-observed interruption budget for VIP or approved external-LB topology. |
| `componentRecoveryBudget` | Per-component/dependency detection, restart and convergence deadlines. |
| `recoveryTimeObjective` | Restore start/end and maximum time to validated consumer service. |
| `recoveryPointObjective` | Maximum accepted data loss and source/recovery timestamp method. |
| `alertDeliveryDeadline` | Signal-to-receipt deadline at an authorized technical notification destination. |
| `acknowledgementDeadline` | Delivered alert to accountable responder acknowledgement. |
| `escalationDeadline` | Unacknowledged/ongoing incident to the next accountable authority. |
| `managedCertificateEstate` | Counts by class, issuer, tenant, lifetime and consumer type. |
| `sustainedRequestRate` | Rates, distributions, duration and workload composition. |
| `renewalBurstModel` | Overlap population/rate, duration and safety margin. |
| `providerQuotaModel` | Approved CA/DNS/backend limits, reserved capacity and retry budgets. |
| `resourceAndHeadroomLimits` | CPU, memory, storage, network and degraded-mode reserve limits. |
| `soakAndLoadDuration` | Representative load/endurance duration, renewal/backup overlap and success thresholds. |
| `operationalObservationWindow` | Launch or existing-service observation period and required incident/telemetry coverage. |
| `maintenanceWindow` | Start/end, interruption budget and permitted change scope. |
| `patchAndRotationDeadlines` | Response deadlines by severity and key/credential class. |
| `evidenceRetention` | Original/sanitized evidence retention, accessibility and deletion/expiry rules. |

## Approval checklist before staging execution

- [ ] Service owner approves the frozen claim, exact subject, full support and dependency matrix, exclusions, trust boundaries and named authorities.
- [ ] Domain owners approve all 24 objectives and measurement procedures. Record numeric fault/load bounds, permitted targets, public-provider quotas, stop conditions and cleanup/recovery actions.
- [ ] Review all eight applicability decisions: PKI-10, PKI-13, SEC-11, DR-03, DR-09, TST-06, OBS-06 and OBS-08. Keep a rationale and authenticated review for active and inactive decisions. All controls remain required for 100 points.
- [ ] Assign owners, implementers, verifiers, independent reviewers and procedures for all 100 controls. Resolve canonical identities and deputies in the real authority system.
- [ ] Platform/security owners authorize exact controller, hosts, transport, privilege, secret-system access and network boundaries. Recovery owner confirms independently accessible backups, keys/bootstrap material and replacement infrastructure.
- [ ] Operations/change authority authorizes the exact window and runs before execution. Explicitly authorize notification destinations and message content before a delivery/responder exercise.
- [ ] Independent assurance owner qualifies the controlled backend and evidence store. Use the [assurance probe](enterprise-evaluator.md#probe-the-configured-authority-before-staging) for explicit policy denials and verify self-review denial and unavailable-backend behavior separately. Preserve original evidence with restricted access and review sanitized derivatives against it.
- [ ] Run `staging-check` with the exact configuration and inventory; resolve every issue, then bind the reviewed package and scope digests to the authenticated execution authorization.

## Execute and retain the control evidence

For the internal HTTPS workload, render a reviewed issuer and certificate
plan after the PKI owner supplies the single public self-signed root CA and
its independently obtained DER SHA-256. If the certificate declares Key
Usage, it must permit certificate signing. The command prints Kubernetes
manifests locally.

```sh
certweaver internal-https-render --profile /restricted/internal-https.json \
  --root-ca /restricted/step-ca-root.pem
```

To retain the exact bytes for review, add
`--output /restricted/internal-https-manifests.yml`. The command creates a new
UTF-8 file and prints a JSON record binding its SHA-256 to the profile digest
and the root DER fingerprint. Record the approved manifest digest with the
staging procedure. Before applying the reviewed file, verify it with the same
profile and root using `--verify-manifest /restricted/internal-https-manifests.yml
--expected-manifest-sha256 "$APPROVED_MANIFEST_SHA256"`. Verification compares
the saved bytes with the newly rendered profile and checks the approved hash.
Retain the verification record and capture what the API server accepted
during the authorized run.

The JSON profile has `directoryURL` (the exact HTTPS step-ca ACME directory),
`rootDerSHA256` (64 lowercase hex characters), `issuerName`, `ingressClass`,
and a `services` list. Each service specifies `namespace`,
`certificateName`, `dnsName`, and `tlsSecretName`. If the reviewed
provisioner uses external account binding, add an `externalAccountBinding`
mapping with `keyID`, `secretName`, and `secretKey` for the existing
credential in the ClusterIssuer resource namespace. Supply the credential
through the approved secret store.

The renderer uses the repository's `cert-manager` ServiceAccount, exact DNS
names and namespaces, HTTP-01 through the selected ingress class, ECDSA P-256
keys and rotation at renewal. It emits the issuer, scoped request policies,
RBAC and Certificate objects. The operator still needs to provision the CA
and its issuance policy, confirm DNS/routing from the CA to the solver,
ensure the namespaces and ingress class exist, and grant Certificate
creation only to the intended namespace identities. Review existing
approval policies and bindings for overlap before enabling this issuer.
For each launch service, record the approved `durationSeconds` and
`maxLeafValiditySeconds` together in its service entry. The first sets the
Certificate request duration and the matching approver-policy ceiling. The
second limits the issued leaf's full NotBefore-to-NotAfter interval during
offline review. Review the provisioner's TLS duration claims and backdating
when choosing these values. The ACME issuer can choose the actual lifetime.
Include an excessive-duration request in the authorized PKI-06 exercise
and retain its denial or safe unapproved outcome alongside signer audit
records. Verify the effective step-ca duration limit independently.
[approver-policy constraints](https://cert-manager.io/docs/policy/approval/approver-policy/api-reference/),
[step-ca provisioner claims](https://smallstep.com/docs/step-ca/provisioners/).

Review the [TLS-server-only step-ca template](../kubernetes/issuers/step-ca-internal-server.tpl)
for this workload's dedicated ACME provisioner. Set its
`options.x509.templateFile` to the approved file on the CA host. The template
preserves ACME-validated SANs and limits the issued leaf to digital signature
and server authentication. The default step-ca leaf template includes client
authentication too. Retain the reviewed template hash and provisioner
configuration with the issuer evidence.
[Smallstep X.509 templates](https://smallstep.com/docs/step-ca/templates/).

Apply any approved objects only through the authorized qualification run.
Check allowed and denied requests, actual TLS delivery and trust, renewal
timing, and client-observed adoption of the new certificate and key.
[Private ACME issuers](https://cert-manager.io/docs/configuration/acme/),
[Request approval policy](https://cert-manager.io/docs/policy/approval/approver-policy/),
[step-ca authority policy](https://smallstep.com/docs/step-ca/policies/).

### Replay the PKI runtime image evidence

For the RKE2 Step CA existing-CA chart path, provide the reviewed replacement
image digest in `spec.adapters.versions.step_ca_image`. For production-launch
staging, supply `--step-ca-oci-blobs` with `staging-check`, the approved
`deploy` command, and run-bound `internal-https-watch`. Point it to the
`blobs/sha256` directory containing the original registry index or pinned
manifest, its Linux amd64 and arm64 manifests where present, and each
configuration blob. All requested metadata is verified by digest.

Staging rejects the known Step CA 0.30.2 index and affected manifests, new
indexes that reference those manifests, and an image that retains the
reviewed vulnerable Step CA executable layer. It checks the layer digest
and the uncompressed digest, including when layers have been added or
recompressed. The output
records which platform manifests and configurations were verified. Retain the
replacement's signed provenance and complete image scan for independent
release review and staging authorization.
[go-jose CVE-2026-116587](https://github.com/go-jose/go-jose/security/advisories/GHSA-mgcc-cww5-fp2q).

For the RKE2 internal HTTPS launch, review the exact OCI image descriptors for
all seven components before collecting runtime evidence. Record the SHA-256 of
the reviewed policy and retain the original registry index and platform
manifest evidence. The runtime review compares those identities with saved
Kubernetes and containerd observations.

The policy is a JSON object with
`schema: "certweaver.pki-runtime-image-policy.v1"`, the assessment
`subjectSha256`, the exact staged deployment `configSha256`, the
authorized `runId`, a `nodes` map from approved
node names to `amd64` or `arm64`, and a `components` map. Use the keys
`controller`, `webhook`, `cainjector`, `startupapicheck`, `acmesolver`,
`approverPolicy`, and `stepCa`. Each component has `namespace`,
`labels` from its reviewed Pod selector, `container` name, the exact
rendered digest-pinned `image`, its expected `podCount`, and a
`platforms` map. Each platform entry has the selected child `manifest` and
its OCI `config` digest, both in `sha256:<64 lowercase hex>` form. Derive
the controller and hook inputs from the reviewed Helm render. Use the
authorized issuance namespace and the Challenge-specific Pod selector for
the HTTP-01 solver.

Retain the original OCI index or pinned platform manifest, each selected child
manifest, and each child configuration blob in the `blobs/sha256` directory
of the reviewed OCI evidence. Store each blob under its 64-character SHA-256
without the `sha256:` prefix. Preserve the raw registry response bytes.
The review verifies exact bytes and descriptor sizes, the configuration
platform, and the manifest-to-configuration digest. It compares the policy's
seven image references and node set with the staged RKE2 configuration before
reviewing Pod observations. Record original artifact provenance and layer scan
evidence with the independent security review.
[OCI image index](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-index.md)
and [OCI image configuration](https://github.com/opencontainers/image-spec/blob/v1.1.1/config.md).

During the authorized run, collect a complete Kubernetes v1 `NodeList`
with the approved fleet, plus a complete v1 `PodList` for each component
selector. Retain each list's resource version and ensure pagination is
complete. Use the Kubernetes raw endpoints so the typed list and resource
version are preserved. Capture the HTTP-01 solver while its reviewed
challenge is being served. RKE2 staging installs set a one-hour cleanup TTL
on the finished cert-manager startup check Job so the same capture can
include its exit status. If its image ID needs a containerd projection, collect it early
enough for the runtime to still have the completed container.

On the POSIX evidence controller, use a reviewed API origin, server CA and
read-only mTLS credential. Permit `list` on nodes and on Pods in the reviewed
namespaces. With issuer scope enabled, permit `list` on ClusterIssuers,
Issuers and ACME Challenges. Use restricted paths for the credentials and
capture output. The collector follows Kubernetes pagination under a single
resource version per list, projects fields needed by the replay, and runs
the same image and issuer checks before saving the observation.
[Kubernetes list pagination](https://kubernetes.io/docs/reference/using-api/api-concepts/#retrieving-large-results-sets-in-chunks).

For a launch evidence run, set the image policy's `subjectSha256` to the
staging package's `scopeSha256` and use the dedicated PKI-14 run ID. Include
the approved issuer profile. Run the following command offline to obtain
the capture digest.

```sh
certweaver staging-pki-image-capture --policy pki-image-policy.json \
  --policy-sha256 REVIEWED_POLICY_SHA256 --config reviewed-rke2.yml \
  --oci-blobs reviewed-image-layout/blobs/sha256 \
  --api-origin REVIEWED_HTTPS_API_ORIGIN --api-ca-sha256 REVIEWED_KUBERNETES_CA_SHA256 \
  --issuer-profile reviewed-internal-https.json --issuer-root-ca /restricted/issuer-root.pem \
  --print-capture-digest
```

Add `pkiImageCaptureSha256=CAPTURE_DIGEST` and the exact
`stagingExecutionSha256=EXECUTION_DIGEST` to the run plan's
`expectedOutcome` before obtaining the existing independent staging and
run decisions. The capture digest covers the policy bytes, RKE2 config,
subject, run ID, API origin and CA bundle fingerprint. The PKI-14 run
requires its own window and can carry other evidence from the same procedure.
The staging package, provenance and authorities must already verify.

```sh
certweaver staging-pki-image-capture --policy pki-image-policy.json \
  --policy-sha256 REVIEWED_POLICY_SHA256 --config reviewed-rke2.yml \
  --oci-blobs reviewed-image-layout/blobs/sha256 \
  --api-origin REVIEWED_HTTPS_API_ORIGIN --api-ca /restricted/api-ca.pem \
  --api-ca-sha256 REVIEWED_KUBERNETES_CA_SHA256 \
  --client-cert /restricted/capture-client.pem --client-key /restricted/capture-client.key \
  --issuer-profile reviewed-internal-https.json --issuer-root-ca /restricted/issuer-root.pem \
  --staging-directory staging-inputs --staging-inventory reviewed-inventory.yml \
  --authority-config /restricted/authority.json --run-plan pki-run.json \
  --source-checkout reviewed-checkout --provenance-inputs reviewed-provenance.json \
  --step-ca-oci-blobs reviewed-image-layout/blobs/sha256 \
  --output /restricted/pki-image-observations.json
```

The run-bound file uses `certweaver.pki-runtime-image-observation.v3`.
It carries the run authorization digest, approved capture settings, UTC start
and finish times and the projected observations under `observations`. It
also includes the exact image policy bytes, reviewed issuer profile and public
issuer root so the enterprise evaluator can replay the Pod and issuer checks.
The capture contains no client credential or signing key. The collector
checks that authorization is valid and the run window is open before
contacting the API. Capture must finish within the approved window. Retain the
exact file and the printed SHA-256 in the restricted evidence store. For local
diagnostics, the command also accepts API-only inputs and produces the v1
observation without a run binding.

The inner observation has
`schema: "certweaver.pki-runtime-image-observation.v1"`,
`policySha256`, `subjectSha256`, `runId`, `nodes` containing the
`NodeList`, and `pods` containing the seven keyed `PodList` objects.
Its `containerd` map is keyed by the full container ID without
`containerd://`. If a Pod `imageID` reports the multi-platform index only,
capture the matching container's local configuration digest on the node.
Use the retained read-only `crictl inspect` projection with `node`,
`podUID` from `.status.labels["io.kubernetes.pod.uid"]`, `container`
from `.status.metadata.name`, and `configDigest` from
`.info.config.image.image` for this containerd profile. Keep the full
inspect output inside the restricted collection process because it can
include environment data. On the reviewed node, pipe the approved client's
read-only `crictl inspect` JSON to the projection command. Use a restricted
working directory or `umask 077`. Supply each resulting file as
`--containerd-proof` to `staging-pki-image-capture`. Omit the option when all
observed IDs already identify the matching platform manifest or configuration.
[Kubernetes Pod status](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/)
and [containerd inspection metadata](https://github.com/containerd/containerd/blob/v2.2.5/internal/cri/server/container_status.go).

```sh
set -o pipefail
umask 077
crictl --runtime-endpoint REVIEWED_LOCAL_CRI_ENDPOINT inspect --output json FULL_CONTAINER_ID |
  certweaver staging-pki-containerd-proof --node REVIEWED_NODE --container-id FULL_CONTAINER_ID \
  > /restricted/pki-containerd-proof.json
```

```sh
certweaver staging-pki-image-review --policy pki-image-policy.json \
  --policy-sha256 REVIEWED_POLICY_SHA256 --config reviewed-rke2.yml \
  --oci-blobs reviewed-image-layout/blobs/sha256 --observations pki-image-observations.json \
  --issuer-profile reviewed-internal-https.json --issuer-root-ca /restricted/issuer-root.pem \
  --run-plan pki-run.json
```

Retain the JSON output with the policy and observation hashes. The reviewer
must establish who collected the inputs, which API and nodes they came from,
and whether their capture times and selectors cover the authorized run.
Offline replay recomputes the approved binding and checks the projected image
and Pod state. During independent evidence review, verify the retained run
decision, the identity of the collector, the frozen configuration and OCI
originals, and the exact bytes accepted into custody. Register the v3 capture
under PKI-14 with the authorized run operator as collector and its
`finishedAt` as the observation time. Attach the corresponding adapter
lifecycle and consumer verification records to their criteria. Existing v2
files remain readable by the standalone review command.

### Replay the issuer and challenge inventory

For the RKE2 internal HTTPS launch, add `issuerProfileSha256` to the reviewed
PKI image policy. Use the canonical `profileSha256` returned by the
`internal-https-render` manifest verification. This binds an issuer
review to the same policy, staged configuration and run as the Pod image
review. Pass the approved profile and its public CA certificate in PEM
format as `--issuer-profile` and `--issuer-root-ca`.

During the authorized capture, query the same Kubernetes API as the Pod
capture. Use the original cluster-wide lists without label selectors,
field selectors or a namespace restriction. Capture while the HTTP-01
solver Pod and its presented Challenge both exist.

```sh
kubectl get --raw /apis/cert-manager.io/v1/clusterissuers >cluster-issuers.json
kubectl get --raw /apis/cert-manager.io/v1/issuers >issuers.json
kubectl get --raw /apis/acme.cert-manager.io/v1/challenges >challenges.json
```

Include those list objects under `issuerScope` in the image observation
document using the keys `clusterIssuers`, `issuers` and `challenges`.
Preserve their list resource versions and retain the originals with restricted
access. Challenge objects may contain tokens and responses. The replay output
contains the list resource versions and object identities used in the check.
[Kubernetes list semantics](https://kubernetes.io/docs/reference/using-api/api-concepts/)
and [cert-manager Challenge API](https://cert-manager.io/docs/reference/api-docs/).

Replay checks the effective ClusterIssuer against the rendered HTTP-01
issuer. It checks the ACME server, CA bundle, Secret references and solver
selection. It also rejects Akamai Edge DNS-01 anywhere in the captured issuer
or challenge inventory. The verified solver Pod must name the matching
presented Challenge as its controller, and its Challenge must use the
approved issuer, namespace, DNS name and HTTP-01 solver configuration.
Review collection authenticity, issuer and Challenge write permissions,
and controller egress separately when deciding SEC-10. Keep the exact
software artifact scan and independent security disposition with the review.

### Observe the certificate from a relying party

Capture uses the approved CA as its only TLS trust anchor. Offline continuity
replay checks the same approved CA fingerprint and captured evidence without
initializing a network TLS context on the reviewer's machine.

During an authorized run, retain the exact JSON for the selected public
`CertificateRequest` and record the UID of its owning Kubernetes
`Certificate` from the approved cluster. Review them offline and use the
reported `leafDerSha256` in the relying-party probe.

```sh
certweaver internal-https-issuance-review --profile /restricted/internal-https.json \
  --root-ca /restricted/step-ca-root.pem --name "$REVIEWED_SERVICE_DNS" \
  --certificate-uid "$REVIEWED_CERTIFICATE_UID" \
  --certificate-request /restricted/evidence/certificate-request.json
```

The review checks the owner UID, issuer, controller identity and successful
approval chronology. It verifies the signed CSR and matches its public key
and exact DNS SAN to the issued certificate. It validates the leaf-first
chain against the approved root at the recorded Ready (Issued) time. The issued
leaf must use the reviewed P-256 key with digital-signature and TLS-server
usages. For a service with approved lifetime settings, the review binds the
recorded request duration and checks the signed leaf's actual lifetime against
the approved ceiling.
Retain the public request and signed chain in the evidence store.
[CertificateRequest API](https://cert-manager.io/docs/reference/api-docs/).

Run the probe from the approved relying-party location using the reviewed
ingress address and the DNS name from the same internal HTTPS profile. Retain
its JSON output.

```sh
certweaver internal-https-probe --profile /restricted/internal-https.json \
  --root-ca /restricted/step-ca-root.pem \
  --name "$REVIEWED_SERVICE_DNS" --address "$REVIEWED_INGRESS_IPV4" \
  --leaf-sha256 "$ISSUED_LEAF_DER_SHA256" \
  --minimum-remaining-seconds "$APPROVED_REMAINING_SECONDS"
```

The probe opens one bounded TLS connection using the approved name for SNI.
It validates the path to the pinned root, requires an exact DNS SAN, compares
the served leaf to the supplied issuance fingerprint, and checks remaining
validity. The JSON records the public fingerprints, serial number and validity,
the endpoint and TLS version, the profile digest and the observation time.
Python 3.13 and later also record the verified chain fingerprints. Use that
runtime where the run requires intermediate fingerprints.
[Python TLS verification and peer-certificate inspection](https://docs.python.org/3.13/library/ssl.html).

For PKI-05, replay the public request with the same issuance review arguments
and add `--observation /restricted/evidence/tls-observation.json`,
`--address "$REVIEWED_INGRESS_IPV4"` and `--minimum-remaining-seconds
"$APPROVED_REMAINING_SECONDS"`. Also use the approved `--port` when it differs
from 443. This comparison requires a full verified chain from the original
probe. It checks the endpoint, timestamps, validity margin, serial, leaf,
SPKI, and chain against the issuance record. The result records both original
file hashes and grants no readiness credit. An independent reviewer still
authenticates the API, probe, and issuer records and reviews the actual method.

For PKI-05 and PKI-07, retain a baseline observation and repeat the probe with
the newly issued leaf fingerprint after renewal. For PKI-08, pass the
baseline observation's `publicKeySpkiSha256` as `--previous-key-sha256`
on the second probe. The probe requires the replacement certificate to be
served and rejects it if it shares the baseline public key. Retain the
before and after observations with the certificate serials and key
fingerprints. No private keys are needed. For an HA endpoint, collect
observations from the approved addresses and representative client locations
in the runbook. Record failures and their times in the run log, including
failures where the server still presents the previous leaf. Correlate both
observations with the request and issuance records, reload timeline, and
approved safety margin.

### Replay negative issuance observations

For PKI-06, approve each case before its authorized run. Give each case a
fresh value for the `certweaver.io/denial-case` label. Bind the namespace,
request name, effective requester, deliberately disallowed request spec, and
expected outcome. Use the approved identity for the actual attempt and keep
its Kubernetes audit records. Capture the complete API list for the case
label before creating the request and at the approved intervals until the
observation deadline. Keep the original responses and their capture times.

Use this read-only API path during the authorized evidence capture:

```sh
kubectl get --raw "/apis/cert-manager.io/v1/namespaces/${NAMESPACE}/certificaterequests?labelSelector=certweaver.io%2Fdenial-case%3D${CASE_LABEL}"
```

For offline replay, the case JSON uses schema
`certweaver.internal-https-denial-case.v1`. Supply the fields below and
independently record the SHA-256 of the exact approved file.

| Field | Value |
| --- | --- |
| `subjectSha256`, `runId` | Exact subject digest and run ID from the authorized staging procedure |
| `variant` | `unauthorized-identity`, `wrong-issuer`, `cross-tenant-name`, `forbidden-name`, `forbidden-usage`, `excessive-duration`, or `unauthorized-ca-signing` |
| `labelValue`, `namespace`, `requestName`, `requester` | The fresh case label, exact request identity, and expected immutable `spec.username` |
| `requestSpecSha256` | Canonical JSON SHA-256 of the approved API spec projection containing `request`, `issuerRef`, `isCA`, `duration`, and `usages`; use `null` for omitted fields and include API defaults in the projection |
| `outcome`, `denialReason` | `DENIED` with the expected condition reason, or `UNAPPROVED` with `denialReason` omitted |
| `windowOpensAt`, `windowClosesAt`, `observeThrough`, `maxGapSeconds` | Approved timezone-aware timestamps and the maximum interval between snapshots in whole seconds |

Build a JSON object with schema `certweaver.internal-https-denial-snapshots.v1`,
the approved `caseSha256`, and a `snapshots` array. Each entry has its
`observedAt` timestamp and the full API list object under
`certificateRequests`. Include an empty baseline and at least two
observations of the created request. Keep the namespace and label selection
consistent and collect both the API and signer audit records across the
whole approved retry window.

```sh
certweaver internal-https-denial-review --case /restricted/negative-case.json \
  --case-sha256 "$APPROVED_CASE_SHA256" \
  --snapshots /restricted/evidence/negative-case-snapshots.json
```

Replay verifies the bound requester and signed CSR, the complete list and
snapshot intervals, the same live object and immutable spec throughout, and
the absence of approval, issuance, or a returned certificate in the observed
states. A denial must retain the expected reason and transition time after it
first appears. Review API-server admission rejections separately against
their audit events. The independent reviewer authenticates the original
records, checks the actual negative case and policy, and examines the
continuous API and signer records for intervening attempts or unauthorized
signatures. Replay reports observed consistency and file hashes.
[CertificateRequest conditions](https://cert-manager.io/docs/usage/certificaterequest/),
[Kubernetes audit records](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/).

### Measure TLS continuity during the cutover

Before approving a production-launch HTTPS cutover, record the applicable
service in the `renewalSafetyByCertificateClass` objective. In `target`, enter
one line per in-scope HTTPS Certificate with the namespace, Certificate name,
client-facing DNS name, minimum remaining baseline validity at confirmed
adoption, and maximum gap between samples. Use seconds for both values.

```text
services/reports reports.services.example minimumRemainingSeconds=120 maximumGapSeconds=2
```

Set `unitAndWindow` to `seconds` and optionally append a semicolon and a
description of the window. Set `measurementRef` to the cutover run's
`procedureRef`. The numbers above are examples. Use the limits approved by the
service and PKI owners. The watch command checks the exact service and disallows
a lower minimum remaining lifetime or a larger maximum gap. The evaluator
checks the same objective during replay. Changing a value in the frozen
objective changes the scope digest and requires its approval again.

For controlled evidence, prepare the watch command with the proposed
endpoint, service profile, HTTP options, validity margin, sample count and
interval. Include `--baseline-leaf-sha256` from the approved pre-change
issuance record and `--max-gap-seconds` from the approved measurement
objective. Add `--print-capture-digest` to validate the entire service profile,
the approved public root supplied with `--root-ca`, and the proposed endpoint
locally before computing the SHA-256. Add one line of the form
`httpsCaptureSha256=HEX_DIGEST` to the run plan's `expectedOutcome` before
seeking authorization. The individual run decision will cover those settings.
The evaluator requires a replayable cutover artifact for any run with this pin.
For the authorized capture, replace `--print-capture-digest` with
`--staging-directory`, `--staging-config`, `--staging-inventory`,
`--authority-config`, and `--run-plan` using the checked files. The watcher
verifies both decisions before connecting, binds each sample to the run
and scope digests, and limits sampling to the authorized window. Include
enough time for the complete sequence and the final request.
Confirm the first sample served the approved baseline before triggering the
change. If the first sample fails that check, the watcher retains it and
stops. Previously generated capture digests must be regenerated and approved
because the digest now covers both the baseline and the maximum gap.
Generate a new digest for any production-launch run approved under the older
capture policy. The current digest also binds the Kubernetes namespace,
Certificate name and trusted root CA's DER SHA-256. Replay checks the TLS
version and, when the observer's Python exposes the verified chain, requires
its first fingerprint to match the served leaf and its last fingerprint to
match the approved root.

Pass the same `--run-plan` to the offline verifier. Review rejects a
different plan or changed capture settings and reports samples outside the
authorized window. Use the same baseline and maximum gap. The replacement
fingerprint comes from the independent issuance record after renewal.
Retain the original authorization record, run plan, observations and
verifier result. The result includes the raw log digest and the observed
initial and first replacement serials, public-key fingerprints, timestamps
and expiry times. Independent assurance still verifies
the controlled records and the actual observation method. The standalone
watch and review examples below also support fixture testing.

Start one observer from each approved relying-party path before the planned
change. Choose the sample count, interval, validity margin and maximum
sampling gap from the approved runbook. Capture the baseline before triggering
the authorized renewal. Keep sampling until at least two consecutive
connections serve the replacement. Redirect the JSON Lines output to
restricted run storage and retain any failed samples.

```sh
certweaver internal-https-watch --profile /restricted/internal-https.json \
  --root-ca /restricted/step-ca-root.pem \
  --name "$REVIEWED_SERVICE_DNS" --address "$REVIEWED_INGRESS_IPV4" \
  --minimum-remaining-seconds "$APPROVED_REMAINING_SECONDS" \
  --samples "$APPROVED_SAMPLE_COUNT" --interval-seconds "$APPROVED_INTERVAL_SECONDS" \
  > /restricted/evidence/tls-samples.jsonl
```

The watcher records every authenticated TLS attempt, including handshake failures.
It uses one fresh connection per sample and exits with status 2 after capturing
the complete series if any TLS attempt fails. At review, supply both independently
captured issuance fingerprints and the same profile, trust root and endpoint.

```sh
certweaver internal-https-verify-continuity --profile /restricted/internal-https.json \
  --root-ca /restricted/step-ca-root.pem \
  --name "$REVIEWED_SERVICE_DNS" --address "$REVIEWED_INGRESS_IPV4" \
  --minimum-remaining-seconds "$APPROVED_REMAINING_SECONDS" \
  --records /restricted/evidence/tls-samples.jsonl \
  --baseline-leaf-sha256 "$BASELINE_LEAF_DER_SHA256" \
  --replacement-leaf-sha256 "$REPLACEMENT_LEAF_DER_SHA256" \
  --max-gap-seconds "$APPROVED_MAXIMUM_GAP_SECONDS"
```

The offline review checks the complete sample sequence, timing, exact old and
new identities, key and serial changes, and the final two observations. It
uses both elapsed counters and UTC observation times to check the approved
gap budget, including time spent within each sample. The existing
`observedMaximumGapMs` field reports the elapsed-counter maximum. The review
allows old and new certificates to overlap during an HA rollout and records
the last sample that used the baseline. The second sample in the final
replacement-only sequence must confirm adoption while the baseline
certificate still has at least the approved minimum remaining lifetime.
The report includes the SHA-256 of the
original log bytes. Preserve the report, raw log, issuer records and approved
sampling plan together. Independent review must authenticate the evidence and
correlate the sample times with the actual change and recovery timeline. Add
negative issuance and approved renewal-dependency failure observations for the
applicable controls.

### Preserve and replay cutover evidence

With the exact run plan and raw records supplied to the offline verifier,
add `--evidence-output /restricted/evidence/internal-https-cutover.json`.
The new file contains the original JSON Lines bytes and the recomputed
report. The command prints its `evidenceSha256` and preserves an existing
file at the requested destination. It can retain a completed failed
observation with exit status 2. Keep incomplete captures as raw logs.

For independent replay, provide the same verification options and replace
`--records` with `--evidence-input /restricted/evidence/internal-https-cutover.json`.
Supply the SHA-256 recorded by the controlled evidence store as
`--expected-evidence-sha256`.
Use the controlled run plan, service profile, public CA, and leaf
fingerprints from the original issuance records. The verifier performs no
network requests. It verifies the complete file digest and recomputes the
report against the embedded sample bytes. It rejects a mismatch even if
the stored report claims success.

Retain the file in the approved evidence store. Use the SHA-256 of the
complete file as the evidence record's `sha256` and its actual controlled
location as `location`. Use the approved plan's `procedureRef` and
`subjectBindingSha256`, the final sample time as `observedAt`, and the
actual collection time as `collectedAt`. Reference the evidence ID from
the corresponding verification run. Map only the criteria supported by
this observation, and keep the independent issuance records, operator and
approval identities, and recovery and cleanup evidence alongside it.
Reviewers must authenticate the source of the bytes, assess the supported
criteria and record their decisions in the authority system.

To measure application availability on the same connections, pass all four
HTTP options to both commands:

```sh
--http-path "$APPROVED_HEALTH_PATH" --http-status "$EXPECTED_2XX_STATUS" \
--http-body-sha256 "$EXPECTED_RESPONSE_SHA256" --http-timeout-ms "$APPROVED_HTTP_TIMEOUT_MS"
```

Select a read-only, unauthenticated path on the actual service with a stable
response of at most 16 KiB. Record the expected SHA-256 from the approved
response fixture and the deadline from the approved measurement objective.
Every sample makes one HTTP GET through the same TLS connection that produced
the certificate observation. It uses the approved SNI name for the Host
header, including the port when needed. The observer records status, body hash
and HTTP duration without saving response bodies or following redirects.
The offline verifier reports failed HTTP samples separately from failed TLS
samples and rejects the qualified sequence if either occurs. Keep the approved
request and all client-side observations alongside the issuance records.
[HTTP/1.1 request targets and Host header](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2).

Use the 100 entries in `control-plan.json` to prepare actual procedures. Each
procedure must state prerequisites, authorized targets, commands or reviewed
manual actions, expected positive and adverse outcomes, objective measurements,
stop/rollback/cleanup, original evidence locations and the responsible verifier.
Scope and execution approvals precede observation. Keep failed runs and their
corrective reruns in controlled history.

| Qualification phase | Required results and control coverage |
|---|---|
| Baseline and deployment | Inspect prerequisites/targeting, deploy the exact candidate, repeat convergence, exercise drift/partial failure, and qualify selected sequential upgrades and rollback: GOV, CFG, TST. |
| PKI and isolation | Exercise allowed/denied requests, custody, actual consumer delivery/renewal/adoption, rotation/invalidation/trust rollover, access controls, tenant/network boundaries and abuse limits: PKI, SEC. |
| Availability and recovery | Run authorized node/process/dependency/partition/maintenance cases with client measurements; retrieve off-host backups and restore onto isolated replacements with bootstrap/key continuity and measured RTO/RPO: HA, DR. |
| Signals and responders | Test normal/adverse/missing telemetry, lifetime-aware alerts, approved delivery destinations, acknowledgement/escalation and deputy handoff: OBS, OPS. |
| Capacity and endurance | Apply the approved sustained/degraded workload and renewal burst, measure backlog recovery, quotas, headroom and soak/growth budgets: PERF. |
| Release and assurance | Reconcile the complete resolved inventory/licenses/SBOM and artifact trust, execute final candidate security/signing/consumer checks, retain protected evidence, and independently reproduce the assessment: SUP, EVD. |

Record each run in `assessment.verificationRuns`, evidence in `assessment.evidence`,
and every acceptance observation in the matching control's `criteriaResults`.
Use the schema's exact IDs, timestamps, subject bindings and references. Supply
the authenticated `run:RUN_ID` decision for the exact scope, procedure, operator,
expected outcome, and approved `windowStart` and `windowEnd` before the window
opens. Record the actual start and finish within that window. Supply the
`evidence:EVIDENCE_ID` review after collection, using a reviewer distinct
from the collector. Obtain the control review after evidence review and
after the verification timestamp for levels 3 and 4. The
[evaluator contract](enterprise-evaluator.md#binding-contract) defines all
purpose names, digest bindings, freshness and chronology rules.

## Approval checklist before release

- [ ] Review the six legacy-file replacements/retirements and the old staging workflow's retirement. The offline input commands support preparation; actual staging execution must be supplied by the approved runner/runbook for the frozen environment. Input inspection is not counted as live staging evidence.
- [ ] Complete exact-candidate CI, compatibility, security disposition and protected original evidence retention. Reconcile OS repositories, transitive chart/container/runtime inputs, licenses, publisher trust and support acceptance.
- [ ] Establish an eligible independent/code-owner/last-push review path and the approved verified signing/landing process required by protected main. A changed commit, artifact or profile receives the applicable requalification.
- [ ] Close all unmet criteria and affected findings/exceptions with evidence; a waiver cannot supply an assured point. Review change-impact and freshness for every evidence reuse.
- [ ] Independently accept each control at cumulative level 4, then all twelve category gates and activated conditional gates. Obtain six authenticated release-role approvals after control assurance review.
- [ ] Finalize the immutable subject and final assessment revision, rebind the review digest, qualify the real assurance backend, and independently reproduce the evaluator result: 100 current assured controls, exactly 100/100, passing gates and authorized production decision.

Run `certweaver enterprise-score assessment.json --json` to inspect the current
record. An independently qualified authority can be configured with the
mutual-TLS client described in the [evaluator contract](enterprise-evaluator.md).
