# Enterprise assessment evaluator

The enterprise v1 evaluator is implemented in `src/certweaver/enterprise.py`.
It is separate from the older `certweaver score` rubric. Implementing this
evaluator does not establish that any deployment satisfies the enterprise
framework or that EVD-04 has received independent assurance.

## Local commands

Prepare the actual staging input package and review requirements with
[`staging-init` and `staging-check`](staging-qualification.md). These commands
inspect input completeness and configuration/inventory consistency; they never
authenticate approvals, authorize execution or award enterprise points.

Create a blank assessment in a restricted working location:

```sh
certweaver enterprise-init -o .certweaver/enterprise/assessment.json
certweaver enterprise-score .certweaver/enterprise/assessment.json
certweaver enterprise-score .certweaver/enterprise/assessment.json --json
```

Initialization refuses to overwrite an existing file. Scoring reads the
assessment and evidence without modifying either. Exit 2 means incomplete or
invalid; exit 0 requires a fully assured, authorized result. The JSON export
contains the evaluator/catalogue versions, evaluation time, scope and review
digests, category totals, gate decisions, every control's claimed and accepted
level, owner/evidence/review references, and specific limitations.

The untouched template has **zero accepted proof**, 100 unassessed controls,
and twelve unknown gates. This is not a measurement that operational readiness
is zero. No authenticated production assessment has been performed.

## Trust boundary

By default the CLI denies assured credit. A controlled POSIX controller can
explicitly select an independently provisioned mutual-TLS authority with
`--authority-config /restricted/authority.json`. The JSON has four fields.

```json
{
  "origin": "https://assurance.example.invalid",
  "caFile": "/restricted/assurance-ca.pem",
  "clientCertificateFile": "/restricted/evaluator-client.pem",
  "clientKeyFile": "/restricted/evaluator-client.key"
}
```

Supply canonical absolute paths and restrict the key to its owner. Protect
the configuration and all credential paths through the controller's access
policy. Use a dedicated read-only client identity. The origin and CA come
from this configuration. Assessment locators are opaque request data.

The HTTPS client sends JSON POST requests to two fixed paths. The authority
must be configured out of band and must enforce:

- Current approval state, withdrawal/revocation, authorized actor identity,
  required domain role, separation of duties, and approval validity.
- The exact requested purpose and payload digest. An approval for another
  control, level, release role, subject, or revision cannot be substituted.
- Cumulative maturity semantics, actual execution methods, numeric objective
  interpretation, complete criterion coverage, and sufficiency of original
  evidence. A hash match alone cannot prove that a live test occurred.
- Approved access, retention, classification and network policy for controlled
  evidence. `evidence()` must enforce its own download size/time limits and
  return verified bytes or deny access. The evaluator rechecks the hash and
  rejects empty content or content over 64 MiB; it does not print the content.

`Approval` responses carry canonical actor identity and timezone-aware issue
and expiry times. The backend returns `None` on uncertainty. Service failures,
exceptions, expired/future approvals and self-review fail closed. The unit
test authority is explicitly a logic fixture; it must never be used as an
operational backend. Adding an editable trusted-names file would not satisfy
this boundary.

| Path | JSON request | Success response |
| --- | --- | --- |
| `/v1/resolve/approval` | `reference`, `purpose`, `payloadSha256` | JSON with the same three fields, `state: "APPROVED"`, canonical `actorRef`, and timezone-aware `approvedAt` and `expiresAt` |
| `/v1/resolve/evidence` | `location`, `sha256` | `application/octet-stream` with matching evidence bytes |

### Probe the configured authority before staging

An independent assurance owner can seed disposable records in the authority's
test scope and exercise the same read-only mTLS endpoints the evaluator uses.
Use the dedicated evaluator client credential on the controlled POSIX
controller. Store this plan in a private owner-only file and substitute real
test references and digests.

```json
{
  "schema": "certweaver.assurance-probe.v1",
  "approval": {
    "reference": "fixture:current",
    "purpose": "scope",
    "payloadSha256": "1111111111111111111111111111111111111111111111111111111111111111",
    "expectedActorRef": "reviewer:fixture"
  },
  "alternatePurpose": "staging:execution",
  "deniedApprovalRefs": {
    "revoked": "fixture:revoked",
    "expired": "fixture:expired",
    "unknown": "fixture:absent"
  },
  "evidence": {
    "location": "fixture:readable",
    "sha256": "2222222222222222222222222222222222222222222222222222222222222222"
  },
  "restrictedEvidence": {
    "location": "fixture:restricted",
    "sha256": "3333333333333333333333333333333333333333333333333333333333333333"
  }
}
```

Create the revoked and expired decisions for the same purpose and payload as
the current one. Confirm the unknown reference is absent. Choose a different
purpose the authority actually supports. Use the actual digest of the existing
restricted evidence object to test access policy. Confirm the client can obtain
the current decision and the readable object before running the negative tests.

```sh
certweaver assurance-probe --authority-config /restricted/authority.json \
  --plan /restricted/assurance-probe.json
```

The JSON report contains the plan SHA-256, timestamps, and check outcomes.
Denial checks require an explicit 403, 404 or 410. A transport failure or bad
response fails the probe even though the evaluator would deny credit in both
cases. The command exits 2 if any check fails. It omits locators, actors,
credentials and evidence bytes. Retain the private plan and authority-side
record and access audit with the report. Independently test separation of duties,
revocation freshness, authorization changes, required client authentication,
and fail-closed evaluation during service unavailability. This sampled report
alone grants zero readiness points.

Use HTTP 200 with one exact Content-Type and Content-Length. The client
rejects redirects, duplicate headers or JSON keys, expired or mismatched
decisions, and unexpected evidence bytes. The response wire size is bounded,
and headers and body share one request deadline. The authority should return 403,
404, or 410 for access denial, missing or withdrawn records. All other
responses deny credit. The authority must resolve current state on every
lookup and enforce the authenticated client's scope. The client does not
originate approvals or dereference assessment-supplied locations. Other
controlled applications can implement the Python `AssuranceBackend` protocol.

The real authority still needs to be selected, provisioned and independently
qualified. Exercises must cover actual identity and role enforcement,
withdrawal, changed payloads, wrong purposes and denied access.

Use a dedicated test identity and test-only records on the selected authority.
For each exercise, retain the request purpose and digest, service audit event
IDs, clock and timestamps, and the evaluator's decision. Keep keys and evidence
contents in their controlled locations. Have an independent reviewer inspect
the original records and repeat the failure cases.

| Exercise | Expected observation |
| --- | --- |
| Valid decision and original evidence | An authorized reviewer and evidence reader resolve the approved purpose, payload SHA-256 and original evidence hash. Record the actual role mappings and access policy. |
| Wrong context or role | A valid certificate without the required role, a mismatched purpose or digest, and a credential lacking read scope each fail. |
| Expired, superseded or revoked records | Resolve the approved record, withdraw or replace it through the authority, and repeat the same lookup. Credit based on the old record disappears. |
| Self-review | A synthetic assessment in which the collector or owner is also the reviewer loses the corresponding review credit. Replay with a distinct authorized reviewer. |
| Tampered or wrong-subject evidence | Change bytes in a test copy or substitute evidence from another subject. Assured credit is denied. |
| Service outage and slow or truncated responses | The client stops accepting decisions after a transport failure. Subsequent reads in that evaluation fail closed. Use a fresh evaluation after recovery. |

## Binding contract

`canonical_digest()` hashes UTF-8 JSON with sorted keys, compact separators,
unescaped Unicode, and no NaN/Infinity. Duplicate JSON keys are rejected before
validation. Maximum assessment size is 16 MiB. The v1 catalogue and structural
schema bytes are pinned in the evaluator; changing them requires an explicit
versioned implementation change rather than a path in an assessment.

`scope_digest()` binds the framework ID/version/digest, complete subject,
approved objectives, and conditional gate decisions. Keys ending in
`ApprovalRef` (case insensitive) are recursively omitted to avoid circular
references to approvals of that payload. Scope approval must precede evidence
observation and run authorization must precede execution. All source records'
`subjectBindingSha256` values must match this digest. Final release subject
identity requires a full Git commit, no working-tree patch, complete resource,
configuration, pipeline and packaging digests, and artifact digests/provenance
references.

`review_digest()` binds every assessment field except `$schema`, the derived
`results` and `gates` summaries, the `approvals` locator objects, and
`auditTrail`. Approval-reference keys are recursively omitted. This binds
criterion observations, maturity claims, ownership, evidence metadata/digests,
verification runs, findings, exceptions, change reviews and FINAL/DRAFT state.
Changing a covered claim invalidates existing domain and release approvals.
Audit entries are checked separately against their controlled record and the
review digest. Gate membership comes from the pinned catalogue, and gate
approval is requested for its exact gate purpose against the review digest.

The backend receives the following purpose strings:

| Purpose | Payload |
|---|---|
| `scope` | Scope digest |
| `objective:OBJECTIVE_NAME` | Scope digest |
| `applicability:CONTROL_ID` | Scope digest |
| `run:RUN_ID` | Canonical digest of `scopeSha256`, `runId`, `procedureRef`, `operatorRef`, `expectedOutcome`, `windowStart` and `windowEnd` |
| `staging:execution` | Canonical digest of the purpose, scope, checked package, exact inventory and verified artifact provenance |
| `evidence:EVIDENCE_ID` | Review digest; approval follows collection |
| `control:CONTROL_ID:level:N` | Review digest; domain reviewer attests cumulative level N |
| `gate:G-NN` | Canonical digest of `reviewSha256`, `gateId`, `checkedAt` and `rationale` |
| `closure:findings:ID` / `closure:exceptions:ID` | Review digest; disposition follows closure |
| `change:ID` | Review digest |
| `audit:ID` | Canonical digest of `reviewSha256` and `event`, the exact audit record with `controlledRecordRef` omitted |
| `release:ROLE` | For production launch, canonical digest of `reviewSha256` and `artifactProvenanceSha256`. Other claims use the review digest. |

The domain approval service must retain the inspectable payload corresponding
to each digest. Receiving only a digest does not itself establish the truth of
its records. Actor references must use canonical identities so aliases cannot
bypass independence checks.

### Export approval bindings

Use the same restricted assessment revision for the export and for independent
review. The command produces purpose and digest pairs plus a JSON Pointer to
the assessment field that holds the authority's reference.

```sh
certweaver enterprise-approval-bindings /restricted/assessment.json --phase scope
certweaver enterprise-approval-bindings /restricted/assessment.json --phase execution
certweaver enterprise-approval-bindings /restricted/assessment.json --phase review
certweaver enterprise-approval-bindings /restricted/assessment.json --phase release \
  --source-checkout /restricted/checkout \
  --provenance-inputs /restricted/provenance-inputs.json
```

- **Scope** exports the scope, objective and applicability purposes. Complete
  the applicable staging inputs and review their exact scope before recording
  decisions.
- **Execution** exports bindings from already recorded runs and their retained
  staging execution records. Prepare new run plans through `staging-check`.
  Preserve the original authorization and reject retrospective approvals.
- **Review** exports the bindings for recorded evidence, claimed controls,
  populated category gates, closures, change-impact reviews and audit events.
  The authority still applies evidence, chronology and role checks.
- **Release** requires a FINAL assessment. For production launch it verifies
  the committed source and signed provenance before exporting the release
  role bindings. A missing or rejected proof returns no release bindings
  and exits 2.

The report's `referenceRecorded` field indicates whether the assessment
contains a locator. The export grants zero credit and never looks up a
recorded approval. Keep the export alongside the exact assessment and original
records. Use `enterprise-score` with the controlled authority to verify
approval state, all 100 controls and the gate decisions.

Evaluator 1.2.0 adds the authorized window to each run record and to the
run-approval digest. Existing run records require a window from the original
controlled authorization. For runs without prior documented window approval,
qualify a new run after obtaining the decision. When migrating an existing
approved run, the authority must preserve the original issue time and verify
the original approved scope and window before binding it to the new digest.
The run decision must exist by the window start, remain valid through its end,
and follow authenticated scope, objective and applicability reviews. Record
actual `startedAt` and `finishedAt` within the approved window. The Python
helpers `run_authorization_digest()`, `gate_review_digest()` and
`audit_record_digest()` calculate the required digests. Use an immutable
controlled procedure reference. Keep the original run decision inspectable
after its authorization window ends. The authority reports its current
withdrawal or revocation state, and the evaluator checks the decision's
timestamps against the historical run window.
Category checks follow the authenticated assurance reviews of
their required controls. Audit approval must resolve to the actor identified
in the event.

## Evaluation rules and boundaries

Evaluator 1.8.0 verifies the historical staging package decision for
production-launch runs. Copy `run.stagingExecution` from a verified staging
report into the assessment run record. Its approval reference must resolve
for the digest recomputed from the assessed scope and the retained package,
inventory and provenance digests. The recomputed digest must match the
single `stagingExecutionSha256=HEX` line in the approved expected outcome.
The package decision must follow the prerequisite scope, objective and
applicability decisions, be valid when the run decision was issued, and
cover the complete run window. The authority must still report its current
revocation state. Recover the original approval and digests for existing
records or perform a newly authorized run. Keep the checked staging reports
and original retained inputs so the independent reviewer can inspect what
the approval covers.

Evaluator 1.9.0 also requires `qualificationValidUntil` in each retained
production-launch package binding. The authenticated package digest covers
this timestamp. The evaluator rejects a run whose approved window extends
beyond it. Older package approval digests omit the deadline. Qualify a new
run under a package decision that includes it.

Evaluator 1.10.0 also requires the retained production-launch package
binding to name the change authority and deputy. Both canonical actor IDs
are covered by the package digest. The authenticated package and run
decisions must each name one of those actors. The run operator remains
ineligible to approve their own run. Package decisions from an older
digest require reapproval before a new run.

Evaluator 1.11.0 independently verifies production-launch artifact signatures
and a current signed qualification receipt with verified checksum and original
report bytes before it can return 100/100 and
`APPROVED`. Prepare the same [consumer provenance input format](staging-qualification.md)
used for staging, with the approved repository, signing workflow revision,
source ref and commit, trust root and verifier pins. Obtain the trust inputs
independently of the candidate and supply them on the controller.

```sh
certweaver enterprise-score /restricted/staging/assessment.json \
  --authority-config /restricted/authority.json \
  --source-checkout /restricted/consumer/release-source \
  --provenance-inputs /restricted/consumer/provenance-inputs.json --json
```

The evaluator exports `artifact_provenance_sha256` for the verified report
and `release_approval_sha256` for the payload to use for each release role.
Retain the exact report inputs with the release record. The authority must
authenticate the reported artifact and trust policy before issuing decisions
for the new payload. Release decisions follow the independent control and gate
reviews and the signed receipt's completion time. Refreshing the receipt or
changing any verified bundle or policy pin changes the release approval
payload. Historical staging decisions still bind to the original qualification
used for their approved run.

Evaluator 1.12.0 also requires the independent scorer to read the exact
assessed Git commit and match the committed deployment, pipeline, and
packaging fingerprints. The checkout may contain other work. The verifier
reads the named commit's blobs and file modes directly. The result reports
`committed_source_verified`. Staging preflight and run-bound HTTPS capture
also require this check for a production launch. Repeat preflight with
the reviewed checkout. A successful source check leaves the existing approval
digests intact because they already cover the three subject fingerprints.

Evaluator 1.13.0 requires every retained production-launch run to include
`effectiveInventorySha256` in the authenticated staging package binding.
Run the offline staging check with the approved controller's pinned
Ansible installation before requesting the package and run decisions. The
digest covers the Ansible Core version, host and group membership and order,
and resolved inventory variables. Retain the original checked package and
its approval record. Older production-launch decisions that omit this digest
need a new qualification run. Review the actual command and observed
targeting separately for CFG-07.

Evaluator 1.14.0 also requires `playbookTargetingSha256` in retained
production-launch package bindings. It covers the committed entrypoint's
top-level play targets, host membership, order and privilege overrides, and serial batch
settings. Approve the newly checked package and run when this field is
absent from older approvals.

Evaluator 1.15.0 requires a replayable controller receipt and an independently
reviewed transcript in any verification run that declares `stagingDeploySha256`.
The receipt binds the full playbook entrypoint, package, inventory, targeting
digest, approved window and actual controller outcome. The original transcript
must match both the size and SHA-256 recorded in the receipt. The receipt
may support CFG-07, EVD-01 and EVD-02. Other controls require their own
observations, with authority and independent review as usual.
[Collecting deployment evidence](staging-qualification.md#run-the-full-reviewed-deployment).

Evaluator 1.5.0 checks recognized internal HTTPS cutover evidence against the
original verification run. The report and every embedded sample must agree on
the run ID, subject, authorization digest and window. The evidence observation
time must match the recorded final sample time, and the sample series must fit
the run's actual start and finish. A cutover artifact can support multiple
controls in that run. Reusing it in another run, including one with the same
procedure and overlapping window, fails verification.

Evaluator 1.7.0 requires at least one valid replayable cutover artifact in
every run that declares an HTTPS capture policy. The run plan accepts one
`httpsCaptureSha256=HEX` line, and staging preflight rejects malformed or
duplicate pins before requesting a decision. Other evidence in the same run
can still support its corresponding controls. A run without a capture pin
continues to use the approved procedure and evidence applicable to that run.

The evaluator also recomputes the cutover report from the embedded samples
and the capture policy bound to the authorized run. It rejects changes to
the approved gap, inconsistent HTTP observations, and unchanged keys.
From evaluator 1.26.0, launch cutovers also bind their namespace, Certificate,
DNS name, sampling gap and minimum remaining baseline lifetime to the owner's
`renewalSafetyByCertificateClass` objective and matching measurement procedure.
See [the staging objective format](staging-qualification.md#measure-tls-continuity-during-the-cutover).
Reviewers must independently confirm the original profile, trust root and
issuance fingerprints, authenticate the observation's origin, and approve
the criteria it supports. Retain failed cutovers with their actual outcome.

Evaluator 1.6.0 replays RKE2 recovery evidence for DR-08 from the retained
manifest, timeline, snapshot integrity receipt and recovered canary.
It checks the preauthorised manifest pin, approved scope and RTO/RPO targets,
exact verification run, complete chronology, and calculation. A DR-08 run
with a recovery manifest pin requires a replayable artifact in each DR-08
criterion it verifies. Independent reviewers authenticate the receipt,
recovery milestones and canary provenance. The artifact is restricted
because it contains the original input records.
[Recovery evidence procedure](operations.md#check-the-retrieved-snapshot-and-measure-the-rehearsal).

Evaluator 1.27.0 replays v3 RKE2 PKI image and issuer observations under
PKI-14. It hashes the embedded policy bytes, validates the issuer profile and
public root against the approved pins, and reruns the Pod, image and issuer
checks. It checks the frozen configuration digest, signed run authorization,
approved capture settings, collector identity and timestamps. A run with a
`pkiImageCaptureSha256` pin requires a successfully replayed capture. The
same criterion also needs independently reviewed evidence for the applicable
lifecycle outcome. Reviewers verify the real collection source and replay
against the original reviewed configuration and OCI artifacts with the
staging review command.
[PKI capture and review procedure](staging-qualification.md#automated-pki-evidence-capture).

The evaluator checks all 100 one-point records and exact immutable criteria
through the pinned schema, then recomputes accepted quarter-point credit.
An observed failed criterion receives zero. A blocked control may retain a
proved lower level. Declaring a lower level alone earns no credit: scope,
ownership, subject-bound evidence and a trusted cumulative domain review are
required. Levels 3 and 4 additionally require passing criterion/run coverage,
valid chronology, and current verification; level 4 requires current
independent assurance and accepted ownership.

Evaluator 1.3.0 requires the authenticated evidence reviewer to differ from
the collector. A control's independent review must follow the authenticated
reviews of all evidence it cites. At levels 3 and 4, record the verification
time after the cited evidence is collected and its verification runs end.
The independent control approval must follow that verification time. Evidence
and control reviews recorded at the same instant satisfy the ordering check.
If an earlier decision fails these checks, obtain a current decision after
the required review steps and retain the earlier record for audit.

Local evidence must be a regular nonempty file under the bundle; absolute,
drive-qualified, parent-traversal and backslash paths, symlinks, missing files,
digest mismatches and synthetic deployment evidence are rejected. Controlled
locations require the independently configured backend. All evidence and runs
are inspected, including unreferenced records. Failed records cannot be hidden
by deleting their references. Preserve earlier failed assessment revisions in
controlled history and produce a new, reviewed corrective revision.

Evidence obeys both its declared freshness window and its control's window;
an editable expiry date cannot extend either. Windows are 90 days for policy,
7 days for candidate CI, 24 hours for security disposition, 30 days for live
qualification/review, and 365 days for provider standing. The schema has no
typed discriminator for mixed CI/live observations, so v1 conservatively
applies the seven-day limit to `mixed7_30`. The provider's release applicability
still requires a review within 30 days at assured level. Approved policy
equivalents require a separately authorized versioned profile/integration;
there is no runtime switch that silently relaxes these defaults.

Gates use the pinned mandatory controls and authenticated conditional
decisions. All required controls must be current level 4, with separate gate
approval. Full score additionally requires all 100 controls, even when a
conditional gate is inactive. Open findings prevent credit for their affected
controls. Open P0/P1 findings and unresolved criterion exceptions prevent final
approval. CLOSED records require authenticated closure and inspectable proof.
Change-impact records require disjoint, complete control coverage and the
current subject; unsupported evidence reuse remains rejected.

Stored totals, control counts and gate verdicts are checked against recomputed
records. An invalid assessment envelope grants zero accepted points and
exports the original claims plus rejection reasons. This conservative rule
prevents a misleading accepted 100 accompanied by an authorization error.
Conditional production approval is not issued by this implementation; an
incomplete result remains NOT_APPROVED. Partial accepted credit is still
reported when its assessment envelope and lower-level proofs are valid.

The evaluator cannot independently authenticate local files, prove observations
from arbitrary text, discover an omitted real-world incident, decide whether
an organization froze adequate objectives, or perform the live tests. Those
responsibilities remain with the controlled evidence/approval integration and
accountable independent reviewers. Final qualification must exercise that
integration and independently reproduce the assessment before EVD-04 is
assured.
