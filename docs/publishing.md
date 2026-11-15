# Publishing to GitHub and GitLab

See [release qualification and publication gates](release-gates.md) for the
current job dependencies, permission boundaries, archive inspection, artifact
handoff/provenance checks, local verification and remaining hosted qualification.

The local jobs preserve the required `main` check names. `CI / test` aggregates
both complete test/package matrices and fails if either matrix does not succeed;
`Security / scan` and `CodeQL / Analyze Python` retain their protected contexts.
The separate CodeQL/Trivy security-service checks also remain required. See the
[protected-check contract](release-gates.md#protected-check-names-and-matrix-completion).
Security and CodeQL were initially observed disabled for inactivity on
2026-11-03. After the user explicitly approved activation, both were enabled
and independently confirmed `active` by the public API. Successful exact-candidate
hosted execution is still needed before publication; enabling the schedules
does not publish or qualify the local candidate.

GitHub and GitLab use `scripts/qualify-release.py` for the common artifact checks.
The current tool lock requires a Linux/amd64 qualification runner. GitLab's
Maintainer-only candidate artifact setting requires GitLab 18.4 or later;
project job-token visibility and protected-tag settings need separate verification.
Candidate handoffs also retain a derived qualification record that binds the
artifact and policy hashes, scanner/tool identities and vulnerability database
freshness. GitHub verifies and attests this record before publication; only
`dist/*` becomes release assets. The record omits raw logs and secret match
contents. Original evidence still needs separately approved protected retention;
GitHub candidate artifact visibility follows repository permissions.

The [GitLab.com signed-candidate policy](gitlab-release.md) additionally defines
source/lock scanning, authenticated protected job claims and an isolated consumer
checkout. It awaits actual project/protection/runner qualification and independent
hosted signing/intake proof. GitLab stops at verified candidate artifacts; its
durable versioned publication destination/policy remains to be selected.

GitHub's canonical repository is
[Yunushan/certweaver](https://github.com/Yunushan/certweaver).
The local code-owner mapping follows the existing
[readiness PR #7](https://github.com/Yunushan/certweaver/pull/7).
Verify the responsible reviewers and effective hosting protections before
merging; repository ownership does not establish independent deployment assurance.

### Verify the hosted main branch for SUP-08

Before collecting evidence, have the release owner approve the repository,
branch, exact commit, required context names and GitHub App IDs, and the exact
pull request review settings. Record them in `POLICY.json` with schema
`certweaver.github-branch-policy.v1`. The `checks` field is an array of objects
with `context` and `app_id`, and `reviews` holds the four review settings from
the classic branch protection API. The solo-maintainer settings still need
independent evidence review under the enterprise rubric.

From a trusted controller, use authenticated read-only access to collect
the four original GitHub responses in sequence. Use a fresh private directory
and the exact commit already recorded in the policy. The full branch
protection response requires repository Administration read access for a
fine-grained token. Keep the token in the authenticated CLI session.

```bash
umask 077
mkdir "$EVIDENCE_DIR"
gh api repos/Yunushan/certweaver/branches/main > "$EVIDENCE_DIR/branch-before.json"
gh api repos/Yunushan/certweaver/branches/main/protection > "$EVIDENCE_DIR/protection.json"
gh api "repos/Yunushan/certweaver/commits/$EXPECTED_COMMIT" > "$EVIDENCE_DIR/commit.json"
gh api repos/Yunushan/certweaver/branches/main > "$EVIDENCE_DIR/branch-after.json"
python scripts/check-github-branch-evidence.py "$EVIDENCE_DIR" --policy POLICY.json
```

Stop if any provider request fails. Preserve the fresh observation time,
collector identity, policy and original response files in the approved
evidence store. Have the independent reviewer compare the snapshots with
GitHub and review the exact hashes. The replay covers classic branch
protection, the named check providers and the signature of the observed head.
Verify any applicable rulesets, check run conclusions, release environments
and identity permissions using their own original records. SUP-08 also
requires an authorized rehearsal, untrusted-context denial and credential
revocation evidence.

To replay public check runs for the exact commit against the same provider
pairs, capture GitHub's latest Check Runs response and its headers. Use an
unused evidence filename and retain the request URL and collection time.

```bash
gh api --include "repos/Yunushan/certweaver/commits/$EXPECTED_COMMIT/check-runs?filter=latest&per_page=100"
python scripts/check-github-branch-evidence.py "$EVIDENCE_DIR/check-runs.json" --policy POLICY.json --check-runs
```

Save the response body alone as `check-runs.json` and retain the headers
alongside it. The replay accepts a single complete response below 100 runs.
If a pagination link is present or the results exceed that limit, review
the check suites and pagination separately. The replay reports exact
context and app pairs, returns 2 when any pair lacks a successful observed
result, and leaves commit statuses, effective branch rules, PR mergeability
and control acceptance for their own evidence.

### Verify hosted release environments for SUP-08

Review a policy for the same repository and exact version tag as the release
candidate. Record the approved GitHub user or team IDs and wait duration in
minutes for both environments. The staging provenance workflow requires
`staging-provenance` to admit the `main` branch. The release workflow uses
`release` and requires the reviewed exact tag. Both environments require
explicit custom ref policies and prevention of self-review.

Use read-only GitHub access to retain the environment response, its ref-rule
list, the ref-rule list again, and the environment response again, in that
order. Keep them in separate `staging-provenance` and `release` directories,
using `environment-before.json`, `refs-before.json`, `refs-after.json`, and
`environment-after.json`. Set `per_page=100` for the ref-rule list and verify
its pagination headers against the retained authenticated response.

```sh
python scripts/check-github-environment-evidence.py ./environment-snapshots \
  --policy ./reviewed-environment-policy.json
```

Have the independent reviewer confirm the authenticated request URLs,
response times, environment identity, and hashes from the replay. Where the
REST response omits the rule's ref type or the administrator bypass setting,
retain the relevant settings from the authenticated GitHub environment page.
Verify the effective reviewer eligibility and access, absence of unintended
custom protection rules, workflow permissions and identity, applicable tag
protections, and the authorized rehearsal, denial, and revocation records.
An observable-fields match supplies part of the SUP-08 evidence. The review
must establish effective authorization for the exact release.
[GitHub environment settings](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)
and [deployment ref policy API](https://docs.github.com/en/rest/deployments/branch-policies).

Before publication, the release job verifies every candidate file and the
qualification receipt against the bundle written by its own attestation step.
Verification binds the repository, workflow path, signer and source commit,
tag ref, and GitHub-hosted runners. Retain the hosted run's verification
results with the release identity review.
[GitHub CLI attestation verification](https://cli.github.com/manual/gh_attestation_verify).

[GitHub branch protection API](https://docs.github.com/en/rest/branches/branch-protection)
and [commit API](https://docs.github.com/en/rest/commits/commits#get-a-commit).

Prepare changes on a review branch and use the existing pull-request process.
Reconcile an existing readiness PR before updating or superseding it; preserve
its history and explain intentionally replaced code and verification paths.
Do not publish a synthetic verification commit as an approved release or reuse
another commit's green checks as exact-candidate evidence. Repository-local
patches and test fixtures remain distinct from the final reviewed commit.

After review, merge through the hosting policy and identify the exact approved
`main` commit. The signed `vX.Y.Z` release tag must match both version metadata
and that intended commit. Its release workflow must rerun the required quality,
security, build, artifact qualification and provenance checks at the tagged
subject before publication. Never move an existing release tag. The configured
release environment, signer/tag protections and authorized release decision
remain external acceptance requirements.

An optional GitLab mirror needs an independently approved project, remote,
access policy and release destination. It must preserve the reviewed source
identity and must not bypass the canonical review or release process.

Enable protected branches, mandatory reviews, secret scanning, dependency updates, private vulnerability reporting, signed tags, and CI variables appropriate to each platform. Never put deployment secrets into repository variables that are exposed to untrusted pull/merge request pipelines.

The default repository uses Renovate instead of Dependabot so updates can be
release-aged, grouped, and rate limited. Keep the dependency dashboard enabled
and merge only after CI and security scans are green.

Ansible collections are pinned to the versions exercised by repository
validation. Update their pins as a reviewed dependency change and rerun the
production-profile lint and all playbook syntax checks before release.

Build and smoke-test the distribution before tagging:

```bash
python scripts/install-python-deps.py build
python scripts/build-package.py --commit "$EXPECTED_COMMIT"
python scripts/check-package-reproducibility.py --commit "$EXPECTED_COMMIT"
python scripts/check-wheel.py dist/*.whl
```

See [Python dependency locks](python-dependencies.md) for the source-bound runtime,
build and development profiles, regeneration and required review. CI and the
candidate runtime qualifier enforce exact hashes; generic library metadata ranges
do not substitute for that qualified installation path.
`EXPECTED_COMMIT` is the full intended source commit; the checkout and build
outputs must be fresh. The [package reproduction contract](reproducible-packages.md)
documents metadata normalization, the second locked environment and the required
byte-identical comparison before release qualification.

The wheel includes the schema, adapter registry, pinned version configuration,
Ansible playbooks and roles, Kubernetes values, container configuration, example
profiles, and collection requirements. Installed commands resolve these bundled
resources without requiring a source checkout. The smoke test installs the wheel
into a temporary directory, compares every deployment resource with its source
hash, and exercises the CLI from outside the repository. Its deployment check
uses a stub and does not contact hosts.

CI also rebuilds a wheel from the source distribution and runs the same smoke
test. Python 3.11 uses Ansible Core 2.19; Python 3.12 and later use Core 2.21.
Native Windows can run configuration and evidence commands; use a Linux control
environment for Ansible deployment.

Release tags must match both the package metadata and module version, for
example `v0.1.0`. The GitHub release job rejects a mismatched tag before publishing
artifacts. Release artifacts include the wheel, source distribution, repository
archives, SBOM, checksums, and the verified `release-provenance.jsonl` bundle.
The [consumer verification instructions](release-gates.md#artifact-identity-and-provenance)
show how to verify a downloaded asset against the reviewed tag and commit.
HIGH or CRITICAL Trivy
findings fail the security workflow and must be resolved before release.
