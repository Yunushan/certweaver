from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from . import __version__
from .assurance import HttpsAssuranceBackend
from .assurance_probe import probe_authority
from .config import _get, load_config, validate_config
from .config import required_deployment_secret_files as _required_secret_files
from .controller import probe_windows_controller
from .enterprise import (
    canonical_digest,
    evaluate_enterprise,
    initialize_enterprise,
    read_document,
    scope_digest,
)
from .enterprise_approvals import APPROVAL_PHASES, approval_bindings
from .errors import CertWeaverError, ConfigurationError
from .github_staging_collect import collect_staging_records
from .internal_denial import review_internal_denial
from .internal_https import (
    HttpsCapture,
    approved_capture_digest,
    capture_policy,
    http_sample_policy,
    probe_internal_https,
    render_internal_https,
    verify_internal_https_continuity,
    watch_internal_https,
)
from .internal_issuance import review_internal_issuance
from .kubeadm import preflight_inventory, render_managed_load_balancer
from .kubeadm_packages import verify_packages
from .kubeadm_provision import provision
from .pki_binding import verify_capture_binding
from .pki_capture import capture_pki_runtime, containerd_projection, pki_capture_digest
from .pki_runtime import review_pki_runtime
from .readiness import (
    assess_evidence,
    assessment_markdown,
    repo_score,
    score_markdown,
    write_evidence_bundle,
)
from .recovery import check_rke2_backup, review_rke2_recovery
from .registry import load_registry, project_root
from .render import execution_plan, playbook_for_mode, write_inventory
from .rke2_ha04 import LIMIT as HA04_EVIDENCE_LIMIT
from .rke2_ha04 import (
    PROXY_BINDING_SCHEMA,
    approved_policy,
    assemble_evidence,
    capture_client,
    capture_direct_probe,
    policy_digest,
    replay,
    verify_objectives,
)
from .rke2_ha04 import document as ha04_document
from .ssh_host_keys import pinned_ssh_args
from .staging import (
    check_staging,
    initialize_staging,
    read_run_plan,
    rke2_readiness_overlay,
    run_plan_binding,
)
from .staging_deployment import record_execution
from .staging_provenance import verify_github_provenance
from .staging_source import source_fingerprints


def _config_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-c", "--config", default="certweaver.yml", help="Configuration YAML")


def _print_validation(config_path: str, fail: bool = True) -> int:
    config = load_config(config_path)
    result = validate_config(config)
    for warning in result.warnings:
        print(f"WARNING: {warning}")
    for error in result.errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if result.ok:
        print("Configuration is valid")
        return 0
    return 2 if fail else 0


def command_validate(args: argparse.Namespace) -> int:
    return _print_validation(args.config)


def command_matrix(_: argparse.Namespace) -> int:
    registry = load_registry()
    headers = ("#", "slug", "name", "maturity", "targets", "modes")
    rows = []
    for idx, adapter in enumerate(registry.values(), start=1):
        rows.append(
            (
                str(idx),
                adapter.slug,
                adapter.name,
                adapter.maturity,
                ",".join(adapter.targets),
                ",".join(adapter.modes),
            )
        )
    widths = [max(len(row[i]) for row in [headers, *rows]) for i in range(len(headers))]
    print("  ".join(value.ljust(widths[i]) for i, value in enumerate(headers)))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(value.ljust(widths[i]) for i, value in enumerate(row)))
    return 0


def command_plan(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    result = validate_config(config)
    result.require_ok()
    for idx, item in enumerate(execution_plan(config), start=1):
        print(f"{idx:02d}. {item}")
    for warning in result.warnings:
        print(f"WARNING: {warning}")
    return 0


def command_render(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    validate_config(config).require_ok()
    if readiness_path := getattr(args, "rke2_readiness_config", None):
        config = rke2_readiness_overlay(config, readiness_path)
    destination = write_inventory(config, args.output)
    print(destination)
    return 0


def command_kubeadm_preflight_inventory(args: argparse.Namespace) -> int:
    profile = load_config(args.config)
    print(yaml.safe_dump(preflight_inventory(profile), sort_keys=False), end="")
    return 0


def _internal_https_profile(path: Path) -> dict:
    try:
        return read_document(path)
    except ConfigurationError as error:
        raise ConfigurationError("Cannot read internal HTTPS profile as unique-key JSON") from error


def command_internal_https_render(args: argparse.Namespace) -> int:
    profile = _internal_https_profile(args.profile)
    if (args.verify_manifest is None) != (args.expected_manifest_sha256 is None):
        raise ConfigurationError("Supply the reviewed manifest and its expected SHA-256 together")
    rendered = yaml.safe_dump_all(
        render_internal_https(profile, args.root_ca), sort_keys=False, line_break="\n",
    )
    if args.output is None and args.verify_manifest is None:
        print(rendered, end="")
        return 0

    manifest = rendered.encode("utf-8")
    digest = hashlib.sha256(manifest).hexdigest()
    if args.verify_manifest is not None:
        if args.expected_manifest_sha256 != digest:
            raise ConfigurationError("Rendered HTTPS manifest differs from the approved SHA-256")
        try:
            with args.verify_manifest.open("rb") as saved:
                matches = saved.read(len(manifest) + 1) == manifest
        except OSError:
            raise ConfigurationError("Cannot read the saved HTTPS manifest") from None
        if not matches:
            raise ConfigurationError("Saved HTTPS manifest differs from the reviewed profile")
    else:
        try:
            with os.fdopen(
                os.open(
                    args.output,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                    0o600,
                ),
                "wb",
            ) as saved:
                saved.write(manifest)
        except OSError:
            raise ConfigurationError("Cannot write a new HTTPS manifest file") from None

    print(json.dumps({
        "schema": "certweaver.internal-https-manifest.v1",
        "profileSha256": canonical_digest(profile),
        "rootDerSha256": profile["rootDerSHA256"],
        "manifestSha256": digest,
    }, indent=2))
    return 0


def command_internal_https_probe(args: argparse.Namespace) -> int:
    observation = probe_internal_https(
        _internal_https_profile(args.profile),
        args.root_ca,
        dns_name=args.name,
        address=args.address,
        port=args.port,
        expected_leaf_sha256=args.leaf_sha256,
        minimum_remaining_seconds=args.minimum_remaining_seconds,
        previous_key_sha256=args.previous_key_sha256,
    )
    print(json.dumps(observation, indent=2))
    return 0


def command_internal_https_issuance_review(args: argparse.Namespace) -> int:
    report = review_internal_issuance(
        _internal_https_profile(args.profile), args.root_ca, args.certificate_request,
        dns_name=args.name, certificate_uid=args.certificate_uid,
        observation_path=args.observation, address=args.address, port=args.port,
        minimum_remaining_seconds=args.minimum_remaining_seconds,
    )
    print(json.dumps(report, indent=2))
    return 0


def command_internal_https_denial_review(args: argparse.Namespace) -> int:
    report = review_internal_denial(args.case, args.case_sha256, args.snapshots)
    print(json.dumps(report, indent=2))
    return 0


def command_staging_pki_image_review(args: argparse.Namespace) -> int:
    report = review_pki_runtime(
        args.policy, args.policy_sha256, args.observations, args.config, args.oci_blobs,
        issuer_profile=args.issuer_profile, issuer_root_ca=args.issuer_root_ca,
        run_plan=read_run_plan(args.run_plan) if args.run_plan is not None else None,
    )
    print(json.dumps(report, indent=2))
    return 0


def command_staging_pki_image_capture(args: argparse.Namespace) -> int:
    required_run = (args.run_plan, args.staging_directory, args.staging_inventory,
                    args.authority_config)
    run_requested = any(value is not None for value in (
        *required_run, args.provenance_inputs, args.source_checkout, args.step_ca_oci_blobs,
    ))
    if args.print_capture_digest:
        if run_requested:
            raise ConfigurationError("Print the PKI capture digest before supplying run options")
        print(pki_capture_digest(
            args.policy, args.policy_sha256, args.config, args.oci_blobs,
            origin=args.api_origin, ca_sha256=args.api_ca_sha256,
            issuer_profile=args.issuer_profile, issuer_root_ca=args.issuer_root_ca,
        ))
        return 0
    required_capture = (args.api_ca, args.client_cert, args.client_key, args.output)
    if any(value is None for value in required_capture):
        raise ConfigurationError("PKI capture requires the API CA, client credentials and output")
    if run_requested and any(value is None for value in required_run):
        raise ConfigurationError(
            "Run-bound PKI capture requires the staging directory, inventory, authority and plan"
        )
    report = capture_pki_runtime(
        args.policy, args.policy_sha256, args.config, args.oci_blobs, args.output,
        origin=args.api_origin, api_ca=args.api_ca, api_ca_sha256=args.api_ca_sha256,
        client_cert=args.client_cert, client_key=args.client_key,
        issuer_profile=args.issuer_profile, issuer_root_ca=args.issuer_root_ca,
        containerd=args.containerd_proof,
        authorize=(lambda capture: _authorize_pki_image_capture(args, capture))
        if run_requested else None,
    )
    print(json.dumps(report, indent=2))
    return 0


def _authorize_pki_image_capture(args, capture):
    plan = read_run_plan(args.run_plan)
    binding = run_plan_binding(plan)
    verify_capture_binding(capture, plan, binding)
    report = check_staging(
        args.staging_directory, config_path=args.config, inventory_path=args.staging_inventory,
        run_plan_path=args.run_plan, provenance_inputs=args.provenance_inputs,
        source_checkout=args.source_checkout, backend=HttpsAssuranceBackend(args.authority_config),
        pki_image_capture=capture, step_ca_oci_blobs=args.step_ca_oci_blobs,
    )
    run = report.get("run", {})
    if run.get("status") == "PLAN_INVALID":
        raise ConfigurationError(run.get("issue") or "Invalid PKI staging run plan")
    if (
        not report["authorizationVerified"] or not run.get("authorizationVerified")
        or not run.get("windowOpen") or any(run.get(key) != value for key, value in binding.items())
    ):
        raise ConfigurationError("PKI capture requires a verified open staging run")
    return binding


def command_staging_pki_containerd_proof(args: argparse.Namespace) -> int:
    report = containerd_projection(sys.stdin.buffer, args.node, args.container_id)
    print(json.dumps(report, indent=2))
    return 0


def _pki_replay_arguments(parser):
    parser.add_argument("--policy", type=Path, required=True, help="Reviewed PKI image policy")
    parser.add_argument("--policy-sha256", required=True, help="Approved policy file SHA-256")
    parser.add_argument("--config", type=Path, required=True, help="Reviewed RKE2 YAML")
    parser.add_argument("--issuer-profile", type=Path, help="Approved HTTPS profile JSON")
    parser.add_argument("--issuer-root-ca", type=Path, help="Approved public root CA PEM")
    parser.add_argument(
        "--oci-blobs", type=Path, required=True, help="Retained OCI blobs/sha256 directory",
    )


def command_internal_https_watch(args: argparse.Namespace) -> int:
    http = _http_policy(args)
    profile = _internal_https_profile(args.profile)
    if args.print_capture_digest and _https_run_requested(args):
        raise ConfigurationError("Print the capture digest before supplying authorization options")
    capture = None
    if args.print_capture_digest or _https_run_requested(args):
        capture = capture_policy(
            profile, args.name, args.address, args.port, args.minimum_remaining_seconds, http,
            args.samples, args.interval_seconds, root_ca=args.root_ca,
            baseline_leaf_sha256=args.baseline_leaf_sha256,
            max_gap_seconds=args.max_gap_seconds,
        )
    elif args.baseline_leaf_sha256 is not None or args.max_gap_seconds is not None:
        raise ConfigurationError("Capture policy requires a run plan or --print-capture-digest")
    if args.print_capture_digest:
        print(capture.sha256)
        return 0
    run = _https_run_binding(args, capture)
    records = watch_internal_https(
        profile, args.root_ca,
        dns_name=args.name, address=args.address, port=args.port,
        minimum_remaining_seconds=args.minimum_remaining_seconds,
        samples=args.samples, interval_seconds=args.interval_seconds,
        http=http, run=run, baseline_leaf_sha256=args.baseline_leaf_sha256,
    )
    failed = False
    for record in records:
        print(json.dumps(record), flush=True)
        failed |= record["status"] == "FAILED" or record.get("httpPassed") is False
    return 2 if failed else 0


def command_internal_https_verify_continuity(args: argparse.Namespace) -> int:
    plan = read_run_plan(args.run_plan) if args.run_plan else None
    run = run_plan_binding(plan) if plan is not None else None
    approved_digest = approved_capture_digest(plan) if run is not None else None
    report = verify_internal_https_continuity(
        _internal_https_profile(args.profile), args.root_ca, args.records,
        dns_name=args.name, address=args.address, port=args.port,
        minimum_remaining_seconds=args.minimum_remaining_seconds,
        baseline_leaf_sha256=args.baseline_leaf_sha256,
        replacement_leaf_sha256=args.replacement_leaf_sha256,
        max_gap_seconds=args.max_gap_seconds, http=_http_policy(args), run=run,
        approved_capture_digest=approved_digest,
        evidence_input=args.evidence_input, evidence_output=args.evidence_output,
        expected_evidence_sha256=args.expected_evidence_sha256,
    )
    print(json.dumps(report, indent=2))
    return 0 if not report["failures"] else 2


def _https_run_options(args: argparse.Namespace) -> tuple:
    return (args.staging_directory, args.staging_config, args.staging_inventory,
            args.authority_config, args.run_plan)


def _https_run_requested(args: argparse.Namespace) -> bool:
    options = (*_https_run_options(args), args.provenance_inputs, args.source_checkout,
               getattr(args, "step_ca_oci_blobs", None))
    return any(value is not None for value in options)


def _https_run_binding(args: argparse.Namespace, capture: HttpsCapture | None) -> dict | None:
    options = _https_run_options(args)
    if not _https_run_requested(args):
        return None
    if not all(value is not None for value in options):
        raise ConfigurationError(
            "Run-bound capture requires the staging directory, config, inventory, "
            "authority and plan"
        )
    plan = read_run_plan(args.run_plan)
    binding = run_plan_binding(plan)
    if capture is None or approved_capture_digest(plan) != capture.sha256:
        raise ConfigurationError("The run plan does not bind this HTTPS capture")
    report = check_staging(
        args.staging_directory, config_path=args.staging_config,
        inventory_path=args.staging_inventory, run_plan_path=args.run_plan,
        provenance_inputs=args.provenance_inputs, source_checkout=args.source_checkout,
        backend=HttpsAssuranceBackend(args.authority_config), https_capture=capture,
        step_ca_oci_blobs=getattr(args, "step_ca_oci_blobs", None),
    )
    run = report.get("run", {})
    if run.get("status") == "PLAN_INVALID":
        raise ConfigurationError(run.get("issue") or "Invalid HTTPS staging run plan")
    if (
        not report["authorizationVerified"] or not run.get("authorizationVerified")
        or not run.get("windowOpen") or any(run.get(k) != v for k, v in binding.items())
    ):
        raise ConfigurationError("Run-bound capture requires a verified open staging run")
    return binding


def command_kubeadm_lb_config(args: argparse.Namespace) -> int:
    profile = load_config(args.config)
    print(render_managed_load_balancer(profile, args.node)[args.component], end="")
    return 0


def command_kubeadm_provision(args: argparse.Namespace) -> int:
    if args.phase in {"begin", "finish", "verify"} and args.state is None:
        raise ConfigurationError(f"kubeadm provisioning {args.phase} requires --state")
    if args.phase in {"preflight", "prepare"} and args.state is not None:
        raise ConfigurationError(f"kubeadm provisioning {args.phase} does not use --state")
    needs_identity = args.phase in {"finish", "verify"}
    if needs_identity and args.approve_identity is None:
        raise ConfigurationError(f"kubeadm provisioning {args.phase} requires --approve-identity")
    if not needs_identity and args.approve_identity is not None:
        raise ConfigurationError(f"kubeadm {args.phase} does not use --approve-identity")
    root = project_root()
    return provision(
        load_config(args.config),
        Path(args.config),
        phase=args.phase,
        state=args.state,
        approval=args.approve_identity,
        ssh_known_hosts=args.ssh_known_hosts,
        addons=load_config(args.addons_config) if args.addons_config else None,
        root=root,
        environment={
            **{key: val for key, val in os.environ.items() if not key.startswith("ANSIBLE_")},
            "ANSIBLE_CONFIG": str(root / "ansible.cfg"),
            "ANSIBLE_ROLES_PATH": str(root / "roles"),
            "ANSIBLE_HOST_KEY_CHECKING": "True",
        },
    )


def command_kubeadm_verify_packages(args: argparse.Namespace) -> int:
    versions = {}
    for pin in args.package:
        name, separator, version = pin.partition("=")
        if not separator or name in versions:
            raise ConfigurationError("require one --package NAME=VERSION for each package")
        versions[name] = version
    verified = verify_packages(
        args.directory,
        os_name=args.os,
        architecture=args.architecture,
        kubernetes_version=args.kubernetes_version,
        versions=versions,
        keyring=args.keyring,
        signing_fingerprint=args.signing_fingerprint,
        metadata_sha256=args.metadata_sha256,
    )
    print(json.dumps(verified, indent=2, sort_keys=True))
    return 0


def command_score(args: argparse.Namespace) -> int:
    if args.evidence:
        config = load_config(args.config or "certweaver.yml")
        assessment = assess_evidence(config, args.evidence)
        print(assessment_markdown(assessment), end="")
        return 0 if assessment.complete else 2
    if args.config:
        raise ConfigurationError("score --config requires --evidence DIRECTORY")
    print(score_markdown(), end="")
    return 0


def command_evidence(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    result = validate_config(config)
    result.require_ok()
    files = write_evidence_bundle(config, args.output)
    score, maximum = repo_score()
    print(f"Evidence bundle written to {Path(args.output).resolve()}")
    print(f"Repo-local production maturity score: {score}/{maximum}")
    for warning in result.warnings:
        print(f"WARNING: {warning}")
    for path in files:
        print(path)
    return 0


def command_enterprise_score(args: argparse.Namespace) -> int:
    authority_config = getattr(args, "authority_config", None)
    backend = HttpsAssuranceBackend(authority_config) if authority_config else None
    assessment = evaluate_enterprise(
        args.assessment, backend=backend,
        provenance_inputs=getattr(args, "provenance_inputs", None),
        source_checkout=getattr(args, "source_checkout", None),
    )
    if args.json:
        print(json.dumps(assessment.to_dict(), indent=2))
    else:
        print(f"Enterprise verified credit: {assessment.verified_points:g}/100")
        print(f"Assessed controls: {assessment.assessed_controls}/100")
        print(f"Production decision: {assessment.production_decision}")
        if assessment.committed_source_verified:
            print("Committed release source fingerprints verified")
        if assessment.artifact_provenance_sha256:
            print(f"Verified artifact provenance SHA-256: {assessment.artifact_provenance_sha256}")
        if assessment.release_approval_sha256:
            print(f"Release approval payload SHA-256: {assessment.release_approval_sha256}")
        print(
            "Authentication backend: configured HTTPS authority"
            if backend
            else "Authentication backend: unconfigured; assured credit is denied"
        )
        print("Zero verified credit means no accepted proof, not measured operational failure.")
        for category, points in assessment.category_scores.items():
            print(f"  {category}: {points:g}")
        for gate, status in assessment.gates.items():
            print(f"  {gate}: {status}")
        for error in assessment.errors:
            print(f"ERROR: {error}")
        for control in assessment.controls:
            if control.limitations:
                print(f"{control.control_id}: {'; '.join(control.limitations)}")
    return 0 if assessment.complete else 2


def command_enterprise_init(args: argparse.Namespace) -> int:
    print(initialize_enterprise(args.output))
    return 0


def command_enterprise_approval_bindings(args: argparse.Namespace) -> int:
    report = approval_bindings(
        args.assessment, args.phase, provenance_inputs=args.provenance_inputs,
        source_checkout=args.source_checkout,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "UNAPPROVED_BINDINGS" else 2


def command_assurance_probe(args: argparse.Namespace) -> int:
    report = probe_authority(args.authority_config, args.plan)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 2


def command_rke2_backup_check(args: argparse.Namespace) -> int:
    report = check_rke2_backup(
        args.manifest, args.manifest_sha256, args.snapshot,
        run_plan=read_run_plan(args.run_plan) if args.run_plan else None,
    )
    print(json.dumps(report, indent=2))
    return 0


def command_rke2_recovery_review(args: argparse.Namespace) -> int:
    report = review_rke2_recovery(
        args.manifest, args.manifest_sha256, args.timeline, args.integrity_receipt,
        args.restored_canary, receipt_sha256=args.integrity_receipt_sha256,
        run_plan=read_run_plan(args.run_plan) if args.run_plan else None,
        evidence_output=args.evidence_output,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["rtoMet"] and report["rpoMet"] else 2


def command_rke2_ha04_policy(args: argparse.Namespace) -> int:
    try:
        print(policy_digest(read_document(args.policy)))
    except (KeyError, ValueError, TypeError) as exc:
        raise ConfigurationError("HA-04: invalid policy fields") from exc
    return 0


def command_rke2_ha04_client(args: argparse.Namespace) -> int:
    policy = read_document(args.policy)
    if (args.run_plan is None) != (args.assessment is None):
        raise ConfigurationError("HA-04 client requires both the run plan and assessment")
    binding = _ha04_probe_binding(args, policy) if args.run_plan is not None else None
    try:
        capture_client(
            policy, args.ca, args.certificate, args.private_key, args.samples,
            args.interval_ms, sys.stdout, run=binding,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigurationError("HA-04: invalid capture policy or trust material") from exc
    return 0


def _ha04_run_inputs(args):
    plan = read_run_plan(args.run_plan)
    binding = run_plan_binding(plan)
    assessment = read_document(args.assessment)
    try:
        if binding["subjectBindingSha256"] != scope_digest(assessment):
            raise ConfigurationError("HA-04 review run does not match the frozen assessment scope")
        context = {
            "config_sha256": assessment["subject"]["configSha256"],
            "objectives": assessment["approvedObjectives"],
            "require_bound": assessment["subject"]["assuranceClaim"] == "PRODUCTION_LAUNCH",
        }
    except (KeyError, TypeError) as exc:
        raise ConfigurationError(
            "HA-04 review requires the frozen assessment and objectives"
        ) from exc
    return plan, binding, context


def _ha04_probe_binding(args, policy):
    plan, binding, context = _ha04_run_inputs(args)
    try:
        if policy_digest(policy) != approved_policy(plan) or (
            policy["configSha256"] != context["config_sha256"]
        ):
            raise ConfigurationError("HA-04 probe policy does not match the run or scope")
        verify_objectives(policy, context["objectives"])
    except (KeyError, TypeError, AttributeError) as exc:
        raise ConfigurationError(
            "HA-04 probe requires complete policy and objectives"
        ) from exc
    return binding


def command_rke2_ha04_probe(args: argparse.Namespace) -> int:
    policy = read_document(args.policy)
    binding = _ha04_probe_binding(args, policy)
    observation = capture_direct_probe(
        policy, args.fault, args.ca, args.certificate, args.private_key, run=binding,
    )
    print(json.dumps(observation, sort_keys=True))
    if args.fault == "STOPPED":
        return 0 if observation["status"] == "connection-refused" else 2
    code = observation["httpStatus"]
    return 0 if code is not None and 500 <= code <= 599 else 2


def command_rke2_ha04_proxy_binding(args: argparse.Namespace) -> int:
    policy = read_document(args.policy)
    binding = _ha04_probe_binding(args, policy)
    if args.observer not in policy["backends"]:
        raise ConfigurationError("HA-04 proxy observer is outside the approved policy")
    print(json.dumps({
        "schema": PROXY_BINDING_SCHEMA,
        "run": binding,
        "policySha256": policy_digest(policy),
        "observer": args.observer,
        "backends": sorted(policy["backends"]),
        "configurationSha256": policy["proxyConfigSha256"][args.observer],
        "maxSampleGapMs": policy["maxSampleGapMs"],
    }, sort_keys=True))
    return 0


def command_rke2_ha04_review(args: argparse.Namespace) -> int:
    plan, binding, context = _ha04_run_inputs(args)
    with args.evidence.open("rb") as stream:
        envelope = ha04_document(stream.read(HA04_EVIDENCE_LIMIT + 1))
    report = replay(envelope, {binding["runId"]: plan}, **context)
    print(json.dumps(report, indent=2))
    return 0


def command_rke2_ha04_assemble(args: argparse.Namespace) -> int:
    plan, binding, context = _ha04_run_inputs(args)
    report = assemble_evidence(
        args.sources, args.output, read_document(args.policy), plan, binding, **context,
    )
    print(json.dumps(report, indent=2))
    return 0


def command_staging_init(args: argparse.Namespace) -> int:
    print(initialize_staging(args.output))
    return 0


def command_staging_source(args: argparse.Namespace) -> int:
    print(json.dumps(source_fingerprints(args.checkout, args.commit), indent=2))
    return 0


def command_staging_provenance(args: argparse.Namespace) -> int:
    artifacts = {identifier: (path, bundle) for identifier, path, bundle in args.artifact}
    if len(artifacts) != len(args.artifact):
        raise ConfigurationError("Each --artifact ID must be unique")
    report = verify_github_provenance(
        args.assessment, artifacts, verifier=args.gh, verifier_sha256=args.gh_sha256,
        trusted_root=args.trusted_root, trusted_root_sha256=args.trusted_root_sha256,
        repository=args.repo, signer_workflow=args.signer_workflow,
        signer_digest=args.signer_digest, source_commit=args.source_commit,
        source_ref=args.source_ref,
    )
    print(json.dumps(report, indent=2))
    return 0


def command_staging_collect_github(args: argparse.Namespace) -> int:
    report = collect_staging_records(
        args.output, args.approval_policy, repository=args.repo, commit=args.commit,
        repository_id=args.repository_id, run_id=args.run_id, attempt=args.run_attempt,
        token=os.environ.get("GH_TOKEN"),
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def command_staging_check(args: argparse.Namespace) -> int:
    declared_artifacts = getattr(args, "artifact_file", None)
    artifact_files = dict(declared_artifacts) if declared_artifacts is not None else None
    if declared_artifacts is not None and len(artifact_files) != len(declared_artifacts):
        raise ConfigurationError("Each --artifact-file ID must be unique")
    authority_config = getattr(args, "authority_config", None)
    backend = HttpsAssuranceBackend(authority_config) if authority_config else None
    run_plan = getattr(args, "run_plan", None)
    source_checkout = getattr(args, "source_checkout", None)
    provenance_inputs = getattr(args, "provenance_inputs", None)
    report = check_staging(
        args.directory, config_path=args.config, inventory_path=args.inventory,
        backend=backend, run_plan_path=run_plan, source_checkout=source_checkout,
        artifact_files=artifact_files,
        provenance_inputs=provenance_inputs,
        recovery_manifest_path=getattr(args, "recovery_manifest", None),
        recovery_canary_path=getattr(args, "recovery_canary", None),
        ssh_known_hosts=getattr(args, "ssh_known_hosts", None),
        rke2_readiness=getattr(args, "rke2_readiness", False),
        ha04_policy_path=getattr(args, "ha04_policy", None),
        rke2_readiness_config=getattr(args, "rke2_readiness_config", None),
        step_ca_oci_blobs=getattr(args, "step_ca_oci_blobs", None),
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Staging input status: {report['status']}")
        print(f"Execution decision status: {report['authorizationStatus']}")
        if source_checkout is not None:
            print(f"Source fingerprints verified: {report.get('sourceVerified', False)}")
        if artifact_files is not None:
            print(f"Artifact bytes verified: {report.get('artifactBytesVerified', False)}")
        if provenance_inputs is not None:
            verified = report.get("artifactProvenanceVerified", False)
            print(f"Artifact provenance verified: {verified}")
        if "run" in report:
            print(f"Run decision status: {report['run']['status']}")
            if "issue" in report["run"]:
                print(f"Run issue: {report['run']['issue']}")
            if "authorizationSha256" in report["run"]:
                print(f"Run approval digest: {report['run']['authorizationSha256']}")
            if "recovery" in report["run"]:
                deadline = report["run"]["recovery"]["snapshotRpoDeadline"]
                print(f"Snapshot RPO deadline: {deadline}")
                canary_deadline = report["run"]["recovery"]["canaryRpoDeadline"]
                print(f"Original canary RPO deadline: {canary_deadline}")
            print(f"Run window open: {report['run']['windowOpen']}")
        print("Production decision: NOT_APPROVED")
        for issue in report["issues"]:
            print(f"{issue['path']}: {issue['reason']}")
    if not report["inputsComplete"] or (backend and not report["authorizationVerified"]):
        return 2
    if run_plan is not None:
        run = report["run"]
        if backend:
            return 0 if run["authorizationVerified"] and run["windowOpen"] else 2
        return 0 if run["status"] == "PLAN_VALID_AUTHORIZATION_UNVERIFIED" else 2
    return 0


def command_doctor(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    result = validate_config(config, for_deployment=True)
    checks = {
        "python": sys.executable,
        "ansible-playbook": shutil.which("ansible-playbook"),
    }
    mode = _get(config, "spec.mode")
    if mode != "windows":
        checks["ssh"] = shutil.which("ssh")
    checks.update(
        {
            f"{name} file": str(path) if path and path.is_file() else None
            for name, path in _required_secret_files(config).items()
        }
        if result.ok
        else {}
    )
    if mode == "windows":
        print(
            "NOTE: Install the ansible.windows and community.windows collections before deployment"
        )
        if result.ok and checks["ansible-playbook"]:
            try:
                checks.update(
                    probe_windows_controller(
                        config, checks["ansible-playbook"], _ansible_environment(project_root())
                    )
                )
            except ConfigurationError as exc:
                result.errors.append(str(exc))
    failed = False
    for name, value in checks.items():
        state = "OK" if value else "MISSING"
        print(f"{state:7} {name}: {value or '-'}")
        failed |= not bool(value)
    for warning in result.warnings:
        print(f"WARNING: {warning}")
    for error in result.errors:
        print(f"ERROR: {error}")
        failed = True
    return 2 if failed else 0


def command_deploy(args: argparse.Namespace) -> int:
    staging_options = (
        args.staging_directory, args.source_checkout, args.provenance_inputs,
        args.authority_config, args.run_plan, args.staging_evidence_dir,
    )
    if getattr(args, "rke2_readiness_config", None) is not None and not getattr(
        args, "rke2_readiness", False,
    ):
        raise ConfigurationError("Separate RKE2 readiness policy requires --rke2-readiness")
    if (
        getattr(args, "rke2_readiness", False) or args.ssh_known_hosts is not None
        or getattr(args, "step_ca_oci_blobs", None) is not None
        or any(option is not None for option in staging_options)
    ):
        return _deploy_approved_staging(args, staging_options)
    config = load_config(args.config)
    result = validate_config(config, for_deployment=True)
    result.require_ok()
    executable = shutil.which("ansible-playbook")
    if not executable:
        raise ConfigurationError("ansible-playbook is required; install the Ansible prerequisites")
    for name, path in _required_secret_files(config).items():
        if path is None or not path.is_file():
            raise ConfigurationError(f"Required {name} file is missing; run certweaver doctor")
    root = project_root()
    mode = config["spec"]["mode"]
    environment = _ansible_environment(root)
    if mode == "windows":
        probe_windows_controller(config, executable, environment)
    inventory = Path(args.inventory).resolve()
    write_inventory(config, inventory)
    cmd = [
        executable if mode == "windows" else "ansible-playbook",
        "-i",
        str(inventory),
        str(root / "playbooks" / playbook_for_mode(mode)),
    ]
    if args.check:
        cmd.append("--check")
    if args.limit:
        cmd.extend(["--limit", args.limit])
    if args.tags:
        cmd.extend(["--tags", args.tags])
    print("Executing:", " ".join(cmd))
    return subprocess.run(cmd, check=False, env=environment).returncode


def _deploy_approved_staging(args: argparse.Namespace, options: tuple) -> int:
    if not all(option is not None for option in options):
        raise ConfigurationError(
            "Approved staging deployment requires the staging directory, source checkout, "
            "provenance inputs, authority config, run plan and staging evidence directory"
        )
    if args.limit is not None or args.tags is not None or args.check:
        raise ConfigurationError(
            "Approved staging deployment uses the full reviewed playbook without CLI overrides"
        )
    if os.name != "posix":
        raise ConfigurationError("Approved staging deployment requires a POSIX Ansible controller")
    with tempfile.TemporaryDirectory(prefix="certweaver-staging-run-") as temporary:
        workspace = Path(temporary)
        report = check_staging(
            args.staging_directory, config_path=args.config, inventory_path=args.inventory,
            source_checkout=args.source_checkout, provenance_inputs=args.provenance_inputs,
            run_plan_path=args.run_plan, backend=HttpsAssuranceBackend(args.authority_config),
            deployment_root=workspace, ssh_known_hosts=args.ssh_known_hosts,
            rke2_readiness=getattr(args, "rke2_readiness", False),
            rke2_readiness_config=getattr(args, "rke2_readiness_config", None),
            step_ca_oci_blobs=getattr(args, "step_ca_oci_blobs", None),
        )
        run = report.get("run", {})
        if (
            not report["inputsComplete"] or not report["authorizationVerified"]
            or not run.get("authorizationVerified")
            or not run.get("windowOpen") or not run.get("deploymentPlanVerified")
        ):
            for issue in report.get("issues", []):
                if issue["path"] in {
                    "/localConfig/secretFiles", "/localSshKnownHosts",
                    "/localConfig/spec.adapters.versions.step_ca_image",
                }:
                    print(issue["reason"], file=sys.stderr)
            if run.get("issue"):
                print(f"Run issue: {run['issue']}", file=sys.stderr)
            raise ConfigurationError(
                "Staging deployment requires a verified open deployment run. "
                "Inspect it with staging-check."
            )
        environment = {
            key: value for key, value in os.environ.items()
            if not key.upper().startswith(("ANSIBLE_", "PYTHON", "GIT_"))
        }
        environment.update({
            "ANSIBLE_CONFIG": str(workspace / "ansible.cfg"),
            "ANSIBLE_ROLES_PATH": str(workspace / "roles"),
            "ANSIBLE_INVENTORY_ENABLED": "yaml",
            "ANSIBLE_HOST_KEY_CHECKING": "True",
            "ANSIBLE_SSH_ARGS": pinned_ssh_args("./known_hosts"),
            "ANSIBLE_SSH_EXECUTABLE": "/usr/bin/ssh",
            "ANSIBLE_LOG_PATH": "",
            "ANSIBLE_HOME": str(workspace / ".ansible"),
            # Delegated controller tasks also import CertWeaver with python -m.
            "PYTHONPATH": str(workspace / "src"),
            "ANSIBLE_COLLECTIONS_PATH": os.pathsep.join(
                str(path) for path in (
                    project_root() / ".ansible" / "collections",
                    Path.home() / ".ansible" / "collections",
                    Path("/usr/share/ansible/collections"),
                )
            ),
        })
        command = [
            sys.executable, "-I", "-c",
            'import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); '
            'runpy.run_module("ansible.cli.playbook",run_name="__main__")',
            str(workspace / "src"),
            "-i", str(workspace / "inventory.yml"),
            str(workspace / report["deploymentEntrypoint"]),
        ]
        return record_execution(args.staging_evidence_dir, command, workspace, environment, report)


def _ansible_environment(root: Path) -> dict[str, str]:
    environment = os.environ.copy()
    environment.setdefault("ANSIBLE_CONFIG", str(root / "ansible.cfg"))
    roles_path = str(root / "roles")
    if environment.get("ANSIBLE_ROLES_PATH"):
        roles_path += os.pathsep + environment["ANSIBLE_ROLES_PATH"]
    environment["ANSIBLE_ROLES_PATH"] = roles_path
    return environment


def _https_endpoint_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--root-ca", type=Path, required=True)
    parser.add_argument("--name", required=True, help="Reviewed service DNS name used for SNI")
    parser.add_argument("--address", required=True, help="Approved ingress IPv4 address")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--minimum-remaining-seconds", type=int, required=True)


def _http_policy(args: argparse.Namespace) -> dict | None:
    return http_sample_policy(args.http_path, args.http_status, args.http_body_sha256,
                              args.http_timeout_ms)


def _http_policy_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--http-path", help="Approved unauthenticated GET path")
    parser.add_argument("--http-status", type=int, help="Expected 2xx status")
    parser.add_argument("--http-body-sha256", help="Expected SHA-256 of the response body")
    parser.add_argument("--http-timeout-ms", type=int, help="Maximum HTTP request duration")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="certweaver")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    internal_https = sub.add_parser(
        "internal-https-render", help="Render reviewed step-ca issuer and service certificate YAML"
    )
    internal_https.add_argument("--profile", type=Path, required=True)
    internal_https.add_argument("--root-ca", type=Path, required=True)
    manifest = internal_https.add_mutually_exclusive_group()
    manifest.add_argument("--output", type=Path, help="Save exact UTF-8 YAML and report its digest")
    manifest.add_argument("--verify-manifest", type=Path, help="Verify an existing YAML file")
    internal_https.add_argument("--expected-manifest-sha256", help="Approved YAML file digest")
    internal_https.set_defaults(func=command_internal_https_render)

    https_probe = sub.add_parser(
        "internal-https-probe", help="Check the exact issued certificate at an approved service"
    )
    _https_endpoint_arguments(https_probe)
    https_probe.add_argument("--leaf-sha256", required=True, help="Issued leaf DER SHA-256")
    https_probe.add_argument(
        "--previous-key-sha256", help="Require rotation from this SPKI SHA-256"
    )
    https_probe.set_defaults(func=command_internal_https_probe)

    issuance = sub.add_parser(
        "internal-https-issuance-review",
        help="Review a public CertificateRequest and optional retained TLS observation offline",
    )
    issuance.add_argument("--profile", type=Path, required=True)
    issuance.add_argument("--root-ca", type=Path, required=True)
    issuance.add_argument("--name", required=True, help="Reviewed service DNS name")
    issuance.add_argument("--certificate-uid", required=True, help="Reviewed Certificate UID")
    issuance.add_argument("--certificate-request", type=Path, required=True)
    issuance.add_argument("--observation", type=Path)
    issuance.add_argument("--address", help="Reviewed consumer endpoint IPv4")
    issuance.add_argument("--port", type=int, default=443)
    issuance.add_argument("--minimum-remaining-seconds", type=int)
    issuance.set_defaults(func=command_internal_https_issuance_review)

    denial = sub.add_parser(
        "internal-https-denial-review",
        help="Replay a reviewed negative issuance case from retained cert-manager snapshots",
    )
    denial.add_argument("--case", type=Path, required=True)
    denial.add_argument("--case-sha256", required=True, help="Approved case file SHA-256")
    denial.add_argument("--snapshots", type=Path, required=True)
    denial.set_defaults(func=command_internal_https_denial_review)

    pki_images = sub.add_parser(
        "staging-pki-image-review",
        help="Compare retained PKI Pod and containerd observations with approved image digests",
    )
    _pki_replay_arguments(pki_images)
    pki_images.add_argument("--observations", type=Path, required=True)
    pki_images.add_argument("--run-plan", type=Path, help="Approved plan for a run-bound capture")
    pki_images.set_defaults(func=command_staging_pki_image_review)

    pki_capture = sub.add_parser(
        "staging-pki-image-capture", help="Collect and replay allowed Kubernetes PKI observations",
    )
    _pki_replay_arguments(pki_capture)
    pki_capture.add_argument("--api-origin", required=True)
    pki_capture.add_argument("--api-ca", type=Path)
    pki_capture.add_argument("--api-ca-sha256", required=True)
    pki_capture.add_argument("--client-cert", type=Path)
    pki_capture.add_argument("--client-key", type=Path)
    pki_capture.add_argument("--containerd-proof", type=Path, action="append", default=[])
    pki_capture.add_argument("--output", type=Path)
    pki_capture.add_argument("--print-capture-digest", action="store_true")
    for option in ("run-plan", "staging-directory", "staging-inventory", "authority-config",
                   "provenance-inputs", "source-checkout", "step-ca-oci-blobs"):
        pki_capture.add_argument(f"--{option}", type=Path)
    pki_capture.set_defaults(func=command_staging_pki_image_capture)

    pki_containerd = sub.add_parser(
        "staging-pki-containerd-proof", help="Project a local crictl inspect response from stdin",
    )
    pki_containerd.add_argument("--node", required=True)
    pki_containerd.add_argument("--container-id", required=True)
    pki_containerd.set_defaults(func=command_staging_pki_containerd_proof)

    https_watch = sub.add_parser(
        "internal-https-watch", help="Capture each TLS attempt during an approved change window"
    )
    _https_endpoint_arguments(https_watch)
    _http_policy_arguments(https_watch)
    https_watch.add_argument("--samples", type=int, required=True)
    https_watch.add_argument("--interval-seconds", type=int, required=True)
    https_watch.add_argument("--staging-directory", type=Path)
    https_watch.add_argument("--staging-config", type=Path)
    https_watch.add_argument("--staging-inventory", type=Path)
    https_watch.add_argument("--source-checkout", type=Path)
    https_watch.add_argument("--provenance-inputs", type=Path)
    https_watch.add_argument("--authority-config", type=Path)
    https_watch.add_argument("--run-plan", type=Path)
    https_watch.add_argument("--baseline-leaf-sha256")
    https_watch.add_argument("--max-gap-seconds", type=int)
    https_watch.add_argument("--print-capture-digest", action="store_true",
                             help="Print proposed capture identity without connecting")
    https_watch.set_defaults(func=command_internal_https_watch)

    continuity = sub.add_parser(
        "internal-https-verify-continuity", help="Check captured TLS samples against issuance"
    )
    _https_endpoint_arguments(continuity)
    _http_policy_arguments(continuity)
    continuity_input = continuity.add_mutually_exclusive_group(required=True)
    continuity_input.add_argument("--records", type=Path, help="Read the original JSON Lines log")
    continuity_input.add_argument("--evidence-input", type=Path, help="Replay cutover evidence")
    continuity.add_argument("--evidence-output", type=Path, help="Create new cutover evidence")
    continuity.add_argument("--expected-evidence-sha256", help="Controlled digest for replay")
    continuity.add_argument("--baseline-leaf-sha256", required=True)
    continuity.add_argument("--replacement-leaf-sha256", required=True)
    continuity.add_argument("--max-gap-seconds", type=int, required=True)
    continuity.add_argument("--run-plan", type=Path)
    continuity.set_defaults(func=command_internal_https_verify_continuity)

    validate = sub.add_parser("validate", help="Validate a deployment configuration")
    _config_argument(validate)
    validate.set_defaults(func=command_validate)

    matrix = sub.add_parser("matrix", help="Show the twenty adapter integrations")
    matrix.set_defaults(func=command_matrix)

    plan = sub.add_parser("plan", help="Print the ordered deployment plan")
    _config_argument(plan)
    plan.set_defaults(func=command_plan)

    render = sub.add_parser("render-inventory", help="Render Ansible inventory")
    render.add_argument(
        "--rke2-readiness-config", type=Path, help="Separate RKE2 readiness policy JSON",
    )
    _config_argument(render)
    render.add_argument("-o", "--output", default=".certweaver/inventory.yml")
    render.set_defaults(func=command_render)

    kubeadm_inventory = sub.add_parser(
        "kubeadm-preflight-inventory",
        help="Render inventory for read-only kubeadm host preflight; no deployment",
    )
    kubeadm_inventory.add_argument("-c", "--config", required=True, help="Kubeadm profile YAML")
    kubeadm_inventory.set_defaults(func=command_kubeadm_preflight_inventory)

    kubeadm_lb = sub.add_parser(
        "kubeadm-lb-config", help="Render managed HA load-balancer configuration without deployment"
    )
    kubeadm_lb.add_argument("-c", "--config", required=True, help="Kubeadm profile YAML")
    kubeadm_lb.add_argument("--node", required=True, help="Control-plane node name")
    kubeadm_lb.add_argument("--component", required=True, choices=("haproxy", "keepalived"))
    kubeadm_lb.set_defaults(func=command_kubeadm_lb_config)

    kubeadm_provision = sub.add_parser(
        "kubeadm-provision", help="Plan, check or execute staged fresh kubeadm provisioning"
    )
    kubeadm_provision.add_argument(
        "phase", choices=("plan", "preflight", "prepare", "begin", "finish", "verify")
    )
    kubeadm_provision.add_argument("-c", "--config", required=True, help="Reviewed kubeadm YAML")
    kubeadm_provision.add_argument(
        "--state", type=Path, help="Private provisioning state directory"
    )
    kubeadm_provision.add_argument("--approve-identity", help="Reviewed identity candidate SHA-256")
    kubeadm_provision.add_argument("--addons-config", help="Reviewed existing-kubernetes YAML")
    kubeadm_provision.add_argument(
        "--ssh-known-hosts", type=Path, help="Approved literal SSH host-key file"
    )
    kubeadm_provision.set_defaults(func=command_kubeadm_provision)

    kubeadm_packages = sub.add_parser(
        "kubeadm-verify-packages", help="Verify staged kubeadm packages without installation"
    )
    kubeadm_packages.add_argument("directory", type=Path, help="Staged native repository directory")
    kubeadm_packages.add_argument("--os", choices=("rocky-10", "ubuntu-26.04"), required=True)
    kubeadm_packages.add_argument("--architecture", choices=("x86_64", "aarch64"), required=True)
    kubeadm_packages.add_argument("--kubernetes-version", required=True)
    kubeadm_packages.add_argument(
        "--keyring", type=Path, required=True, help="Approved binary keyring"
    )
    kubeadm_packages.add_argument(
        "--signing-fingerprint", required=True, help="Full primary fingerprint"
    )
    kubeadm_packages.add_argument("--metadata-sha256", required=True)
    kubeadm_packages.add_argument(
        "--package", action="append", required=True, metavar="NAME=VERSION"
    )
    kubeadm_packages.set_defaults(func=command_kubeadm_verify_packages)

    score = sub.add_parser("score", help="Show the repo-local production maturity score")
    score.add_argument("-c", "--config", help="Deployment configuration for evidence assessment")
    score.add_argument("--evidence", help="Assess a reviewed evidence bundle; exit 2 if incomplete")
    score.set_defaults(func=command_score)

    evidence = sub.add_parser("evidence", help="Write a sanitized production evidence bundle")
    _config_argument(evidence)
    evidence.add_argument("-o", "--output", default=".certweaver/evidence")
    evidence.set_defaults(func=command_evidence)

    enterprise_init = sub.add_parser(
        "enterprise-init", help="Create an unassessed enterprise v1 record without overwriting"
    )
    enterprise_init.add_argument("-o", "--output", required=True)
    enterprise_init.set_defaults(func=command_enterprise_init)

    enterprise_score = sub.add_parser(
        "enterprise-score", help="Recompute enterprise v1 evidence credit and gates"
    )
    enterprise_score.add_argument(
        "assessment", help="Assessment JSON; evidence paths relative to it"
    )
    enterprise_score.add_argument(
        "--json", action="store_true", help="Export all control decisions"
    )
    enterprise_score.add_argument(
        "--authority-config", type=Path, help="Independently provisioned mTLS authority settings"
    )
    enterprise_score.add_argument(
        "--provenance-inputs", type=Path,
        help="Independently provisioned artifact verification inputs",
    )
    enterprise_score.add_argument(
        "--source-checkout", type=Path, help="Verify the assessment's committed source fingerprints"
    )
    enterprise_score.set_defaults(func=command_enterprise_score)

    approval_export = sub.add_parser(
        "enterprise-approval-bindings", help="Export exact purpose and digest pairs for review",
    )
    approval_export.add_argument("assessment", type=Path)
    approval_export.add_argument("--phase", choices=APPROVAL_PHASES, required=True)
    approval_export.add_argument("--provenance-inputs", type=Path)
    approval_export.add_argument("--source-checkout", type=Path)
    approval_export.set_defaults(func=command_enterprise_approval_bindings)

    assurance_probe = sub.add_parser(
        "assurance-probe", help="Test the independently configured assurance service",
    )
    assurance_probe.add_argument("--authority-config", type=Path, required=True)
    assurance_probe.add_argument("--plan", type=Path, required=True)
    assurance_probe.set_defaults(func=command_assurance_probe)

    staging_init = sub.add_parser("staging-init", help="Create a private, unapproved input package")
    staging_init.add_argument("-o", "--output", required=True)
    staging_init.set_defaults(func=command_staging_init)

    staging_check = sub.add_parser("staging-check", help="Inspect staging inputs without execution")
    staging_check.add_argument("directory", help="Directory created by staging-init")
    staging_check.add_argument("--config", help="Explicit local configuration to validate and bind")
    staging_check.add_argument("--inventory", help="Explicit rendered local inventory to compare")
    staging_check.add_argument(
        "--source-checkout", type=Path, help="Verify the subject's Git source fingerprints"
    )
    artifacts = staging_check.add_mutually_exclusive_group()
    artifacts.add_argument(
        "--artifact-file", nargs=2, action="append", metavar=("ARTIFACT_ID", "LOCAL_FILE"),
        help="Verify a local file against its subject artifact digest; repeat for every artifact",
    )
    artifacts.add_argument(
        "--provenance-inputs", type=Path, help="Verify artifacts and attestations from local inputs"
    )
    staging_check.add_argument("--run-plan", type=Path, help="Inspect an individual run plan")
    staging_check.add_argument(
        "--recovery-manifest", type=Path, help="Verify the pinned RKE2 recovery manifest locally"
    )
    staging_check.add_argument(
        "--recovery-canary", type=Path, help="Verify the original pre-backup canary against its pin"
    )
    staging_check.add_argument(
        "--authority-config", type=Path, help="Verify existing staging approval over mutual TLS"
    )
    staging_check.add_argument("--json", action="store_true")
    staging_check.add_argument("--ssh-known-hosts", type=Path, help="Reviewed SSH host-key file")
    staging_check.add_argument(
        "--rke2-readiness", action="store_true", help="Select RKE2 readiness activation",
    )
    staging_check.add_argument("--ha04-policy", type=Path, help="Exact reviewed HA-04 policy JSON")
    staging_check.add_argument(
        "--rke2-readiness-config", type=Path, help="Separate RKE2 readiness policy JSON",
    )
    staging_check.set_defaults(func=command_staging_check)

    ha04_policy = sub.add_parser("rke2-ha04-policy", help="Compute a reviewed HA-04 policy digest")
    ha04_policy.add_argument("policy", type=Path)
    ha04_policy.set_defaults(func=command_rke2_ha04_policy)

    ha04_client = sub.add_parser(
        "rke2-ha04-client", help="Capture read-only functional RKE2 VIP probes",
    )
    ha04_client.add_argument("policy", type=Path)
    ha04_client.add_argument("--ca", type=Path, required=True)
    ha04_client.add_argument("--certificate", type=Path, required=True)
    ha04_client.add_argument("--private-key", type=Path, required=True)
    ha04_client.add_argument("--samples", type=int, required=True)
    ha04_client.add_argument("--interval-ms", type=int, required=True)
    ha04_client.add_argument("--run-plan", type=Path, help="Exact approved HA-04 run plan")
    ha04_client.add_argument("--assessment", type=Path, help="Frozen assessment for the run")
    ha04_client.set_defaults(func=command_rke2_ha04_client)

    ha04_probe = sub.add_parser(
        "rke2-ha04-probe", help="Observe a direct API backend during an approved fault",
    )
    ha04_probe.add_argument("policy", type=Path)
    ha04_probe.add_argument("--fault", required=True, choices=("STOPPED", "UNREADY"))
    ha04_probe.add_argument("--run-plan", type=Path, required=True)
    ha04_probe.add_argument("--assessment", type=Path, required=True)
    ha04_probe.add_argument("--ca", type=Path, required=True)
    ha04_probe.add_argument("--certificate", type=Path, required=True)
    ha04_probe.add_argument("--private-key", type=Path, required=True)
    ha04_probe.set_defaults(func=command_rke2_ha04_probe)

    ha04_proxy_binding = sub.add_parser(
        "rke2-ha04-proxy-binding", help="Prepare a run binding for one HAProxy sampler",
    )
    ha04_proxy_binding.add_argument("policy", type=Path)
    ha04_proxy_binding.add_argument("--observer", required=True)
    ha04_proxy_binding.add_argument("--run-plan", type=Path, required=True)
    ha04_proxy_binding.add_argument("--assessment", type=Path, required=True)
    ha04_proxy_binding.set_defaults(func=command_rke2_ha04_proxy_binding)

    ha04_review = sub.add_parser("rke2-ha04-review", help="Replay both RKE2 backend fault cases")
    ha04_review.add_argument("evidence", type=Path)
    ha04_review.add_argument("--run-plan", type=Path, required=True)
    ha04_review.add_argument("--assessment", type=Path, required=True)
    ha04_review.set_defaults(func=command_rke2_ha04_review)

    ha04_assemble = sub.add_parser(
        "rke2-ha04-assemble", help="Assemble and replay HA-04 evidence from retained originals",
    )
    ha04_assemble.add_argument("sources", type=Path, help="Source manifest with relative paths")
    ha04_assemble.add_argument("--policy", type=Path, required=True)
    ha04_assemble.add_argument("--run-plan", type=Path, required=True)
    ha04_assemble.add_argument("--assessment", type=Path, required=True)
    ha04_assemble.add_argument("--output", type=Path, required=True)
    ha04_assemble.set_defaults(func=command_rke2_ha04_assemble)

    staging_source = sub.add_parser(
        "staging-source", help="Derive staging fingerprints from a local Git commit"
    )
    staging_source.add_argument("--checkout", required=True, type=Path)
    staging_source.add_argument("--commit", required=True, help="Full local Git commit ID")
    staging_source.set_defaults(func=command_staging_source)

    staging_provenance = sub.add_parser(
        "staging-provenance", help="Verify local GitHub attestations for the staged artifacts"
    )
    staging_provenance.add_argument("assessment", type=Path)
    staging_provenance.add_argument(
        "--artifact", action="append", nargs=3, required=True,
        metavar=("ID", "FILE", "BUNDLE"), help="Repeat for every assessment artifact ID",
    )
    staging_provenance.add_argument("--gh", type=Path, required=True)
    staging_provenance.add_argument("--gh-sha256", required=True)
    staging_provenance.add_argument("--trusted-root", type=Path, required=True)
    staging_provenance.add_argument("--trusted-root-sha256", required=True)
    staging_provenance.add_argument("--repo", required=True)
    staging_provenance.add_argument("--signer-workflow", required=True)
    staging_provenance.add_argument("--signer-digest", required=True)
    staging_provenance.add_argument("--source-commit", required=True)
    staging_provenance.add_argument("--source-ref", required=True)
    staging_provenance.set_defaults(func=command_staging_provenance)

    staging_collect_github = sub.add_parser(
        "staging-collect-github", help="Collect original evidence for a completed staging attempt",
    )
    staging_collect_github.add_argument("--repo", required=True)
    staging_collect_github.add_argument("--commit", required=True)
    staging_collect_github.add_argument("--repository-id", type=int, required=True)
    staging_collect_github.add_argument("--run-id", type=int, required=True)
    staging_collect_github.add_argument("--run-attempt", type=int, required=True)
    staging_collect_github.add_argument("--approval-policy", type=Path, required=True)
    staging_collect_github.add_argument("--output", type=Path, required=True)
    staging_collect_github.set_defaults(func=command_staging_collect_github)

    backup_check = sub.add_parser("rke2-backup-check", help="Check retrieved RKE2 snapshot bytes")
    backup_check.add_argument("--manifest", type=Path, required=True)
    backup_check.add_argument("--manifest-sha256", required=True)
    backup_check.add_argument("--snapshot", type=Path, required=True)
    backup_check.add_argument("--run-plan", type=Path, help="Bind the receipt to the reviewed run")
    backup_check.set_defaults(func=command_rke2_backup_check)

    recovery_review = sub.add_parser("rke2-recovery-review", help="Review measured RTO and RPO")
    recovery_review.add_argument("--manifest", type=Path, required=True)
    recovery_review.add_argument("--manifest-sha256", required=True)
    recovery_review.add_argument("--timeline", type=Path, required=True)
    recovery_review.add_argument("--integrity-receipt", type=Path, required=True)
    recovery_review.add_argument("--integrity-receipt-sha256", required=True)
    recovery_review.add_argument("--restored-canary", type=Path, required=True)
    recovery_review.add_argument("--run-plan", type=Path)
    recovery_review.add_argument("--evidence-output", type=Path)
    recovery_review.set_defaults(func=command_rke2_recovery_review)

    doctor = sub.add_parser("doctor", help="Check local prerequisites")
    _config_argument(doctor)
    doctor.set_defaults(func=command_doctor)

    deploy = sub.add_parser("deploy", help="Run the selected Ansible deployment")
    _config_argument(deploy)
    deploy.add_argument("-i", "--inventory", default=".certweaver/inventory.yml")
    deploy.add_argument("--check", action="store_true")
    deploy.add_argument("--limit")
    deploy.add_argument("--tags")
    deploy.add_argument("--staging-directory", type=Path)
    deploy.add_argument("--source-checkout", type=Path)
    deploy.add_argument("--provenance-inputs", type=Path)
    deploy.add_argument("--authority-config", type=Path)
    deploy.add_argument("--run-plan", type=Path)
    deploy.add_argument("--staging-evidence-dir", type=Path, help="New private run evidence folder")
    deploy.add_argument("--ssh-known-hosts", type=Path, help="Reviewed SSH host-key file")
    deploy.add_argument(
        "--rke2-readiness", action="store_true", help="Select RKE2 readiness activation",
    )
    deploy.add_argument(
        "--rke2-readiness-config", type=Path, help="Separate RKE2 readiness policy JSON",
    )
    deploy.set_defaults(func=command_deploy)
    for command in (staging_check, deploy, https_watch):
        command.add_argument(
            "--step-ca-oci-blobs", type=Path,
            help="Verified staging input directory of Step CA OCI metadata blobs named by SHA-256",
        )
    return parser


def main() -> None:
    try:
        args = build_parser().parse_args()
        raise SystemExit(args.func(args))
    except (CertWeaverError, OSError) as exc:
        print(f"certweaver: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
