"""Test initial identity handoff with synthetic certificate and etcd evidence."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest
import yaml

from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("openssl"), reason="Linux OpenSSL required"
)


@pytest.fixture
def identity(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    root = project_root()
    observer = runpy.run_path(str(root / "roles/kubeadm_identity/files/observe.py"))
    writer = runpy.run_path(str(root / "roles/kubeadm_identity/files/write-candidate.py"))
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic CA")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(private, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    public_der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    executable = tmp_path / "openssl"
    shutil.copyfile(shutil.which("openssl"), executable)
    executable.chmod(0o700)
    data = {
        "bootstrapNode": "server-1",
        "bootstrapAddress": "10.0.0.11",
        "apiEndpoint": "https://api.example.invalid:6443",
        "membership": {
            "header": {"cluster_id": 12345, "member_id": 67890},
            "members": [
                {"ID": 67890, "name": "server-1", "clientURLs": ["https://10.0.0.11:2379"]}
            ],
        },
        "openssl": str(executable),
        "opensslSHA256": hashlib.sha256(executable.read_bytes()).hexdigest(),
        "caPEMBase64": base64.b64encode(pem).decode(),
    }
    expected_ca = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    expected_pin = "sha256:" + hashlib.sha256(public_der).hexdigest()
    return observer, writer, data, expected_ca, expected_pin


def test_candidate_has_correct_fingerprints_and_is_unapproved(identity):
    observer, _, data, ca_digest, spki_pin = identity
    result = observer["observe"](data)
    assert result["status"] == "OBSERVED_NOT_APPROVED"
    assert result["caCertificateSHA256"] == ca_digest
    assert result["caSPKIPin"] == spki_pin
    assert result["etcdClusterID"] == 12345
    assert result["etcdMemberID"] == 67890
    assert "private" not in json.dumps(result).lower()


@pytest.mark.parametrize(
    "failure",
    ["cluster-id", "member-id", "extra-member", "name", "endpoint", "learner", "ca", "openssl"],
)
def test_rejects_ambiguous_or_untrusted_initial_evidence(identity, failure):
    observer, _, original, _, _ = identity
    data = copy.deepcopy(original)
    membership = data["membership"]
    if failure == "cluster-id":
        membership["header"]["cluster_id"] = 0
    elif failure == "member-id":
        membership["header"]["member_id"] = 3
    elif failure == "extra-member":
        membership["members"].append(copy.deepcopy(membership["members"][0]))
    elif failure == "name":
        membership["members"][0]["name"] = "other"
    elif failure == "endpoint":
        membership["members"][0]["clientURLs"] = ["https://10.0.0.12:2379"]
    elif failure == "learner":
        membership["members"][0]["isLearner"] = True
    elif failure == "ca":
        data["caPEMBase64"] = base64.b64encode(b"invalid cert").decode()
    else:
        data["opensslSHA256"] = "0" * 64
    with pytest.raises(observer["IdentityError"]):
        observer["observe"](data)


def test_candidate_write_is_private_non_overwriting_and_rejects_extra_fields(identity, tmp_path):
    observer, writer, data, _, _ = identity
    candidate = observer["observe"](data)
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    output = directory / "identity.json"
    writer["write_candidate"](str(output), candidate)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert json.loads(output.read_text()) == candidate
    with pytest.raises(writer["WriteError"]):
        writer["write_candidate"](str(output), candidate)
    assert json.loads(output.read_text()) == candidate
    modified = {**candidate, "privateKey": "must-not-be-written"}
    with pytest.raises(writer["WriteError"]):
        writer["write_candidate"](str(directory / "other.json"), modified)
    assert not (directory / "other.json").exists()


def test_candidate_writer_refuses_public_directory_and_symlink(identity, tmp_path):
    observer, writer, data, _, _ = identity
    candidate = observer["observe"](data)
    directory = tmp_path / "public"
    directory.mkdir()
    directory.chmod(0o755)
    with pytest.raises(writer["WriteError"], match="private"):
        writer["write_candidate"](str(directory / "candidate.json"), candidate)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    target = private / "real.json"
    target.write_text("unchanged", encoding="utf-8")
    link = private / "candidate.json"
    link.symlink_to(target)
    with pytest.raises(writer["WriteError"]):
        writer["write_candidate"](str(link), candidate)
    assert target.read_text() == "unchanged"


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible required")
@pytest.mark.parametrize(
    "scenario", ["candidate", "foreign-member", "existing-file", "check", "unauthorized"]
)
def test_identity_role_with_synthetic_etcd_and_private_controller_output(
    identity, tmp_path, scenario
):
    observer, _, data, expected_ca, expected_pin = identity
    del observer
    root = project_root()
    tasks = yaml.safe_load((root / "roles/kubeadm_identity/tasks/main.yml").read_text())
    tasks[1]["loop"] = [str(tmp_path)]
    for index in (2, 4):
        tasks[index]["ansible.builtin.assert"]["that"] = [
            condition.replace(".uid == 0", f".uid == {os.getuid()}")
            for condition in tasks[index]["ansible.builtin.assert"]["that"]
        ]
    cert = tmp_path / "ca.crt"
    cert.write_bytes(base64.b64decode(data["caPEMBase64"]))
    cert.chmod(0o644)
    tasks[3]["ansible.builtin.stat"]["path"] = str(cert)
    block = tasks[5]["block"]
    block[0]["ansible.builtin.slurp"]["src"] = str(cert)
    block[1]["ansible.builtin.tempfile"]["path"] = str(tmp_path)
    for index in (2, 3):
        block[index]["ansible.builtin.copy"].pop("owner")
        block[index]["ansible.builtin.copy"].pop("group")
    block[4]["ansible.builtin.command"]["argv"][0] = sys.executable
    block[4]["retries"] = 1
    block[4]["delay"] = 0
    block[5]["ansible.builtin.command"]["argv"][0] = sys.executable
    roles = tmp_path / "roles"
    role = roles / "kubeadm_identity"
    (role / "tasks").mkdir(parents=True)
    (role / "files").mkdir()
    (role / "tasks/main.yml").write_text(yaml.safe_dump(tasks), encoding="utf-8")
    for filename in ("observe.py", "write-candidate.py"):
        shutil.copyfile(root / "roles/kubeadm_identity/files" / filename, role / "files" / filename)
    etcd_role = roles / "kubeadm_etcd_health/files"
    etcd_role.mkdir(parents=True)
    shutil.copyfile(
        root / "roles/kubeadm_etcd_health/files/verify-etcd.py", etcd_role / "verify-etcd.py"
    )
    membership = copy.deepcopy(data["membership"])
    if scenario == "foreign-member":
        membership["members"][0]["name"] = "foreign"
    membership_file = tmp_path / "membership.json"
    membership_file.write_text(json.dumps(membership), encoding="utf-8")
    fake_etcd = tmp_path / "etcdctl"
    fake_etcd.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib\n"
        "print(pathlib.Path(os.environ['FAKE_MEMBERSHIP']).read_text())\n",
        encoding="utf-8",
    )
    fake_etcd.chmod(0o700)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    candidate = private / "candidate.json"
    if scenario == "existing-file":
        candidate.write_text("preserve", encoding="utf-8")
    book = tmp_path / "play.yml"
    book.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Observe synthetic identity",
                    "hosts": "server-1",
                    "connection": "local",
                    "gather_facts": False,
                    "become": False,
                    "vars": {
                        "ansible_python_interpreter": sys.executable,
                        "certweaver_kubeadm_identity_observation_authorized": scenario
                        != "unauthorized",
                        "certweaver_openssl_path": data["openssl"],
                        "certweaver_openssl_sha256": data["opensslSHA256"],
                        "certweaver_etcdctl_path": str(fake_etcd),
                        "certweaver_etcdctl_sha256": hashlib.sha256(
                            fake_etcd.read_bytes()
                        ).hexdigest(),
                        "certweaver_kubeadm_expected_address": "10.0.0.11",
                        "certweaver_kubeadm_expected_server": "https://api.example.invalid:6443",
                        "certweaver_kubeadm_identity_candidate_path": str(candidate),
                    },
                    "tasks": [{"ansible.builtin.include_role": {"name": "kubeadm_identity"}}],
                }
            ]
        ),
        encoding="utf-8",
    )
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_LOCAL_TEMP": str(tmp_path),
            "ANSIBLE_ROLES_PATH": str(roles),
            "FAKE_MEMBERSHIP": str(membership_file),
        }
    )
    command = ["ansible-playbook", "-i", "server-1,", str(book)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (scenario in {"candidate", "check"}), output
    if scenario == "candidate":
        record = json.loads(candidate.read_text())
        assert record["status"] == "OBSERVED_NOT_APPROVED"
        assert record["caCertificateSHA256"] == expected_ca
        assert record["caSPKIPin"] == expected_pin
        assert stat.S_IMODE(candidate.stat().st_mode) == 0o600
        assert expected_pin not in output
    elif scenario == "existing-file":
        assert candidate.read_text() == "preserve"
    else:
        assert not candidate.exists()
    assert not list(tmp_path.glob("certweaver-identity-*"))
