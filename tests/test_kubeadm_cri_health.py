"""Check the pinned CRI probe without connecting to a real runtime."""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

from certweaver.registry import project_root

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux procfs required")

spec = importlib.util.spec_from_file_location(
    "verify_cri", project_root() / "roles/kubeadm_cri_health/files/verify-cri.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


@pytest.mark.parametrize("scenario", [
    "ready", "not-ready", "missing", "duplicate", "string-status", "bad-json", "failure",
    "wrong-digest", "unsafe-mode", "symlink", "bad-endpoint", "oversized", "cgroupfs",
    "bad-runtime-config", "unsupported-runtime-config",
])
def test_cri_probe_fails_closed_with_pinned_client(tmp_path, scenario):
    endpoint = "unix:///run/test/runtime.sock"
    statuses = {
        "ready": [{"type": "RuntimeReady", "status": True},
                  {"type": "NetworkReady", "status": False}],
        "not-ready": [{"type": "RuntimeReady", "status": False}],
        "missing": [{"type": "NetworkReady", "status": True}],
        "duplicate": [{"type": "RuntimeReady", "status": True}] * 2,
        "string-status": [{"type": "RuntimeReady", "status": "true"}],
    }
    payload = json.dumps({"status": {"conditions": statuses.get(scenario, statuses["ready"])}})
    if scenario == "bad-json":
        payload = "not json"
    if scenario == "oversized":
        payload = "x" * (1024 * 1024 + 1)
    driver_output = {
        "cgroupfs": "cgroup driver:   CGROUPFS", "bad-runtime-config": "invalid",
    }.get(scenario, "cgroup driver:   SYSTEMD")
    client = tmp_path / "crictl"
    client.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "assert sys.argv[-1] in ('info', 'runtime-config')\n"
        "assert sys.argv[1].startswith('--config=/proc/self/fd/')\n"
        "assert open(sys.argv[1].split('=', 1)[1]).read() == '{}\\n'\n"
        f"assert '--runtime-endpoint={endpoint}' in sys.argv\n"
        f"assert '--image-endpoint={endpoint}' in sys.argv\n"
        "if sys.argv[-1] == 'runtime-config':\n"
        f"    print({driver_output!r})\n"
        f"    sys.exit({1 if scenario == 'unsupported-runtime-config' else 0})\n"
        f"print({payload!r})\n"
        f"sys.exit({1 if scenario == 'failure' else 0})\n"
    )
    client.chmod(0o777 if scenario == "unsafe-mode" else 0o755)
    digest = hashlib.sha256(client.read_bytes()).hexdigest()
    if scenario == "wrong-digest":
        digest = "0" * 64
    if scenario == "symlink":
        link = tmp_path / "link"
        link.symlink_to(client)
        client = link
    if scenario == "bad-endpoint":
        endpoint = "unix:///run/../unsafe"
    if scenario == "ready":
        module.probe(str(client), digest, endpoint)
    else:
        with pytest.raises(module.ProbeError):
            module.probe(str(client), digest, endpoint)


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible required")
@pytest.mark.parametrize("scenario", ["ready", "failure", "check"])
def test_cri_ansible_wrapper_cleans_up_and_redacts_output(tmp_path, scenario):
    root = project_root()
    tasks = yaml.safe_load((root / "roles/kubeadm_cri_health/tasks/main.yml").read_text())
    block = tasks[1]["block"]
    block[0]["ansible.builtin.tempfile"]["path"] = str(tmp_path)
    fake = tmp_path / "fake.py"
    fake.write_text(
        "import json, os, pathlib, sys\n"
        "request = json.load(sys.stdin)\n"
        "assert request['endpoint'] == 'unix:///run/test.sock'\n"
        "pathlib.Path(os.environ['MARKER']).write_text('called')\n"
        "print('synthetic-private-runtime-detail')\n"
        "sys.exit(1 if os.environ['SCENARIO'] == 'failure' else 0)\n"
    )
    copy = block[1]["ansible.builtin.copy"]
    copy["src"] = str(fake)
    copy.pop("owner")
    copy.pop("group")
    block[2]["ansible.builtin.command"]["argv"][0] = sys.executable
    taskfile = tmp_path / "tasks.yml"
    taskfile.write_text(yaml.safe_dump(tasks, sort_keys=False))
    play = tmp_path / "play.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"ansible_python_interpreter": sys.executable,
                 "certweaver_kubeadm_crictl_path": "/fake/crictl",
                 "certweaver_kubeadm_crictl_sha256": "a" * 64,
                 "certweaver_kubeadm_cri_socket": "unix:///run/test.sock"},
        "tasks": [{"ansible.builtin.import_tasks": str(taskfile)}],
    }]))
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n")
    marker = tmp_path / "marker"
    env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(tmp_path / "ansible"),
               MARKER=str(marker), SCENARIO=scenario)
    command = ["ansible-playbook", "-i", "localhost,", str(play)]
    if scenario == "check":
        command.append("--check")
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=120)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == (scenario != "failure"), output
    assert marker.exists() == (scenario != "check")
    assert "synthetic-private-runtime-detail" not in output
    assert not list(tmp_path.glob("certweaver-cri-verifier-*"))


@pytest.mark.parametrize(
    "scenario", ["control-plane", "worker", "extra-image", "wrong-digest", "wrong-id"]
)
def test_kubeadm_image_list_and_cri_digest_gate(tmp_path, scenario):
    repository = "registry.example.org/kubernetes"
    components = ("kube-apiserver", "pause", "coredns", "kube-proxy")
    tags = [f"{repository}/{name}:v1" for name in components]
    approved = {tag: "a" * 64 for tag in tags}
    listed = tags + [f"{repository}/extra:v1"] if scenario == "extra-image" else tags
    kubeadm = tmp_path / "kubeadm"
    kubeadm.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "assert sys.argv[1:] == ['config', 'images', 'list', '--kubernetes-version=v1.36.5', "
        f"'--image-repository={repository}']\n"
        f"print({chr(10).join(listed)!r})\n"
    )
    kubeadm.chmod(0o755)
    client = tmp_path / "crictl"
    client.write_text(
        f"#!{sys.executable}\nimport json, sys\n"
        "if sys.argv[5:] == ['info']:\n"
        "    ready = {'type': 'RuntimeReady', 'status': True}\n"
        "    print(json.dumps({'status': {'conditions': [ready]}}))\n"
        "elif sys.argv[5:] == ['runtime-config']:\n"
        "    print('cgroup driver: SYSTEMD')\n"
        "else:\n"
        "    assert sys.argv[5:7] == ['inspecti', '--quiet']\n"
        "    ref = sys.argv[7]\n"
        f"    assert {scenario!r} != 'worker' or '/kube-apiserver:' not in ref\n"
        "    path = ref.rsplit('@', 1)[0] if '@' in ref else ref.rsplit(':', 1)[0]\n"
        f"    digest = ('b' if {scenario!r} == 'wrong-digest' else 'a') * 64\n"
        f"    identifier = ('b' if {scenario!r} == 'wrong-id' and '@' in ref else 'a') * 64\n"
        "    print(json.dumps({'status': {'id': 'sha256:' + identifier,\n"
        "          'repoTags': [path + ':v1'], 'repoDigests': [path + '@sha256:' + digest]}}))\n"
    )
    client.chmod(0o755)
    images = {
        "policy": {"repository": repository, "digests": approved},
        "kubeadm": str(kubeadm), "version": "v1.36.5",
        "kubeadmSHA256": hashlib.sha256(kubeadm.read_bytes()).hexdigest(),
        "controlPlane": scenario != "worker",
    }
    args = (str(client), hashlib.sha256(client.read_bytes()).hexdigest(), "unix:///run/test.sock")
    if scenario in {"control-plane", "worker"}:
        module.probe(*args, images=images)
    else:
        with pytest.raises(module.ProbeError, match="image set differs|does not resolve"):
            module.probe(*args, images=images)


@pytest.mark.skipif(not os.environ.get("CERTWEAVER_TEST_CRICTL"), reason="Trusted crictl required")
@pytest.mark.parametrize(("runtime_ready", "systemd", "image_mode"), [
    (True, True, None), (False, True, None), (True, False, None),
    (True, True, "correct"), (True, True, "wrong"),
])
def test_real_crictl_against_local_mock_cri(tmp_path, runtime_ready, systemd, image_mode):
    grpc = pytest.importorskip("grpc")
    source = Path(os.environ["CERTWEAVER_TEST_CRICTL"])
    executable = tmp_path / "crictl"
    shutil.copyfile(source, executable)
    executable.chmod(0o755)
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    sock = tmp_path / "cri.sock"
    calls = []

    # CRI v1 StatusResponse -> RuntimeStatus -> repeated RuntimeCondition.
    def condition(name, value):
        content = b"\x0a" + bytes([len(name)]) + name.encode() + b"\x10" + bytes([value])
        return b"\x0a" + bytes([len(content)]) + content

    status = condition("RuntimeReady", runtime_ready) + condition("NetworkReady", False)
    response = b"\x0a" + bytes([len(status)]) + status

    def handle(request, context):
        calls.append(request)
        return response

    server = grpc.server(ThreadPoolExecutor(max_workers=2))
    handler = grpc.unary_unary_rpc_method_handler(handle, request_deserializer=lambda data: data,
                                                  response_serializer=lambda data: data)
    version = b"\x0a\x030.1\x12\x04mock\x1a\x051.0.0\x22\x02v1"
    version_handler = grpc.unary_unary_rpc_method_handler(
        lambda request, context: version, request_deserializer=lambda data: data,
        response_serializer=lambda data: data,
    )
    config_handler = grpc.unary_unary_rpc_method_handler(
        lambda request, context: b"\x0a\x00" if systemd else b"\x0a\x02\x08\x01",
        request_deserializer=lambda data: data,
        response_serializer=lambda data: data,
    )
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
        "runtime.v1.RuntimeService", {"Status": handler, "Version": version_handler,
                                      "RuntimeConfig": config_handler}),))
    images = None
    seen = []
    if image_mode:
        repository = "mirror.example.org/kubernetes"
        tag = f"{repository}/pause:3.10.1"
        image_digest = "a" * 64
        pin = f"{repository}/pause@sha256:{image_digest}"
        observed = pin if image_mode == "correct" else f"{repository}/pause@sha256:{'b' * 64}"
        kubeadm = tmp_path / "kubeadm"
        kubeadm.write_text(f"#!{sys.executable}\nprint({tag!r})\n")
        kubeadm.chmod(0o755)
        images = {
            "policy": {"repository": repository, "digests": {tag: image_digest}},
            "kubeadm": str(kubeadm), "version": "v1.34.0",
            "kubeadmSHA256": hashlib.sha256(kubeadm.read_bytes()).hexdigest(),
            "controlPlane": True,
        }

        def wire(field, value):
            if isinstance(value, str):
                value = value.encode()
            assert len(value) < 128
            return bytes([field * 8 + 2, len(value)]) + value

        body = wire(1, "sha256:" + "c" * 64) + wire(2, tag) + wire(3, observed) + b"\x20\x01"
        size = len(body)
        image_response = b"\x0a" + bytes([size & 0x7F | 0x80, size >> 7]) + body

        def inspect_image(request, context):
            seen.append(request)
            return image_response

        empty_image_service = grpc.unary_unary_rpc_method_handler(
            lambda request, context: b"", request_deserializer=lambda data: data,
            response_serializer=lambda data: data,
        )
        server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
            "runtime.v1.ImageService", {
                "ImageFsInfo": empty_image_service,
                "ImageStatus": grpc.unary_unary_rpc_method_handler(
                    inspect_image, request_deserializer=lambda data: data,
                    response_serializer=lambda data: data,
                ),
            },
        ),))
    assert server.add_insecure_port("unix:" + str(sock))
    server.start()
    try:
        if runtime_ready and systemd:
            config = tmp_path / "config"
            config.write_text("{}\n")
            result = subprocess.run(
                [str(executable), f"--config={config}", f"--runtime-endpoint=unix://{sock}",
                 f"--image-endpoint=unix://{sock}", "--timeout=5s", "runtime-config"],
                capture_output=True, text=True, timeout=15,
            )
            assert result.returncode == 0, result.stderr
            assert result.stdout == "cgroup driver:   SYSTEMD\n"
            try:
                if image_mode == "wrong":
                    with pytest.raises(module.ProbeError, match="does not resolve"):
                        module.probe(str(executable), digest, "unix://" + str(sock), images=images)
                else:
                    module.probe(str(executable), digest, "unix://" + str(sock), images=images)
            except module.ProbeError:
                if image_mode:
                    raise
                config = tmp_path / "config"
                config.write_text("{}\n")
                result = subprocess.run(
                    [str(executable), f"--config={config}", f"--runtime-endpoint=unix://{sock}",
                     f"--image-endpoint=unix://{sock}", "--timeout=5s", "info"],
                    capture_output=True, text=True, timeout=15,
                )
                pytest.fail(f"Probe failed; crictl diagnostic: {result.stderr}")
        else:
            expected = "RuntimeReady" if not runtime_ready else "cgroup driver"
            with pytest.raises(module.ProbeError, match=expected):
                module.probe(str(executable), digest, "unix://" + str(sock))
        assert calls
        if image_mode:
            assert tag.encode() in seen[0]
            if image_mode == "correct":
                assert pin.encode() in seen[1]
    finally:
        server.stop(0).wait()
