"""Static checks for the L1 lab tooling (network XML, scripts, units, bundle)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import venv
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
LAB = REPO_ROOT / "lab"

# The libvirt host, systemd units, bash scripts and /tmp-based bundle venv are
# Linux-only. The files stay in the repo and are verified on Linux CI/mini-edr hosts.
pytestmark = pytest.mark.skipif(
    sys.platform != "linux",
    reason="L1 lab tooling targets Linux hosts (libvirt, systemd, bash, /tmp)",
)


def _bash_syntax(path: Path) -> None:
    assert path.exists(), path
    result = subprocess.run(
        ["bash", "-n", str(path)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, f"bash -n {path} failed: {result.stderr}"


def test_edr_lab_network_xml_is_isolated_with_fixed_addresses() -> None:
    root = ET.parse(LAB / "libvirt" / "edr-lab-net.xml").getroot()
    assert root.findtext("name") == "edr-lab"
    assert root.find("forward") is None  # no forwarding: isolated network
    bridge = root.find("bridge")
    assert bridge is not None and bridge.attrib["name"] == "virbr-edr"
    ip = root.find("ip")
    assert ip is not None
    assert ip.attrib["address"] == "192.168.150.1"
    assert ip.attrib["netmask"] == "255.255.255.0"
    dhcp_range = ip.find("dhcp/range")
    assert dhcp_range is not None
    assert dhcp_range.attrib["start"] == "192.168.150.100"
    assert dhcp_range.attrib["end"] == "192.168.150.199"


def test_host_setup_script_syntax_and_contract() -> None:
    script = LAB / "host_setup.sh"
    _bash_syntax(script)
    text = script.read_text(encoding="utf-8")
    assert "virsh net-define" in text
    assert "virsh net-start" in text
    assert "virsh net-autostart" in text
    assert "virsh net-list --all" in text
    assert "virsh net-info" in text
    assert "apt" not in text and "apt-get" not in text  # installs nothing else


def test_provision_victim_script_syntax_help_and_contract() -> None:
    script = LAB / "provision_victim.sh"
    _bash_syntax(script)
    help_result = subprocess.run(
        ["bash", str(script), "--help"], capture_output=True, text=True, check=False
    )
    assert help_result.returncode == 0
    assert "--bundle" in help_result.stdout
    text = script.read_text(encoding="utf-8")
    for package in (
        "auditd",
        "audispd-plugins",
        "python3-venv",
        "python3-pip",
        "nginx",
        "git",
        "curl",
        "tar",
        "gzip",
        "build-essential",
        "jq",
    ):
        assert package in text, package
    assert "victim-01" in text
    assert "edruser" in text and "opsuser" in text
    assert "hostnamectl set-hostname" in text
    assert "/etc/mini-edr/agent.env" in text
    assert "chmod 0600" in text
    # sha256 sidecar is checked before apt-get runs.
    assert text.index("bundle sha256") < text.index("apt-get update")
    assert "EDR_API_KEY" in text and "EDR_BACKEND_URL" in text
    assert "09[0-9a-fA-F]" in text or "0-9a-fA-F" in text
    assert "systemctl enable edr-agent.service" in text
    assert "systemctl disable edr-responder.service" in text
    assert "generate_file_rules.py" in text
    assert "install_rules.sh" in text


def test_systemd_units_and_benign_scripts_contract() -> None:
    for name in ("edr-agent.service", "edr-responder.service", "edr-benign@.service"):
        assert (LAB / "systemd" / name).exists(), name
    _bash_syntax(LAB / "benign_run_as.sh")
    _bash_syntax(LAB / "benign_ctl.sh")

    agent = (LAB / "systemd" / "edr-agent.service").read_text(encoding="utf-8")
    assert "User=root" in agent
    assert "EnvironmentFile=/etc/mini-edr/agent.env" in agent
    assert "--process-source auditd" in agent
    assert "--send --heartbeat" in agent
    assert "Restart=always" in agent

    responder = (LAB / "systemd" / "edr-responder.service").read_text(encoding="utf-8")
    assert "EnvironmentFile=/etc/mini-edr/agent.env" in responder
    assert "--loop" in responder
    exec_lines = [line for line in responder.splitlines() if line.startswith("ExecStart=")]
    assert exec_lines and "--enforce" not in exec_lines[0]
    assert "DRY-RUN" in responder and "disabled by default" in responder

    benign = (LAB / "systemd" / "edr-benign@.service").read_text(encoding="utf-8")
    assert "ExecStart=/opt/mini-edr/lab/benign_run_as.sh %i" in benign
    assert "Restart=on-failure" in benign
    assert not any(  # benign generator never gets the API key
        line.startswith("EnvironmentFile") for line in benign.splitlines()
    )

    wrapper = (LAB / "benign_run_as.sh").read_text(encoding="utf-8")
    assert "office-user|developer) TARGET_USER=\"edruser\"" in wrapper
    assert "admin) TARGET_USER=\"opsuser\"" in wrapper
    assert "--stop-file" in wrapper and "--profile" in wrapper
    assert "scripts/benign_activity.py" in wrapper


def test_benign_ctl_start_stop_status_with_fake_systemctl(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log = tmp_path / "systemctl.log"
    fake = fake_bin / "systemctl"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$*" >> "{log}"\n'
        'case "$1" in\n'
        '  is-active) [ "${2:-}" = "--quiet" ] && exit 0; echo active; exit 0;;\n'
        '  is-enabled) echo disabled; exit 1;;\n'
        "esac\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    env = {
        **os.environ,
        "SYSTEMCTL": str(fake),
        "EDR_DATA_DIR": str(data_dir),
        "BENIGN_STOP_WAIT_SECONDS": "0",
    }
    script = LAB / "benign_ctl.sh"
    for profile in ("office-user", "developer", "admin"):
        (data_dir / f"benign-{profile}.stop").write_text("", encoding="utf-8")

    start = subprocess.run(
        ["bash", str(script), "start"], env=env, capture_output=True, text=True, check=False
    )
    assert start.returncode == 0, start.stderr
    assert "starting benign profiles" in start.stdout
    for profile in ("office-user", "developer", "admin"):
        assert not (data_dir / f"benign-{profile}.stop").exists()
    calls = log.read_text().splitlines()
    for profile in ("office-user", "developer", "admin"):
        assert f"start edr-benign@{profile}.service" in calls

    log.write_text("", encoding="utf-8")
    stop = subprocess.run(
        ["bash", str(script), "stop"], env=env, capture_output=True, text=True, check=False
    )
    assert stop.returncode == 0, stop.stderr
    for profile in ("office-user", "developer", "admin"):
        assert (data_dir / f"benign-{profile}.stop").exists()
        assert f"stop edr-benign@{profile}.service" in log.read_text().splitlines()

    status = subprocess.run(
        ["bash", str(script), "status"], env=env, capture_output=True, text=True, check=False
    )
    assert status.returncode == 0, status.stderr
    assert "office-user: active=active" in status.stdout
    assert "stop_file=present" in status.stdout
    bad = subprocess.run(
        ["bash", str(script), "bogus"], env=env, capture_output=True, text=True, check=False
    )
    assert bad.returncode == 2


TEST_API_KEY = "a" * 32


def _iso_ago(seconds: float) -> str:
    moment = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


class _StubBackend:
    """Minimal HTTP stub for healthcheck tests (no FastAPI dependency)."""

    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path == "/health":
                    code, payload = 200, {"status": "ok"}
                elif self.headers.get("X-API-Key") != TEST_API_KEY:
                    code, payload = 401, {"detail": "missing or invalid X-API-Key"}
                elif path == "/heartbeats":
                    code = 200
                    payload = {
                        "count": 1,
                        "heartbeats": [
                            {
                                "host": "victim-01",
                                "last_seen": outer.state["last_seen"],
                                "event_rate": 0.5,
                                "spool_size": outer.state["spool_size"],
                                "sensor_stats": {},
                            }
                        ],
                    }
                elif path == "/events":
                    code = 200
                    payload = {"count": outer.state["events"], "events": []}
                else:
                    code, payload = 404, {"detail": "not found"}
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self) -> "_StubBackend":
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()


def _healthcheck_env(url: str, tmp_path: Path) -> dict[str, str]:
    return {
        **os.environ,
        "EDR_API_KEY": TEST_API_KEY,
        "EDR_BACKEND_URL": url,
        "EDR_HEALTH_HOST": "victim-01",
        "EDR_HEARTBEAT_MAX_AGE_SECONDS": "120",
        "EDR_MIN_EVENTS_PER_MIN": "1",
        "EDR_MAX_SPOOL_BYTES": "5242880",
        "EDR_MIN_DISK_FREE_MB": "1",
        "EDR_DISK_PATH": str(tmp_path),
    }


def test_backend_run_script_syntax_help_and_key_guard() -> None:
    script = LAB / "backend_run.sh"
    _bash_syntax(script)
    help_result = subprocess.run(
        ["bash", str(script), "--help"], capture_output=True, text=True, check=False
    )
    assert help_result.returncode == 0
    text = script.read_text(encoding="utf-8")
    assert "systemd-inhibit" in text
    assert "--what=idle:sleep:handle-lid-switch" in text
    assert "192.168.150.1" in text
    assert "data/logs" in text
    assert "EDR_API_KEY_FILE" in text

    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_API_KEY")}
    env["PATH"] = os.environ.get("PATH", "")
    missing = subprocess.run(
        ["bash", str(script)], env=env, capture_output=True, text=True, check=False
    )
    assert missing.returncode == 1
    assert "EDR_API_KEY is not set" in missing.stderr

    env["EDR_API_KEY"] = "too-short"
    short = subprocess.run(
        ["bash", str(script)], env=env, capture_output=True, text=True, check=False
    )
    assert short.returncode == 1
    assert "32 hex" in short.stderr


def test_healthcheck_passes_and_fails_with_clear_messages(tmp_path: Path) -> None:
    script = LAB / "healthcheck.sh"
    _bash_syntax(script)
    help_result = subprocess.run(
        ["bash", str(script), "--help"], capture_output=True, text=True, check=False
    )
    assert help_result.returncode == 0

    good_state = {"last_seen": _iso_ago(5), "spool_size": 0, "events": 20}
    with _StubBackend(good_state) as backend:
        result = subprocess.run(
            ["bash", str(script)],
            env=_healthcheck_env(backend.url, tmp_path),
            capture_output=True,
            text=True,
            check=False,
        )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "healthcheck OK" in result.stdout
    assert "last heartbeat for victim-01: 5" in result.stdout
    assert "events/min over last 5 min for victim-01: 4.00" in result.stdout
    assert "spool size: 0 bytes" in result.stdout
    assert "disk free" in result.stdout

    bad_state = {"last_seen": _iso_ago(600), "spool_size": 99_999_999, "events": 0}
    with _StubBackend(bad_state) as backend:
        bad = subprocess.run(
            ["bash", str(script)],
            env=_healthcheck_env(backend.url, tmp_path),
            capture_output=True,
            text=True,
            check=False,
        )
    assert bad.returncode != 0
    assert "healthcheck FAILED" in bad.stdout
    assert "last heartbeat for victim-01 is" in bad.stdout
    assert "events/min over last 5 min" in bad.stdout
    assert "spool size is 99999999 bytes" in bad.stdout


def test_runbook_covers_full_l1_flow() -> None:
    runbook = LAB / "RUNBOOK.md"
    assert runbook.exists()
    text = runbook.read_text(encoding="utf-8")
    for needle in (
        "host_setup.sh",
        "2 vCPU",
        "3072 MiB",
        "25 GB",
        "OpenSSH",
        "edr-lab",
        "clean-base",
        "provisioned",
        "build_bundle.sh",
        "scp",
        "provision_victim.sh",
        "backend_run.sh",
        "healthcheck.sh",
        "benign_ctl.sh",
        "24-hour",
        "ml.export_dataset",
        "ml.dataset_report",
        "--benign-log",
        "--device cuda",
        "Troubleshooting",
        "edr-responder",
        "DRY-RUN",
    ):
        assert needle in text, f"RUNBOOK.md missing: {needle}"
    assert text.count("```") % 2 == 0  # balanced code fences


def test_build_bundle_contains_agent_inputs_and_checksums() -> None:
    script = LAB / "build_bundle.sh"
    _bash_syntax(script)
    result = subprocess.run(
        ["bash", str(script)], cwd=REPO_ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr

    bundle = REPO_ROOT / "dist" / "edr-agent-bundle.tar.gz"
    sidecar = REPO_ROOT / "dist" / "edr-agent-bundle.tar.gz.sha256"
    assert bundle.exists() and sidecar.exists()
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    assert sidecar.read_text().strip() == f"{digest}  edr-agent-bundle.tar.gz"

    with tarfile.open(bundle, "r:gz") as archive:
        names = {member.name.removeprefix("./") for member in archive.getmembers()}
    expected = {
        "agent/run_sensors.py",
        "agent/responder.py",
        "agent/heartbeat.py",
        "agent/sensors/auditd_sensor.py",
        "attacks/run.py",
        "attacks/scenarios.py",
        "config.yaml",
        "requirements-agent.txt",
        "rules/allowlist.yml",
        "scripts/benign_activity.py",
        "scripts/audit/99-edr.rules",
        "scripts/audit/98-edr-files.rules",
        "scripts/audit/install_rules.sh",
        "scripts/audit/generate_file_rules.py",
        "lab/config.victim.yaml",
        "lab/systemd/edr-agent.service",
        "lab/systemd/edr-responder.service",
        "lab/systemd/edr-benign@.service",
        "lab/benign_ctl.sh",
        "lab/benign_run_as.sh",
        "lab/backend_run.sh",
        "lab/healthcheck.sh",
        "SHA256SUMS",
    }
    missing = expected - names
    assert not missing, f"bundle missing: {sorted(missing)}"
    assert not any(name.startswith("backend/") for name in names)
    assert not any("__pycache__" in name for name in names)


def test_bundle_imports_agent_in_clean_venv_without_backend_deps() -> None:
    """Build the bundle, install only requirements-agent.txt in a clean /tmp venv."""
    result = subprocess.run(
        ["bash", str(LAB / "build_bundle.sh")],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    bundle = REPO_ROOT / "dist" / "edr-agent-bundle.tar.gz"
    sidecar = bundle.with_name(bundle.name + ".sha256")
    expected_sha = sidecar.read_text().split()[0]
    assert hashlib.sha256(bundle.read_bytes()).hexdigest() == expected_sha

    workdir = Path(tempfile.mkdtemp(prefix="edr-bundle-test-", dir="/tmp"))
    try:
        extract = workdir / "bundle"
        extract.mkdir()
        with tarfile.open(bundle, "r:gz") as archive:
            archive.extractall(extract, filter="data")
        checksum = subprocess.run(
            ["sha256sum", "-c", "SHA256SUMS"],
            cwd=extract,
            capture_output=True,
            text=True,
            check=False,
        )
        assert checksum.returncode == 0, checksum.stderr

        venv_dir = workdir / "venv"
        venv.EnvBuilder(with_pip=True).create(venv_dir)
        python_bin = venv_dir / "bin" / "python"
        install = subprocess.run(
            [
                str(python_bin),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "-q",
                "-r",
                str(extract / "requirements-agent.txt"),
            ],
            cwd=extract,
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "PIP_NO_INPUT": "1"},
            timeout=240,
        )
        assert install.returncode == 0, install.stderr[-2000:]

        probe = (
            "import importlib.util\n"
            "import agent.run_sensors, agent.responder, agent.heartbeat\n"
            "import agent.sensors.auditd_sensor, agent.sensors.audit_parser\n"
            "from agent.config import load_config\n"
            "cfg = load_config('config.yaml')\n"
            "assert cfg['backend_url'] == 'http://192.168.150.1:8000'\n"
            "for blocked in ('fastapi', 'torch', 'streamlit'):\n"
            "    assert importlib.util.find_spec(blocked) is None, blocked\n"
            "print('bundle agent import OK')\n"
        )
        env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
        checked = subprocess.run(
            [str(python_bin), "-c", probe],
            cwd=extract,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=60,
        )
        assert checked.returncode == 0, checked.stderr
        assert "bundle agent import OK" in checked.stdout
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
