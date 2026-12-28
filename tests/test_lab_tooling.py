"""Static checks for the L1 lab tooling (network XML, scripts, units, bundle)."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile
import venv
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LAB = REPO_ROOT / "lab"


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
        "config.yaml",
        "requirements-agent.txt",
        "rules/allowlist.yml",
        "scripts/benign_activity.py",
        "scripts/audit/99-edr.rules",
        "scripts/audit/98-edr-files.rules",
        "scripts/audit/install_rules.sh",
        "scripts/audit/generate_file_rules.py",
        "lab/config.victim.yaml",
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
