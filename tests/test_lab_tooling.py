"""Static checks for the L1 lab tooling (network XML, scripts, units, bundle)."""

from __future__ import annotations

import subprocess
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
