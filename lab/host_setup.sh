#!/usr/bin/env bash
# L1.1: define, start and autostart the isolated libvirt network `edr-lab`.
# Run on the Parrot host with sudo:  sudo lab/host_setup.sh
# Idempotent: safe to run again. Installs nothing else and touches no VM.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NET_XML="$SCRIPT_DIR/libvirt/edr-lab-net.xml"
NET_NAME="edr-lab"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: host_setup.sh must be run as root (use sudo)." >&2
    exit 1
fi

if ! command -v virsh >/dev/null 2>&1; then
    echo "error: virsh not found; install the libvirt/virt-manager packages first." >&2
    exit 1
fi

if [ ! -f "$NET_XML" ]; then
    echo "error: network definition not found: $NET_XML" >&2
    exit 1
fi

echo "mini-edr host setup (idempotent):"
echo "  1. ensure libvirt network '$NET_NAME' exists (define from $NET_XML if missing)"
echo "  2. start '$NET_NAME' if it is not active"
echo "  3. mark '$NET_NAME' autostart"
echo "  4. print verification: virsh net-list --all and virsh net-info $NET_NAME"
echo "Nothing else on this host is changed (no packages installed)."

if virsh net-info "$NET_NAME" >/dev/null 2>&1; then
    echo "network '$NET_NAME' already defined; keeping the existing definition."
else
    virsh net-define "$NET_XML"
fi

if virsh net-info "$NET_NAME" 2>/dev/null | awk '$1 == "Active:" {print $2}' | grep -qx "yes"; then
    echo "network '$NET_NAME' is already active."
else
    virsh net-start "$NET_NAME"
fi

if virsh net-info "$NET_NAME" 2>/dev/null | awk '$1 == "Autostart:" {print $2}' | grep -qx "yes"; then
    echo "network '$NET_NAME' already autostarts."
else
    virsh net-autostart "$NET_NAME"
fi

echo
echo "verify with:  virsh net-list --all"
echo "              virsh net-info $NET_NAME"
echo "              ip -4 addr show dev virbr-edr"
echo
virsh net-list --all
echo
virsh net-info "$NET_NAME"
