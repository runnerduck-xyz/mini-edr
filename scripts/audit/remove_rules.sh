#!/usr/bin/env bash
# Remove the mini-edr audit rules installed by install_rules.sh.
# Only touches /etc/audit/rules.d/99-edr.rules and reloads audit rules.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "error: remove_rules.sh must be run as root (use sudo)." >&2
    exit 1
fi

DEST="/etc/audit/rules.d/99-edr.rules"

echo "mini-edr audit rule remover:"
echo "  1. remove $DEST"
echo "  2. reload audit rules with: augenrules --load"
echo "  3. show audit status and loaded rules (auditctl -s, auditctl -l)"
echo "Nothing else on this system is changed."

rm -f "$DEST"

enabled="$(auditctl -s 2>/dev/null | awk '$1 == "enabled" {print $2}')"
if [ "$enabled" = "2" ]; then
    echo "audit is in immutable mode (enabled 2). The file was removed but loaded"
    echo "rules cannot change until after a reboot. Reboot, then check with:"
    echo "  sudo auditctl -l"
    exit 0
fi

augenrules --load

echo "--- auditctl -s | grep enabled ---"
auditctl -s | grep enabled || true
echo "--- auditctl -l ---"
auditctl -l || true

enabled="$(auditctl -s 2>/dev/null | awk '$1 == "enabled" {print $2}')"
if [ "$enabled" = "2" ]; then
    echo "audit is now in immutable mode (enabled 2): the rules are locked until a reboot."
fi
