#!/usr/bin/env bash
# Install the mini-edr audit rules (execve/execveat key edr_exec; file watches key edr_file).
# Only touches /etc/audit/rules.d/99-edr.rules and 98-edr-files.rules and reloads audit rules.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "error: install_rules.sh must be run as root (use sudo)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$SCRIPT_DIR/99-edr.rules"
DEST="/etc/audit/rules.d/99-edr.rules"
FILES_SOURCE="$SCRIPT_DIR/98-edr-files.rules"
FILES_DEST="/etc/audit/rules.d/98-edr-files.rules"

if [ ! -f "$SOURCE" ]; then
    echo "error: rule file not found: $SOURCE" >&2
    exit 1
fi
if [ ! -f "$FILES_SOURCE" ]; then
    echo "error: rule file not found: $FILES_SOURCE" >&2
    echo "run: python scripts/audit/generate_file_rules.py" >&2
    exit 1
fi

echo "mini-edr audit rule installer:"
echo "  1. copy $SOURCE -> $DEST"
echo "  2. copy $FILES_SOURCE -> $FILES_DEST"
echo "  3. reload audit rules with: augenrules --load"
echo "  4. show audit status and loaded rules (auditctl -s, auditctl -l)"
echo "Nothing else on this system is changed."

install -m 0640 -o root -g root "$SOURCE" "$DEST"
install -m 0640 -o root -g root "$FILES_SOURCE" "$FILES_DEST"

enabled="$(auditctl -s 2>/dev/null | awk '$1 == "enabled" {print $2}')"
if [ "$enabled" = "2" ]; then
    echo "audit is in immutable mode (enabled 2). The file was copied but the new"
    echo "rules cannot be loaded until after a reboot. Reboot, then check with:"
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
