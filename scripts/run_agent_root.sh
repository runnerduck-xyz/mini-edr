#!/usr/bin/env bash
# Run the agent with the auditd process sensor as root.
# sudo -E keeps the caller's environment (EDR_API_KEY, PATH, venv) and
# "$(command -v python)" resolves to the active venv's python before sudo runs.
# Files/dirs created as root under data/ are chowned back to SUDO_UID:SUDO_GID.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if ! command -v python >/dev/null 2>&1; then
    echo "error: no 'python' on PATH; activate the mini-edr virtualenv first." >&2
    exit 1
fi

PYTHON="$(command -v python)"

fix_ownership() {
    # SUDO_UID/SUDO_GID are set by sudo for the root process; chown runtime data back.
    if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ] && [ -d "$REPO_ROOT/data" ]; then
        chown -R "$SUDO_UID:$SUDO_GID" "$REPO_ROOT/data" 2>/dev/null || true
    fi
}

if [ "$(id -u)" -eq 0 ]; then
    status=0
    "$PYTHON" -m agent.run_sensors --process-source auditd --send "$@" || status=$?
    fix_ownership
    exit "$status"
fi

# Non-root invocation: run the agent and the ownership fix inside one root shell.
# Pass REPO_ROOT explicitly because it is a shell variable, not exported to sudo.
exec sudo -E bash -c '
set -euo pipefail
repo_root="$1"
python_bin="$2"
shift 2
status=0
"$python_bin" -m agent.run_sensors --process-source auditd --send "$@" || status=$?
if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ] && [ -d "$repo_root/data" ]; then
    chown -R "$SUDO_UID:$SUDO_GID" "$repo_root/data" 2>/dev/null || true
fi
exit "$status"
' _ "$REPO_ROOT" "$PYTHON" "$@"
