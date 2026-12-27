#!/usr/bin/env bash
# Run the agent with the auditd process sensor as root.
# sudo -E keeps the caller's environment (EDR_API_KEY, PATH, venv) and
# "$(command -v python)" resolves to the active venv's python before sudo runs.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if ! command -v python >/dev/null 2>&1; then
    echo "error: no 'python' on PATH; activate the mini-edr virtualenv first." >&2
    exit 1
fi

exec sudo -E "$(command -v python)" -m agent.run_sensors --process-source auditd --send "$@"
