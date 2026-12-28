#!/usr/bin/env bash
# L1.5: run the mini-edr backend on the host, bound only to the edr-lab host IP.
# Wrapped in systemd-inhibit (idle/sleep/lid-switch) so the laptop does not suspend
# during a long collection. Logs append to data/logs/backend.log.
#
# API key: EDR_API_KEY env var or EDR_API_KEY_FILE (>= 32 hex chars, never in git).
# Config: EDR_BACKEND_HOST (default 192.168.150.1), EDR_BACKEND_PORT (default 8000),
#         EDR_BACKEND_LOG (default data/logs/backend.log), PYTHON (default python).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    cat <<'EOF'
Usage: lab/backend_run.sh [extra uvicorn args...]

Required:
  EDR_API_KEY         backend shared key (>= 32 hex chars)
  or EDR_API_KEY_FILE file containing that key

Optional:
  EDR_BACKEND_HOST    bind address (default 192.168.150.1)
  EDR_BACKEND_PORT    port (default 8000)
  EDR_BACKEND_LOG     log file (default data/logs/backend.log)
  PYTHON              python executable (default python, expected in the venv PATH)

Runs: systemd-inhibit --what=idle:sleep:handle-lid-switch ... python -m uvicorn
      backend.api.main:app --host $EDR_BACKEND_HOST --port $EDR_BACKEND_PORT
EOF
}

EXTRA_ARGS=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        *)
            EXTRA_ARGS+=("$1")
            shift
            ;;
    esac
done

resolve_api_key() {
    if [ -z "${EDR_API_KEY:-}" ]; then
        if [ -n "${EDR_API_KEY_FILE:-}" ]; then
            if [ ! -r "$EDR_API_KEY_FILE" ]; then
                echo "error: EDR_API_KEY_FILE is not readable: $EDR_API_KEY_FILE" >&2
                exit 1
            fi
            EDR_API_KEY="$(tr -d '[:space:]' < "$EDR_API_KEY_FILE")"
            export EDR_API_KEY
        else
            echo "error: EDR_API_KEY is not set (or set EDR_API_KEY_FILE to a key file)." >&2
            exit 1
        fi
    fi
    if ! [[ "$EDR_API_KEY" =~ ^[0-9a-fA-F]{32,}$ ]]; then
        echo "error: EDR_API_KEY must be at least 32 hex characters." >&2
        exit 1
    fi
}

resolve_api_key

HOST="${EDR_BACKEND_HOST:-192.168.150.1}"
PORT="${EDR_BACKEND_PORT:-8000}"
LOG_FILE="${EDR_BACKEND_LOG:-$REPO_ROOT/data/logs/backend.log}"
PYTHON_BIN="${PYTHON:-python}"

if ! command -v systemd-inhibit >/dev/null 2>&1; then
    echo "error: systemd-inhibit not found; it is required to prevent suspend during collection." >&2
    exit 1
fi
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "error: python executable not found: $PYTHON_BIN (activate the venv first)." >&2
    exit 1
fi
if ! "$PYTHON_BIN" -c 'import uvicorn, backend.api.main' >/dev/null 2>&1; then
    echo "error: cannot import uvicorn/backend.api.main with '$PYTHON_BIN'; run from the repo venv." >&2
    exit 1
fi

mkdir -p "$(dirname "$LOG_FILE")"

echo "starting mini-edr backend:"
echo "  bind:       http://$HOST:$PORT  (only this address)"
echo "  health:     http://$HOST:$PORT/health"
echo "  log file:   $LOG_FILE (append)"
echo "  command:    systemd-inhibit --what=idle:sleep:handle-lid-switch -- $PYTHON_BIN -m uvicorn backend.api.main:app --host $HOST --port $PORT ${EXTRA_ARGS[*]:-}"
echo "  EDR_API_KEY is set (not printed)."
echo "Ctrl+C stops the backend; follow logs with: tail -f \"$LOG_FILE\""

cd "$REPO_ROOT"
exec systemd-inhibit \
    --what=idle:sleep:handle-lid-switch \
    --why="mini-edr baseline collection" \
    "$PYTHON_BIN" -m uvicorn backend.api.main:app \
    --host "$HOST" --port "$PORT" "${EXTRA_ARGS[@]}" >> "$LOG_FILE" 2>&1
