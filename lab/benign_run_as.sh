#!/usr/bin/env bash
# L1.4: run scripts/benign_activity.py as the right user for a benign profile.
# Called by edr-benign@.service (root) or manually:
#   lab/benign_run_as.sh office-user [extra benign_activity.py args...]
# office-user / developer -> edruser, admin -> opsuser.
set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <office-user|developer|admin> [extra args...]" >&2
    exit 2
fi

PROFILE="$1"
shift

case "$PROFILE" in
    office-user|developer) TARGET_USER="edruser" ;;
    admin) TARGET_USER="opsuser" ;;
    *)
        echo "error: unknown benign profile '$PROFILE' (choose office-user, developer, admin)" >&2
        exit 2
        ;;
esac

INSTALL_DIR="${EDR_INSTALL_DIR:-/opt/mini-edr}"

if [ ! -x "$INSTALL_DIR/venv/bin/python" ]; then
    echo "error: python venv not found at $INSTALL_DIR/venv/bin/python" >&2
    exit 1
fi

# Per-profile stop files let one profile stop while the others continue.
STOP_FILE="$INSTALL_DIR/data/benign-${PROFILE}.stop"
LOG_FILE="$INSTALL_DIR/data/benign_runs.jsonl"

if [ "$(id -u)" -eq 0 ]; then
    exec runuser -u "$TARGET_USER" -- \
        "$INSTALL_DIR/venv/bin/python" "$INSTALL_DIR/scripts/benign_activity.py" \
        --profile "$PROFILE" --stop-file "$STOP_FILE" --log-file "$LOG_FILE" "$@"
fi

if [ "$(id -un)" != "$TARGET_USER" ]; then
    echo "error: profile '$PROFILE' must run as $TARGET_USER (use sudo or the systemd unit)" >&2
    exit 1
fi

exec "$INSTALL_DIR/venv/bin/python" "$INSTALL_DIR/scripts/benign_activity.py" \
    --profile "$PROFILE" --stop-file "$STOP_FILE" --log-file "$LOG_FILE" "$@"
