#!/usr/bin/env bash
# L1.4: start|stop|status the benign activity generator for all profiles.
# Usage: sudo lab/benign_ctl.sh start|stop|status
# Profiles: office-user, developer, admin -> edr-benign@<profile>.service.
# Stop uses per-profile stop files so running sessions end cleanly and log their
# end record; a final systemctl stop guarantees the units are not left behind.
set -euo pipefail

PROFILES=(office-user developer admin)
DATA_DIR="${EDR_DATA_DIR:-/opt/mini-edr/data}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
STOP_WAIT_SECONDS="${BENIGN_STOP_WAIT_SECONDS:-25}"

usage() {
    echo "usage: $0 start|stop|status" >&2
}

if [ "$#" -ne 1 ]; then
    usage
    exit 2
fi
ACTION="$1"

unit_for() {
    echo "edr-benign@$1.service"
}

stop_file_for() {
    echo "$DATA_DIR/benign-$1.stop"
}

case "$ACTION" in
    start)
        echo "starting benign profiles (${PROFILES[*]}):"
        for profile in "${PROFILES[@]}"; do
            echo "  - remove stop file $(stop_file_for "$profile") (if present)"
            echo "  - systemctl start $(unit_for "$profile")"
        done
        mkdir -p "$DATA_DIR"
        for profile in "${PROFILES[@]}"; do
            rm -f "$(stop_file_for "$profile")"
            "$SYSTEMCTL" reset-failed "$(unit_for "$profile")" >/dev/null 2>&1 || true
            "$SYSTEMCTL" start "$(unit_for "$profile")"
        done
        ;;
    stop)
        echo "stopping benign profiles (${PROFILES[*]}):"
        for profile in "${PROFILES[@]}"; do
            echo "  - create stop file $(stop_file_for "$profile")"
        done
        echo "  - wait up to ${STOP_WAIT_SECONDS}s for graceful exit, then systemctl stop if needed"
        mkdir -p "$DATA_DIR"
        for profile in "${PROFILES[@]}"; do
            : > "$(stop_file_for "$profile")"
        done
        remaining="$STOP_WAIT_SECONDS"
        if [ "$remaining" -gt 0 ]; then
            while [ "$remaining" -gt 0 ]; do
                any_active=0
                for profile in "${PROFILES[@]}"; do
                    if "$SYSTEMCTL" is-active --quiet "$(unit_for "$profile")" 2>/dev/null; then
                        any_active=1
                    fi
                done
                if [ "$any_active" -eq 0 ]; then
                    break
                fi
                sleep 1
                remaining=$((remaining - 1))
            done
        fi
        for profile in "${PROFILES[@]}"; do
            "$SYSTEMCTL" stop "$(unit_for "$profile")" >/dev/null 2>&1 || true
        done
        ;;
    status)
        echo "benign profile status:"
        for profile in "${PROFILES[@]}"; do
            unit="$(unit_for "$profile")"
            active="$("$SYSTEMCTL" is-active "$unit" 2>/dev/null || true)"
            enabled="$("$SYSTEMCTL" is-enabled "$unit" 2>/dev/null || true)"
            stop_file="absent"
            if [ -e "$(stop_file_for "$profile")" ]; then
                stop_file="present"
            fi
            echo "  $profile: active=${active:-unknown} enabled=${enabled:-unknown} stop_file=$stop_file"
        done
        ;;
    *)
        usage
        exit 2
        ;;
esac
