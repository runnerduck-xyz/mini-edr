#!/usr/bin/env bash
# L1.5: health check run on the HOST against the backend and victim-01.
# Checks: backend /health, victim heartbeat age, events/min over the last 5 minutes,
# heartbeat-reported spool size, and free disk space where data lives.
# Exits non-zero with clear FAIL lines if anything is wrong.
#
# Env:
#   EDR_API_KEY (>= 32 hex) or EDR_API_KEY_FILE
#   EDR_BACKEND_URL              default http://192.168.150.1:8000
#   EDR_HEALTH_HOST              default victim-01
#   EDR_HEARTBEAT_MAX_AGE_SECONDS default 120
#   EDR_MIN_EVENTS_PER_MIN       default 1
#   EDR_MAX_SPOOL_BYTES          default 5242880 (5 MiB)
#   EDR_MIN_DISK_FREE_MB         default 1024
#   EDR_DISK_PATH                default <repo>/data
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    cat <<'EOF'
Usage: lab/healthcheck.sh

Environment:
  EDR_API_KEY / EDR_API_KEY_FILE   backend key (>= 32 hex chars)
  EDR_BACKEND_URL                  default http://192.168.150.1:8000
  EDR_HEALTH_HOST                  host to inspect (default victim-01)
  EDR_HEARTBEAT_MAX_AGE_SECONDS    default 120
  EDR_MIN_EVENTS_PER_MIN           default 1
  EDR_MAX_SPOOL_BYTES              default 5242880
  EDR_MIN_DISK_FREE_MB             default 1024
  EDR_DISK_PATH                    default <repo>/data
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    usage
    exit 0
fi
if [ "$#" -gt 0 ]; then
    echo "error: unexpected arguments: $*" >&2
    usage >&2
    exit 2
fi

if [ -z "${EDR_API_KEY:-}" ]; then
    if [ -n "${EDR_API_KEY_FILE:-}" ]; then
        if [ ! -r "$EDR_API_KEY_FILE" ]; then
            echo "error: EDR_API_KEY_FILE is not readable: $EDR_API_KEY_FILE" >&2
            exit 1
        fi
        EDR_API_KEY="$(tr -d '[:space:]' < "$EDR_API_KEY_FILE")"
        export EDR_API_KEY
    else
        echo "error: EDR_API_KEY is not set (or set EDR_API_KEY_FILE)." >&2
        exit 1
    fi
fi
if ! [[ "$EDR_API_KEY" =~ ^[0-9a-fA-F]{32,}$ ]]; then
    echo "error: EDR_API_KEY must be at least 32 hex characters." >&2
    exit 1
fi

for tool in curl python3 df; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool not found: $tool" >&2
        exit 1
    fi
done

BACKEND_URL="${EDR_BACKEND_URL:-http://192.168.150.1:8000}"
BACKEND_URL="${BACKEND_URL%/}"
TARGET_HOST="${EDR_HEALTH_HOST:-victim-01}"
HB_MAX_AGE="${EDR_HEARTBEAT_MAX_AGE_SECONDS:-120}"
MIN_EVENTS_PER_MIN="${EDR_MIN_EVENTS_PER_MIN:-1}"
MAX_SPOOL_BYTES="${EDR_MAX_SPOOL_BYTES:-5242880}"
MIN_DISK_FREE_MB="${EDR_MIN_DISK_FREE_MB:-1024}"
DISK_PATH="${EDR_DISK_PATH:-$REPO_ROOT/data}"

if [ ! -d "$DISK_PATH" ]; then
    DISK_PATH="$REPO_ROOT"
fi

TMP="$(mktemp -d /tmp/edr-healthcheck.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

FAILURES=()
fail() {
    FAILURES+=("$1")
    echo "FAIL: $1"
}
ok() {
    echo "OK:   $1"
}

echo "mini-edr healthcheck: backend=$BACKEND_URL host=$TARGET_HOST"

# 1. Backend health.
HTTP_CODE="$(curl -sS --max-time 5 -o "$TMP/health.json" -w '%{http_code}' \
    "$BACKEND_URL/health" 2>"$TMP/health.err" || true)"
if [ "$HTTP_CODE" != "200" ]; then
    fail "backend health at $BACKEND_URL/health returned HTTP ${HTTP_CODE:-none}: $(tr '\n' ' ' < "$TMP/health.err")"
else
    if python3 - "$TMP/health.json" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as exc:
    print(f"invalid health JSON: {exc}")
    sys.exit(1)
sys.exit(0 if data.get("status") == "ok" else 1)
PY
    then
        ok "backend health ($BACKEND_URL/health -> status ok)"
    else
        fail "backend health response is not {\"status\": \"ok\"}"
    fi
fi

# 2. Last heartbeat for the victim + spool size from that heartbeat.
HB_AGE=""
HB_SPOOL=""
HB_LAST=""
HTTP_CODE="$(curl -sS --max-time 5 -H "X-API-Key: $EDR_API_KEY" \
    -G --data-urlencode "host=$TARGET_HOST" \
    -o "$TMP/hb.json" -w '%{http_code}' "$BACKEND_URL/heartbeats" 2>"$TMP/hb.err" || true)"
if [ "$HTTP_CODE" != "200" ]; then
    fail "heartbeats request returned HTTP ${HTTP_CODE:-none}: $(tr '\n' ' ' < "$TMP/hb.err")"
else
    HB_RESULT="$(python3 - "$TMP/hb.json" "$TARGET_HOST" <<'PY'
import json, sys
from datetime import datetime, timezone

path, host = sys.argv[1], sys.argv[2]
try:
    data = json.load(open(path, encoding="utf-8"))
except Exception as exc:
    print(f"ERROR\tinvalid heartbeat JSON: {exc}")
    sys.exit(0)
rows = data.get("heartbeats", [])
if not rows:
    print("MISSING")
    sys.exit(0)
row = rows[0]
try:
    last = datetime.fromisoformat(str(row["last_seen"]).replace("Z", "+00:00"))
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    age = max(0.0, (datetime.now(timezone.utc) - last).total_seconds())
except Exception as exc:
    print(f"ERROR\tinvalid last_seen: {exc}")
    sys.exit(0)
print(f"OK\t{age:.1f}\t{int(row.get('spool_size', 0))}\t{row.get('last_seen', '')}")
PY
)"
    if [ "$HB_RESULT" = "MISSING" ]; then
        fail "no heartbeat recorded for host $TARGET_HOST (is edr-agent running?)"
    elif [[ "$HB_RESULT" == ERROR$'\t'* ]]; then
        fail "heartbeat response problem: ${HB_RESULT#ERROR$'\t'}"
    else
        IFS=$'\t' read -r _ HB_AGE HB_SPOOL HB_LAST <<< "$HB_RESULT"
        if python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) <= float(sys.argv[2]) else 1)' \
            "$HB_AGE" "$HB_MAX_AGE"; then
            ok "last heartbeat for $TARGET_HOST: ${HB_AGE}s ago (last_seen=$HB_LAST, max ${HB_MAX_AGE}s)"
        else
            fail "last heartbeat for $TARGET_HOST is ${HB_AGE}s old (max ${HB_MAX_AGE}s; last_seen=$HB_LAST)"
        fi
    fi
fi

# 3. Events per minute over the last 5 minutes.
SINCE="$(python3 -c 'from datetime import datetime, timezone, timedelta; print((datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(timespec="milliseconds").replace("+00:00", "Z"))')"
HTTP_CODE="$(curl -sS --max-time 5 -H "X-API-Key: $EDR_API_KEY" \
    -G --data-urlencode "host=$TARGET_HOST" --data-urlencode "since=$SINCE" \
    --data-urlencode "limit=1000" \
    -o "$TMP/events.json" -w '%{http_code}' "$BACKEND_URL/events" 2>"$TMP/events.err" || true)"
if [ "$HTTP_CODE" != "200" ]; then
    fail "events request returned HTTP ${HTTP_CODE:-none}: $(tr '\n' ' ' < "$TMP/events.err")"
else
    EVENTS_RESULT="$(python3 - "$TMP/events.json" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as exc:
    print(f"ERROR\tinvalid events JSON: {exc}")
    sys.exit(0)
count = int(data.get("count", 0))
print(count)
PY
)"
    if [[ "$EVENTS_RESULT" == ERROR* ]]; then
        fail "events response problem: $EVENTS_RESULT"
    else
        RATE="$(python3 -c 'import sys; n=int(sys.argv[1]); print(f"{n/5.0:.2f}" + (" (>= cap 1000 events)" if n >= 1000 else ""))' "$EVENTS_RESULT")"
        OK_RATE="$(python3 -c 'import sys; sys.exit(0 if int(sys.argv[1]) / 5.0 >= float(sys.argv[2]) else 1)' \
            "$EVENTS_RESULT" "$MIN_EVENTS_PER_MIN" && echo yes || echo no)"
        if [ "$OK_RATE" = "yes" ]; then
            ok "events/min over last 5 min for $TARGET_HOST: $RATE (min $MIN_EVENTS_PER_MIN/min)"
        else
            fail "events/min over last 5 min for $TARGET_HOST is $RATE (min $MIN_EVENTS_PER_MIN/min; $EVENTS_RESULT events in 5 min)"
        fi
    fi
fi

# 4. Spool size (reported by the victim heartbeat).
if [ -n "$HB_SPOOL" ]; then
    if python3 -c 'import sys; sys.exit(0 if int(sys.argv[1]) <= int(sys.argv[2]) else 1)' \
        "$HB_SPOOL" "$MAX_SPOOL_BYTES"; then
        if [ "$HB_SPOOL" -gt 0 ]; then
            ok "spool size: $HB_SPOOL bytes (pending resend; max $MAX_SPOOL_BYTES)"
        else
            ok "spool size: 0 bytes"
        fi
    else
        fail "spool size is $HB_SPOOL bytes (max $MAX_SPOOL_BYTES); backend unreachable or backlog growing"
    fi
else
    echo "INFO: spool size unavailable (no heartbeat)"
fi

# 5. Disk free where data lives.
AVAIL_KB="$(df -Pk "$DISK_PATH" | awk 'NR==2 {print $4}')"
AVAIL_MB=$((AVAIL_KB / 1024))
if [ "$AVAIL_MB" -ge "$MIN_DISK_FREE_MB" ]; then
    ok "disk free on $DISK_PATH: ${AVAIL_MB} MB (min ${MIN_DISK_FREE_MB} MB)"
else
    fail "disk free on $DISK_PATH is ${AVAIL_MB} MB (min ${MIN_DISK_FREE_MB} MB)"
fi

echo
if [ "${#FAILURES[@]}" -gt 0 ]; then
    echo "healthcheck FAILED (${#FAILURES[@]} problem(s)):"
    for item in "${FAILURES[@]}"; do
        echo "  - $item"
    done
    exit 1
fi
echo "healthcheck OK"
