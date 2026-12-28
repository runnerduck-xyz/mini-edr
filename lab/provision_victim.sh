#!/usr/bin/env bash
# L1.3: provision the Ubuntu Server 22.04 victim VM (run INSIDE the VM as root).
# Idempotent: safe to re-run after fixing a problem. Installs packages, sets the
# hostname/users, unpacks the verified agent bundle to /opt/mini-edr, creates the
# agent venv, writes /etc/mini-edr/agent.env (0600 root), installs audit rules and
# systemd units, starts edr-agent (responder stays disabled/dry-run) and prints a
# status summary.
#
# Usage:
#   sudo bash provision_victim.sh --bundle /tmp/edr-agent-bundle.tar.gz
# Env:
#   EDR_API_KEY     >= 32 hex chars (otherwise prompted, or reused from agent.env)
#   EDR_BACKEND_URL default http://192.168.150.1:8000 (prompted if interactive)
set -euo pipefail

BUNDLE="/tmp/edr-agent-bundle.tar.gz"
INSTALL_DIR="/opt/mini-edr"
VENV_DIR="$INSTALL_DIR/venv"
ENV_DIR="/etc/mini-edr"
ENV_FILE="$ENV_DIR/agent.env"
DEFAULT_BACKEND_URL="http://192.168.150.1:8000"
APT_PACKAGES=(
    auditd audispd-plugins python3-venv python3-pip nginx git curl tar gzip
    build-essential jq
)

usage() {
    cat <<'EOF'
Usage: sudo bash provision_victim.sh [--bundle PATH]

  --bundle PATH   path to edr-agent-bundle.tar.gz (default /tmp/edr-agent-bundle.tar.gz)
                  its sidecar PATH.sha256 must sit next to it.

Environment (or interactive prompts on the first run):
  EDR_API_KEY       shared backend key, at least 32 hex characters
  EDR_BACKEND_URL   default http://192.168.150.1:8000

Existing values in /etc/mini-edr/agent.env are reused when the env vars are unset.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bundle)
            if [ "$#" -lt 2 ]; then
                echo "error: --bundle needs a path" >&2
                exit 2
            fi
            BUNDLE="$2"
            shift 2
            ;;
        --bundle=*)
            BUNDLE="${1#--bundle=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "error: provision_victim.sh must be run as root (use sudo)." >&2
    exit 1
fi

if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    if [ "${ID:-}" != "ubuntu" ] || [ "${VERSION_ID:-}" != "22.04" ]; then
        echo "warning: designed for Ubuntu Server 22.04; detected ${PRETTY_NAME:-unknown}." >&2
    fi
fi

echo "mini-edr victim provisioning plan (idempotent):"
echo "  1. verify bundle sha256: $BUNDLE (+ $BUNDLE.sha256)"
echo "  2. apt-get install: ${APT_PACKAGES[*]}"
echo "  3. hostname -> victim-01 (and /etc/hosts 127.0.1.1 entry)"
echo "  4. ensure users edruser (normal) and opsuser (sudo, admin profile)"
echo "  5. unpack bundle to $INSTALL_DIR and create venv with requirements-agent.txt"
echo "  6. write $ENV_FILE (0600 root) with EDR_API_KEY and EDR_BACKEND_URL"
echo "  7. configure /opt/mini-edr/config.yaml backend_url and data dir permissions"
echo "  8. install auditd exec + file-watch rules (generate 98-edr-files.rules first)"
echo "  9. install systemd units; enable/start edr-agent; keep edr-responder disabled (DRY-RUN)"
echo " 10. print status summary"
echo "Nothing outside the victim VM is touched."

# ---------------------------------------------------------------------------
# 1. Verify the bundle and its sidecar checksum BEFORE changing anything.
# ---------------------------------------------------------------------------
if [ ! -f "$BUNDLE" ]; then
    echo "error: bundle not found: $BUNDLE" >&2
    exit 1
fi
SIDECAR="$BUNDLE.sha256"
if [ ! -f "$SIDECAR" ]; then
    echo "error: checksum file not found: $SIDECAR" >&2
    echo "copy both edr-agent-bundle.tar.gz and edr-agent-bundle.tar.gz.sha256." >&2
    exit 1
fi
EXPECTED_SHA="$(awk 'NR==1 {print $1}' "$SIDECAR")"
ACTUAL_SHA="$(sha256sum "$BUNDLE" | awk '{print $1}')"
if [ -z "$EXPECTED_SHA" ] || [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
    echo "error: bundle sha256 mismatch: expected $EXPECTED_SHA, got $ACTUAL_SHA" >&2
    exit 1
fi
echo "bundle sha256 verified: $ACTUAL_SHA"

# ---------------------------------------------------------------------------
# 2. Resolve secrets/URL before doing work (env > existing agent.env > prompt).
# ---------------------------------------------------------------------------
existing_key=""
existing_url=""
if [ -f "$ENV_FILE" ]; then
    existing_key="$(sed -n 's/^EDR_API_KEY=//p' "$ENV_FILE" | head -n 1)"
    existing_url="$(sed -n 's/^EDR_BACKEND_URL=//p' "$ENV_FILE" | head -n 1)"
fi
API_KEY="${EDR_API_KEY:-$existing_key}"
BACKEND_URL="${EDR_BACKEND_URL:-$existing_url}"

if [ -z "$API_KEY" ]; then
    if [ -t 0 ]; then
        read -r -s -p "EDR_API_KEY (>= 32 hex chars): " API_KEY
        echo
    else
        echo "error: EDR_API_KEY is not set and stdin is not a terminal." >&2
        exit 1
    fi
fi
if [ -z "$BACKEND_URL" ]; then
    if [ -t 0 ]; then
        read -r -p "EDR_BACKEND_URL [$DEFAULT_BACKEND_URL]: " BACKEND_URL
    fi
    BACKEND_URL="${BACKEND_URL:-$DEFAULT_BACKEND_URL}"
fi
BACKEND_URL="${BACKEND_URL%/}"

if ! [[ "$API_KEY" =~ ^[0-9a-fA-F]{32,}$ ]]; then
    echo "error: EDR_API_KEY must be at least 32 hex characters (got ${#API_KEY} chars)." >&2
    exit 1
fi
if ! [[ "$BACKEND_URL" =~ ^https?://[^[:space:]]+$ ]]; then
    echo "error: EDR_BACKEND_URL must be an http(s) URL, got: $BACKEND_URL" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# 3. apt packages (skip apt-get update when everything is already installed).
# ---------------------------------------------------------------------------
missing_packages=()
for pkg in "${APT_PACKAGES[@]}"; do
    if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
        missing_packages+=("$pkg")
    fi
done
if [ "${#missing_packages[@]}" -gt 0 ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y "${missing_packages[@]}"
else
    echo "all required apt packages are already installed."
fi

# ---------------------------------------------------------------------------
# 4. Hostname + hosts entry.
# ---------------------------------------------------------------------------
if [ "$(hostname)" != "victim-01" ]; then
    hostnamectl set-hostname victim-01
fi
if ! grep -qE '^127\.0\.1\.1[[:space:]]+victim-01([[:space:]]|$)' /etc/hosts; then
    printf '127.0.1.1 victim-01\n' >> /etc/hosts
fi

# ---------------------------------------------------------------------------
# 5. Users and groups (edruser normal, opsuser admin/sudo).
# ---------------------------------------------------------------------------
ensure_user() {
    local name="$1"
    if ! id -u "$name" >/dev/null 2>&1; then
        useradd --create-home --shell /bin/bash "$name"
    fi
}

ensure_user edruser
ensure_user opsuser
if ! getent group edr >/dev/null 2>&1; then
    groupadd edr
fi
usermod -aG edr edruser
usermod -aG edr opsuser
usermod -aG sudo opsuser

SUDOERS_FILE="/etc/sudoers.d/90-mini-edr-opsuser"
SUDOERS_TMP="$(mktemp)"
printf 'opsuser ALL=(ALL) NOPASSWD:ALL\n' > "$SUDOERS_TMP"
chmod 0440 "$SUDOERS_TMP"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "$SUDOERS_TMP" >/dev/null
fi
install -m 0440 -o root -g root "$SUDOERS_TMP" "$SUDOERS_FILE"
rm -f "$SUDOERS_TMP"

# ---------------------------------------------------------------------------
# 6. Unpack bundle (verify internal SHA256SUMS), install venv + requirements.
# ---------------------------------------------------------------------------
STAGE="$(mktemp -d /tmp/edr-provision.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
tar -xzf "$BUNDLE" -C "$STAGE"
if [ ! -f "$STAGE/SHA256SUMS" ]; then
    echo "error: bundle has no SHA256SUMS file" >&2
    exit 1
fi
(cd "$STAGE" && sha256sum -c --quiet SHA256SUMS)

mkdir -p "$INSTALL_DIR"
cp -a "$STAGE/." "$INSTALL_DIR/"
chmod +x "$INSTALL_DIR"/lab/*.sh 2>/dev/null || true
chmod +x "$INSTALL_DIR"/scripts/audit/*.sh 2>/dev/null || true

if [ ! -x "$VENV_DIR/bin/python" ]; then
    python3 -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/python" -m pip install --disable-pip-version-check -q -r "$INSTALL_DIR/requirements-agent.txt"

# Keep the template's other keys; set backend_url from the resolved URL.
"$VENV_DIR/bin/python" - "$INSTALL_DIR/config.yaml" "$BACKEND_URL" <<'PY'
import sys
from pathlib import Path
import yaml

path = Path(sys.argv[1])
url = sys.argv[2]
data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
data["backend_url"] = url
data["host"] = "auto"
path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
PY

# Shared runtime dirs: edruser/opsuser write benign_runs.jsonl; agent (root) spools.
install -d -m 0755 -o root -g root "$ENV_DIR"
install -d -m 2775 -o root -g edr "$INSTALL_DIR/data"
install -d -m 0775 -o root -g edr "$INSTALL_DIR/data/agent_spool"
touch "$INSTALL_DIR/data/benign_runs.jsonl"
chown root:edr "$INSTALL_DIR/data/benign_runs.jsonl"
chmod 0664 "$INSTALL_DIR/data/benign_runs.jsonl"
install -d -m 1777 -o root -g root /tmp/edr_sandbox

# ---------------------------------------------------------------------------
# 7. /etc/mini-edr/agent.env (root-only, 0600). Never echo the key.
# ---------------------------------------------------------------------------
umask 077
ENV_TMP="$(mktemp "$ENV_DIR/.agent.env.XXXXXX")"
printf 'EDR_API_KEY=%s\nEDR_BACKEND_URL=%s\n' "$API_KEY" "$BACKEND_URL" > "$ENV_TMP"
chown root:root "$ENV_TMP"
chmod 0600 "$ENV_TMP"
mv "$ENV_TMP" "$ENV_FILE"
umask 022

# ---------------------------------------------------------------------------
# 8. auditd rules: execve/execveat + file watches for victim paths.
# ---------------------------------------------------------------------------
systemctl enable --now auditd
"$VENV_DIR/bin/python" "$INSTALL_DIR/scripts/audit/generate_file_rules.py"
bash "$INSTALL_DIR/scripts/audit/install_rules.sh"

# ---------------------------------------------------------------------------
# 9. systemd units. edr-agent starts now; responder stays disabled + DRY-RUN.
# ---------------------------------------------------------------------------
for unit in edr-agent.service edr-responder.service edr-benign@.service; do
    if [ ! -f "$INSTALL_DIR/lab/systemd/$unit" ]; then
        echo "error: missing systemd unit in bundle: lab/systemd/$unit" >&2
        exit 1
    fi
    install -m 0644 -o root -g root "$INSTALL_DIR/lab/systemd/$unit" "/etc/systemd/system/$unit"
done
chmod +x "$INSTALL_DIR/lab/benign_run_as.sh" "$INSTALL_DIR/lab/benign_ctl.sh" 2>/dev/null || true
systemctl daemon-reload
systemctl enable edr-agent.service
systemctl restart edr-agent.service
systemctl disable edr-responder.service >/dev/null 2>&1 || true
systemctl stop edr-responder.service >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
# 10. Status summary.
# ---------------------------------------------------------------------------
echo
echo "=== mini-edr victim provisioning summary ==="
echo "hostname:    $(hostname)"
echo "install dir: $INSTALL_DIR"
echo "agent.env:   $ENV_FILE mode=$(stat -c '%a %U:%G' "$ENV_FILE")"
echo "backend url: $BACKEND_URL"
echo "api key:     set (${#API_KEY} hex chars; not printed)"
echo "edruser:     $(id -un edruser) groups=$(id -nG edruser)"
echo "opsuser:     $(id -un opsuser) groups=$(id -nG opsuser)"
echo "agent venv:  $("$VENV_DIR/bin/python" -c 'import agent.run_sensors, agent.responder, agent.heartbeat; print("imports OK")')"
echo "auditd:      active=$(systemctl is-active auditd || true) enabled=$(systemctl is-enabled auditd || true)"
echo "audit rules: $(auditctl -l 2>/dev/null | wc -l) loaded (exec 99-edr + files 98-edr-files)"
echo "edr-agent:   active=$(systemctl is-active edr-agent.service || true) enabled=$(systemctl is-enabled edr-agent.service || true)"
echo "edr-responder: active=$(systemctl is-active edr-responder.service || true) enabled=$(systemctl is-enabled edr-responder.service || true) (DRY-RUN default)"
echo "config:      $INSTALL_DIR/config.yaml"
echo "benign log:  $INSTALL_DIR/data/benign_runs.jsonl"
echo
echo "next steps:"
echo "  - from the host verify: lab/healthcheck.sh"
echo "  - start benign profiles: sudo $INSTALL_DIR/lab/benign_ctl.sh start"
echo "  - status:                sudo $INSTALL_DIR/lab/benign_ctl.sh status"
