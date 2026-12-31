#!/usr/bin/env bash
# L1.2: build dist/edr-agent-bundle.tar.gz for the victim VM.
# Contents: agent/ package, config template (config.yaml), detection rules,
# audit rule scripts + syscall rules, requirements-agent.txt, lab scripts/units,
# and SHA256SUMS. Also writes dist/edr-agent-bundle.tar.gz.sha256 for transport.
# Safe to run on the host without root; writes only under dist/ and /tmp.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
OUT="$DIST_DIR/edr-agent-bundle.tar.gz"
SIDECAR="$OUT.sha256"
STAGE="$(mktemp -d /tmp/edr-agent-bundle.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT

echo "mini-edr agent bundle build:"
echo "  1. stage agent/, attacks/, rules/, scripts/audit/, scripts/benign_activity.py,"
echo "     lab/ (systemd units + scripts), config template, requirements-agent.txt in $STAGE"
echo "  2. write SHA256SUMS inside the bundle"
echo "  3. create $OUT and $SIDECAR"
echo "Nothing outside dist/ and /tmp is changed."

for required in \
    "$REPO_ROOT/requirements-agent.txt" \
    "$REPO_ROOT/lab/config.victim.yaml" \
    "$REPO_ROOT/scripts/benign_activity.py" \
    "$REPO_ROOT/scripts/audit/99-edr.rules" \
    "$REPO_ROOT/scripts/audit/98-edr-files.rules" \
    "$REPO_ROOT/agent/run_sensors.py"; do
    if [ ! -e "$required" ]; then
        echo "error: required bundle input missing: $required" >&2
        exit 1
    fi
done

mkdir -p "$STAGE" "$DIST_DIR"

# Copy directory trees without Python caches so the bundle is clean.
copy_tree() {
    local rel="$1"
    if [ ! -d "$REPO_ROOT/$rel" ]; then
        echo "error: directory missing: $REPO_ROOT/$rel" >&2
        exit 1
    fi
    mkdir -p "$STAGE/$rel"
    tar -C "$REPO_ROOT" --exclude='__pycache__' --exclude='*.pyc' -cf - "$rel" \
        | tar -C "$STAGE" -xf -
}

copy_tree agent
# attacks/ is stdlib-only, so the victim VM can run the safe lab attack simulations
# (`python3 -m attacks.run --scenario A0x`) without extra packages.
copy_tree attacks
copy_tree rules
copy_tree scripts/audit
copy_tree lab

cp "$REPO_ROOT/scripts/benign_activity.py" "$STAGE/scripts/benign_activity.py"
if [ -f "$REPO_ROOT/scripts/__init__.py" ]; then
    cp "$REPO_ROOT/scripts/__init__.py" "$STAGE/scripts/__init__.py"
fi
cp "$REPO_ROOT/lab/config.victim.yaml" "$STAGE/config.yaml"
cp "$REPO_ROOT/requirements-agent.txt" "$STAGE/requirements-agent.txt"

# Per-file checksums verified by provision_victim.sh after unpacking.
(
    cd "$STAGE"
    find . -type f ! -name 'SHA256SUMS' -print0 \
        | LC_ALL=C sort -z \
        | xargs -0 sha256sum > SHA256SUMS
)

tar -czf "$OUT" -C "$STAGE" .
(
    cd "$DIST_DIR"
    sha256sum "$(basename "$OUT")" > "$(basename "$SIDECAR")"
)

echo
echo "wrote $OUT"
echo "wrote $SIDECAR"
cat "$SIDECAR"
echo "bundle size: $(du -h "$OUT" | awk '{print $1}')"
echo "contents (top level):"
tar -tzf "$OUT" | sed 's|^\./||' | awk -F/ 'NF {print $1}' | sort -u
