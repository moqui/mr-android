#!/usr/bin/env bash
set -euo pipefail

# Fully automatic end-to-end updater for mr-android (intended for systemd timer).
#
# Flow:
#   1. Runs stage1-repack.sh (polls GrapheneOS tegu-stable-security-preview + tegu-stable,
#      verifies upstream keys, enforces SDK 37 guard, repacks system_ext, runs all gates).
#   2. If a newly staged tag has passed Stage 1 (.stage1-ok) and is not yet published in
#      ledger.json, and AUTO_SHIP=1 (default), runs sign-and-ship.sh automatically
#      (YubiKey PIV hardware signing via SIGN_MODE=pkcs11, or RAM-only SIGN_MODE=age ->
#      avbroot ota verify -> monotonic timestamp check -> atomic publish to CADDY_OTA_DIR).
#   3. Prunes old staged work directories beyond KEEP_RELEASES (default: 2) so disk stays bounded.
#   4. Optionally POSTs a concise status JSON to NOTIFY_WEBHOOK_URL on publish.

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_ROOT="${WORK_ROOT:-$REPO_DIR/work}"
LEDGER="${LEDGER:-$WORK_ROOT/ledger.json}"
AUTO_SHIP="${AUTO_SHIP:-1}"
KEEP_RELEASES="${KEEP_RELEASES:-2}"
NOTIFY_WEBHOOK_URL="${NOTIFY_WEBHOOK_URL:-}"

mkdir -p "$WORK_ROOT"
if [[ ! -f "$LEDGER" && -f "$REPO_DIR/ledger.example.json" ]]; then
  cp "$REPO_DIR/ledger.example.json" "$LEDGER"
fi

echo "=== [auto-update] Step 1: Checking upstream & staging if needed ==="
"$REPO_DIR/scripts/stage1-repack.sh"

# Determine newest staged tag that passed all Stage 1 gates.
NEWEST_STAGED=$(find "$WORK_ROOT" -mindepth 2 -maxdepth 2 -name '.stage1-ok' -printf '%h\n' 2>/dev/null \
  | xargs -r -n1 basename \
  | grep -E '^[0-9]{10}$' \
  | sort -r \
  | head -n 1 || true)

LAST_PUBLISHED=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("last_upstream_tag",""))' "$LEDGER" 2>/dev/null || echo "")

if [[ -z "$NEWEST_STAGED" || "$NEWEST_STAGED" == "$LAST_PUBLISHED" ]]; then
  echo "=== [auto-update] Up to date (last_published=${LAST_PUBLISHED:-none}). Nothing to sign. ==="
  exit 0
fi

if [[ "$AUTO_SHIP" != "1" ]]; then
  echo "=== [auto-update] Tag $NEWEST_STAGED staged and ready (AUTO_SHIP=0; skipping automatic sign). ==="
  exit 0
fi

echo "=== [auto-update] Step 2: Signing, verifying, and publishing tag $NEWEST_STAGED ==="
"$REPO_DIR/scripts/sign-and-ship.sh" "$NEWEST_STAGED"

if [[ "$KEEP_RELEASES" =~ ^[0-9]+$ && "$KEEP_RELEASES" -gt 0 ]]; then
  mapfile -t OLD_STAGE_DIRS < <(find "$WORK_ROOT" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null \
    | grep -E '^[0-9]{10}$' \
    | sort -r \
    | tail -n +$((KEEP_RELEASES + 1)) || true)
  for d in "${OLD_STAGE_DIRS[@]}"; do
    if [[ "$d" != "$NEWEST_STAGED" ]]; then
      echo "=== [auto-update] Pruning old work directory: $WORK_ROOT/$d ==="
      rm -rf "${WORK_ROOT:?}/$d"
    fi
  done
fi

if [[ -n "$NOTIFY_WEBHOOK_URL" ]]; then
  curl -fsS -m 10 -H "Content-Type: application/json" \
    -d "{\"event\":\"mr-android-published\",\"tag\":\"${NEWEST_STAGED}\"}" \
    "$NOTIFY_WEBHOOK_URL" >/dev/null || echo "WARN: webhook notification failed" >&2
fi

echo "=== [auto-update] Published GrapheneOS $NEWEST_STAGED automatically! ==="
