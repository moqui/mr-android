#!/usr/bin/env bash
set -euo pipefail

# Stage 2: Sign repacked OTA + post-sign avbroot verify + atomic HTTPS OTA directory publish.
#
# Supports:
#   SIGN_MODE=pkcs11  (Mode A — PKCS#11 hardware token via avbroot --signing-helper; keys never enter RAM)
#   SIGN_MODE=age     (Mode B — base64 age-encrypted bundle from KEY_BUNDLE_FILE or KEY_BUNDLE_CMD -> RAM dir)
#   SIGN_MODE=files   (Local key files for ephemeral dry-run verification)

TAG="${1:?Usage: sign-and-ship.sh <UPSTREAM_TAG>}"
[[ "$TAG" =~ ^[0-9]{10}$ ]] || { echo "Invalid TAG '$TAG' (expected 10 digits YYYYMMDDNN)" >&2; exit 2; }
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUNTIME="${CONTAINER_RUNTIME:-$(command -v podman || command -v docker)}"
IMAGE="${CONTAINER_IMAGE:-localhost/mr-android-repack:v1}"

WORK_ROOT="${WORK_ROOT:-$REPO_DIR/work}"
STAGE_DIR="$WORK_ROOT/$TAG"
OUT_DIR="${OUT_DIR:-$STAGE_DIR/out}"
SIGN_MODE="${SIGN_MODE:-files}"
CADDY_OTA_DIR="${CADDY_OTA_DIR:-}"
LEDGER="${LEDGER:-$WORK_ROOT/ledger.json}"
KEEP_RELEASES="${KEEP_RELEASES:-2}"

# Support unattended passphrase files (chmod 0600) for both SIGN_MODE=files and SIGN_MODE=age.
if [[ -z "${AVB_PASS:-}" && -n "${AVB_PASS_FILE:-}" ]]; then
  [[ -f "$AVB_PASS_FILE" ]] || { echo "Missing AVB_PASS_FILE: $AVB_PASS_FILE" >&2; exit 2; }
  IFS= read -r AVB_PASS < "$AVB_PASS_FILE"
  export AVB_PASS
fi
if [[ -z "${OTA_PASS:-}" && -n "${OTA_PASS_FILE:-}" ]]; then
  [[ -f "$OTA_PASS_FILE" ]] || { echo "Missing OTA_PASS_FILE: $OTA_PASS_FILE" >&2; exit 2; }
  IFS= read -r OTA_PASS < "$OTA_PASS_FILE"
  export OTA_PASS
fi

mkdir -p "$WORK_ROOT"
if [[ ! -f "$LEDGER" && -f "$REPO_DIR/ledger.example.json" ]]; then
  cp "$REPO_DIR/ledger.example.json" "$LEDGER"
fi

exec 9>"$WORK_ROOT/.lock"
flock 9

[[ -f "$STAGE_DIR/tegu-ota_update-${TAG}.zip" ]] || { echo "Run stage1-repack.sh first (missing $STAGE_DIR/tegu-ota_update-${TAG}.zip)" >&2; exit 2; }
[[ -f "$STAGE_DIR/system_ext.modified.img" ]] || { echo "Run stage1-repack.sh first (missing system_ext.modified.img)" >&2; exit 2; }

mkdir -p "$OUT_DIR"
PATCHED_ZIP="$OUT_DIR/tegu-ota_update-${TAG}.zip"

case "$SIGN_MODE" in
  pkcs11)
    echo "=== Mode A: Direct PKCS#11 hardware signing via avbroot --signing-helper ==="
    KEYS_PUB_DIR="${KEYS_PUB_DIR:-$REPO_DIR/pinned}"
    AVB_PUB_NAME="${AVB_PUB_NAME:-avb_pub.pem}"
    OTA_PUB_NAME="${OTA_PUB_NAME:-ota_pub.pem}"
    OTA_CRT_NAME="${OTA_CRT_NAME:-ota.crt}"
    AVB_PKMD_NAME="${AVB_PKMD_NAME:-avb_pkmd.bin}"

    for f in "$AVB_PUB_NAME" "$OTA_PUB_NAME" "$OTA_CRT_NAME" "$AVB_PKMD_NAME"; do
      [[ -f "$KEYS_PUB_DIR/$f" ]] || { echo "Missing public key file: $KEYS_PUB_DIR/$f" >&2; exit 2; }
    done

    RUN_ARGS=(
      --rm
      --security-opt label=disable
      -v "$REPO_DIR:/repo:ro,z"
      -v "$KEYS_PUB_DIR:/pubkeys:ro,Z"
      -v "$STAGE_DIR:/stage:Z"
      -v "$OUT_DIR:/out:Z"
      -e YK_AVB_PUBKEY="/pubkeys/$AVB_PUB_NAME"
      -e YK_OTA_PUBKEY="/pubkeys/$OTA_PUB_NAME"
      -e YK_AVB_SLOT="${YK_AVB_SLOT:-02}"
      -e YK_OTA_SLOT="${YK_OTA_SLOT:-03}"
    )
    # Pass YK_PIV_PIN by env-var name only so the PIN never appears in host process arguments.
    [[ -n "${YK_PIV_PIN:-}" ]] && RUN_ARGS+=(-e YK_PIV_PIN)
    [[ -t 0 && -t 1 ]] && RUN_ARGS+=(-it)
    [[ -d /run/pcscd ]] && RUN_ARGS+=(-v /run/pcscd:/run/pcscd)
    [[ -n "${YKCS11_MODULE:-}" ]] && RUN_ARGS+=(-e YKCS11_MODULE="$YKCS11_MODULE")
    if [[ -n "${SOFTHSM2_DIR:-}" ]]; then
      RUN_ARGS+=(-v "$SOFTHSM2_DIR:/softhsm2:Z" -e SOFTHSM2_CONF="/softhsm2/softhsm2.conf")
    fi

    "$RUNTIME" run "${RUN_ARGS[@]}" \
      "$IMAGE" -c "
        set -euo pipefail
        avbroot ota patch \
          --input /stage/tegu-ota_update-${TAG}.zip \
          --output /out/tegu-ota_update-${TAG}.zip \
          --rootless \
          --replace system_ext /stage/system_ext.modified.img \
          --key-avb /pubkeys/${AVB_PUB_NAME} \
          --key-ota /pubkeys/${OTA_PUB_NAME} \
          --cert-ota /pubkeys/${OTA_CRT_NAME} \
          --signing-helper /repo/tools/yubikey-signing-helper.sh
        avbroot ota verify \
          --input /out/tegu-ota_update-${TAG}.zip \
          --public-key-avb /pubkeys/${AVB_PKMD_NAME} \
          --cert-ota /pubkeys/${OTA_CRT_NAME}
      "
    ;;

  age)
    echo "=== Mode B: age-encrypted key bundle (RAM-only, passphrase or optional identity file) ==="
    RAM_DIR="${RAM_KEY_DIR:-/dev/shm/tegu-sign-$$}"
    mkdir -p "$RAM_DIR"
    chmod 0700 "$RAM_DIR"
    trap 'shred -u "$RAM_DIR"/* 2>/dev/null || true; rm -rf "$RAM_DIR"' EXIT

    if [[ -n "${KEY_BUNDLE_FILE:-}" ]]; then
      BUNDLE_B64=$(tr -d '[:space:]' < "$KEY_BUNDLE_FILE")
    elif [[ -n "${KEY_BUNDLE_CMD:-}" ]]; then
      BUNDLE_B64=$(bash -c "$KEY_BUNDLE_CMD" | tr -d '[:space:]')
    else
      echo "Set KEY_BUNDLE_FILE or KEY_BUNDLE_CMD for SIGN_MODE=age" >&2
      exit 2
    fi

    AGE_ID="${AGE_IDENTITY:-${AGE_YUBIKEY_IDENTITY:-}}"
    AGE_DEC_ARGS=(-d)
    [[ -n "$AGE_ID" ]] && AGE_DEC_ARGS+=(-i "$AGE_ID")

    printf '%s' "$BUNDLE_B64" \
      | base64 -d \
      | age "${AGE_DEC_ARGS[@]}" \
      | tar -xz -C "$RAM_DIR"

    AGE_RUN_ARGS=(
      --rm
      -v "$STAGE_DIR:/stage:Z"
      -v "$OUT_DIR:/out:Z"
      -v "$RAM_DIR:/keys:ro,Z"
    )
    PASS_FLAGS=()
    if [[ -n "${AVB_PASS:-}" && -n "${OTA_PASS:-}" ]]; then
      AGE_RUN_ARGS+=(-e AVB_PASS -e OTA_PASS)
      PASS_FLAGS=(--pass-avb-env-var AVB_PASS --pass-ota-env-var OTA_PASS)
    else
      [[ -t 0 && -t 1 ]] && AGE_RUN_ARGS+=(-it)
    fi
    "$RUNTIME" run "${AGE_RUN_ARGS[@]}" \
      "$IMAGE" -c "
        set -euo pipefail
        avbroot ota patch \
          --input /stage/tegu-ota_update-${TAG}.zip \
          --output /out/tegu-ota_update-${TAG}.zip \
          --rootless \
          --replace system_ext /stage/system_ext.modified.img \
          --key-avb /keys/avb.key \
          --key-ota /keys/ota.key \
          --cert-ota /keys/ota.crt \
          ${PASS_FLAGS[*]}
        avbroot ota verify \
          --input /out/tegu-ota_update-${TAG}.zip \
          --public-key-avb /keys/avb_pkmd.bin \
          --cert-ota /keys/ota.crt
      "
    ;;

  files)
    echo "=== Standard key files mode (passphrase-encrypted avb.key + ota.key; no hardware token needed) ==="
    KEY_DIR="${KEY_DIR:?Set KEY_DIR=/path/to/keys}"
    FILES_RUN_ARGS=(
      --rm
      -v "$STAGE_DIR:/stage:Z"
      -v "$OUT_DIR:/out:Z"
      -v "$KEY_DIR:/keys:ro,Z"
    )
    PASS_FLAGS=()
    if [[ -n "${AVB_PASS:-}" && -n "${OTA_PASS:-}" ]]; then
      FILES_RUN_ARGS+=(-e AVB_PASS -e OTA_PASS)
      PASS_FLAGS=(--pass-avb-env-var AVB_PASS --pass-ota-env-var OTA_PASS)
    else
      [[ -t 0 && -t 1 ]] && FILES_RUN_ARGS+=(-it)
    fi
    "$RUNTIME" run "${FILES_RUN_ARGS[@]}" \
      "$IMAGE" -c "
        set -euo pipefail
        avbroot ota patch \
          --input /stage/tegu-ota_update-${TAG}.zip \
          --output /out/tegu-ota_update-${TAG}.zip \
          --rootless \
          --replace system_ext /stage/system_ext.modified.img \
          --key-avb /keys/avb.key \
          --key-ota /keys/ota.key \
          --cert-ota /keys/ota.crt \
          ${PASS_FLAGS[*]}
        avbroot ota verify \
          --input /out/tegu-ota_update-${TAG}.zip \
          --public-key-avb /keys/avb_pkmd.bin \
          --cert-ota /keys/ota.crt
      "
    ;;

  *)
    echo "Unknown SIGN_MODE=$SIGN_MODE (expected pkcs11, age, or files)" >&2
    exit 2
    ;;
esac

echo "=== Post-sign metadata & monotonic timestamp check ==="
read -r U_TAG U_TS U_DEV U_CHAN < "$STAGE_DIR/upstream-channel.txt"
python3 - "$PATCHED_ZIP" "$U_TAG" "$U_TS" "$LEDGER" <<'PY'
import json, os, sys, zipfile
patched, tag, ts, ledger_path = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
with zipfile.ZipFile(patched, "r") as zf:
    meta = dict(line.split("=", 1) for line in zf.read("META-INF/com/android/metadata").decode().splitlines() if "=" in line)
assert meta.get("post-build-incremental") == tag, f"incremental mismatch: {meta.get('post-build-incremental')}"
assert int(meta.get("post-timestamp", "0")) == ts, f"timestamp mismatch: {meta.get('post-timestamp')}"
if os.path.exists(ledger_path):
    led = json.load(open(ledger_path))
    prev_ts = int(led.get("last_post_timestamp", 0))
    assert ts >= prev_ts, f"rollback prevented: {ts} < {prev_ts}"
print(f"PASS: post-sign metadata verified ({tag}, post-timestamp={ts})")
PY

sha256sum "$PATCHED_ZIP" > "$OUT_DIR/SHA256SUMS"
echo "${U_TAG} ${U_TS} tegu stable-security-preview" > "$OUT_DIR/tegu-stable-security-preview"
# Updater checks targetChannel.equals(channel), so tegu-stable MUST end in `stable`.
echo "${U_TAG} ${U_TS} tegu stable" > "$OUT_DIR/tegu-stable"

if [[ -n "$CADDY_OTA_DIR" ]]; then
  echo "=== Publishing atomically to OTA directory: $CADDY_OTA_DIR ==="
  mkdir -p "$CADDY_OTA_DIR"
  cp "$PATCHED_ZIP" "$CADDY_OTA_DIR/.tegu-ota_update-${TAG}.zip.tmp"
  mv "$CADDY_OTA_DIR/.tegu-ota_update-${TAG}.zip.tmp" "$CADDY_OTA_DIR/tegu-ota_update-${TAG}.zip"
  cp "$OUT_DIR/tegu-stable-security-preview" "$CADDY_OTA_DIR/.tegu-stable-security-preview.tmp"
  cp "$OUT_DIR/tegu-stable" "$CADDY_OTA_DIR/.tegu-stable.tmp"
  mv "$CADDY_OTA_DIR/.tegu-stable-security-preview.tmp" "$CADDY_OTA_DIR/tegu-stable-security-preview"
  mv "$CADDY_OTA_DIR/.tegu-stable.tmp" "$CADDY_OTA_DIR/tegu-stable"

  python3 - "$LEDGER" "$U_TAG" "$U_TS" <<'PY'
import json, os, sys
p, tag, ts = sys.argv[1], sys.argv[2], int(sys.argv[3])
d = json.load(open(p)) if os.path.exists(p) else {}
d["last_upstream_tag"] = tag
d["last_post_timestamp"] = ts
with open(p, "w") as f:
    json.dump(d, f, indent=2)
    f.write("\n")
PY
  echo "Published to $CADDY_OTA_DIR and updated $LEDGER."

  if [[ "$KEEP_RELEASES" =~ ^[0-9]+$ && "$KEEP_RELEASES" -gt 0 ]]; then
    mapfile -t OLD_ZIPS < <(ls -1t "$CADDY_OTA_DIR"/tegu-ota_update-*.zip 2>/dev/null | tail -n +$((KEEP_RELEASES + 1)) || true)
    for z in "${OLD_ZIPS[@]}"; do
      if [[ "$(basename "$z")" != "tegu-ota_update-${TAG}.zip" ]]; then
        echo "Pruning old published OTA: $z"
        rm -f "$z"
      fi
    done
  fi
fi

echo "STAGE 2 COMPLETE: $PATCHED_ZIP"
