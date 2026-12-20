#!/usr/bin/env bash
set -euo pipefail

# Stage 1: Automated, host-agnostic, ZERO-signing-key security-preview repack & verification.
# Polls BOTH GrapheneOS tegu-stable-security-preview AND tegu-stable, verifies upstream
# signatures and SDK level, builds MrUpdaterUrlOverlay, verifies overlay resources against
# the target Updater APK, repacks system_ext (ext4 or EROFS), and runs all pre-sign gates.

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUNTIME="${CONTAINER_RUNTIME:-$(command -v podman || command -v docker)}"
IMAGE="${CONTAINER_IMAGE:-localhost/mr-android-repack:v1}"

WORK_ROOT="${WORK_ROOT:-$REPO_DIR/work}"
LEDGER="${LEDGER:-$WORK_ROOT/ledger.json}"
MRPHONE_APK="${MRPHONE_APK:?Set MRPHONE_APK=/path/to/MrPhone.apk}"
EXPECTED_MRPHONE_CERT="${EXPECTED_MRPHONE_CERT:?Set EXPECTED_MRPHONE_CERT=<64-hex-sha256-of-apk-signer>}"
OTA_URL="${OTA_URL:?Set OTA_URL=https://ota.example.com/<32-byte-random-path>/}"
OTA_HOST="${OTA_HOST:-}"
OTA_PIN_1="${OTA_PIN_1:-}"
OTA_PIN_2="${OTA_PIN_2:-}"
OTA_PIN_EXPIRATION="${OTA_PIN_EXPIRATION:-}"
EXPECTED_SDK_LEVEL="${EXPECTED_SDK_LEVEL:-37}"
INCLUDE_SINGLEREG_XML="${INCLUDE_SINGLEREG_XML:-0}"
FORCE_TAG="${FORCE_TAG:-}"
SKIP_SMS_ROLE_CHECK="${SKIP_SMS_ROLE_CHECK:-0}"
SKIP_RCS_PERM_CHECK="${SKIP_RCS_PERM_CHECK:-0}"
SKIP_UPSTREAM_PIN_VERIFY="${SKIP_UPSTREAM_PIN_VERIFY:-0}"

mkdir -p "$WORK_ROOT"
if [[ ! -f "$LEDGER" && -f "$REPO_DIR/ledger.example.json" ]]; then
  cp "$REPO_DIR/ledger.example.json" "$LEDGER"
fi

exec 9>"$WORK_ROOT/.lock"
flock 9

echo "=== 1. Dual-channel upstream check (tegu-stable-security-preview + tegu-stable) ==="
PREVIEW_LINE=$(curl -fsSL https://releases.grapheneos.org/tegu-stable-security-preview)
STABLE_LINE=$(curl -fsSL https://releases.grapheneos.org/tegu-stable)
echo "  preview: $PREVIEW_LINE"
echo "  stable : $STABLE_LINE"

read -r P_TAG P_TS P_DEV P_CHAN <<< "$PREVIEW_LINE"
read -r S_TAG S_TS S_DEV S_CHAN <<< "$STABLE_LINE"

[[ "$P_TS" =~ ^[0-9]+$ ]] || { echo "Invalid preview timestamp '$P_TS'" >&2; exit 2; }
[[ "$S_TS" =~ ^[0-9]+$ ]] || { echo "Invalid stable timestamp '$S_TS'" >&2; exit 2; }

if [[ -n "$FORCE_TAG" ]]; then
  TAG="$FORCE_TAG"
  if [[ "$TAG" == "$P_TAG" ]]; then
    TS="$P_TS"; CHAN_LINE="$PREVIEW_LINE"
  elif [[ "$TAG" == "$S_TAG" ]]; then
    TS="$S_TS"; CHAN_LINE="$STABLE_LINE"
  else
    echo "FORCE_TAG=$FORCE_TAG does not match preview ($P_TAG) or stable ($S_TAG)" >&2
    exit 2
  fi
elif (( P_TS >= S_TS )); then
  TAG="$P_TAG"; TS="$P_TS"; CHAN_LINE="$PREVIEW_LINE"
else
  TAG="$S_TAG"; TS="$S_TS"; CHAN_LINE="$STABLE_LINE"
fi

[[ "$TAG" =~ ^[0-9]{10}$ ]] || { echo "Invalid upstream TAG '$TAG' (expected 10 digits YYYYMMDDNN)" >&2; exit 2; }
[[ "$TS" =~ ^[0-9]+$ ]] || { echo "Invalid upstream timestamp '$TS'" >&2; exit 2; }

LAST_TAG=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("last_upstream_tag",""))' "$LEDGER" 2>/dev/null || echo "")
if [[ -z "$FORCE_TAG" && "$TAG" == "$LAST_TAG" ]]; then
  echo "Already published at upstream tag $TAG (ts=$TS). Exiting."
  exit 0
fi

STAGE_DIR="$WORK_ROOT/$TAG"
mkdir -p "$STAGE_DIR"

if [[ -z "$FORCE_TAG" && -f "$STAGE_DIR/.stage1-ok" ]]; then
  echo "Tag $TAG is already staged and awaiting signing ($STAGE_DIR/.stage1-ok). Exiting."
  exit 0
fi
rm -f "$STAGE_DIR/.stage1-ok"

OTA_ZIP="$STAGE_DIR/tegu-ota_update-${TAG}.zip"
if [[ ! -f "$OTA_ZIP" ]]; then
  echo "=== 2. Downloading official GrapheneOS OTA: tegu-ota_update-${TAG}.zip ==="
  curl -fL --retry 3 -o "${OTA_ZIP}.part" "https://releases.grapheneos.org/tegu-ota_update-${TAG}.zip"
  mv "${OTA_ZIP}.part" "$OTA_ZIP"
fi

echo "$CHAN_LINE" > "$STAGE_DIR/upstream-channel.txt"
cp "$MRPHONE_APK" "$STAGE_DIR/MrPhone.apk"

echo "=== 3. Running containerized Stage 1 verify -> unpack -> inject -> repack -> gates ==="
"$RUNTIME" run --rm \
  -v "$REPO_DIR:/repo:ro,z" \
  -v "$STAGE_DIR:/stage:Z" \
  -e TAG="$TAG" \
  -e TS="$TS" \
  -e EXPECTED_SDK_LEVEL="$EXPECTED_SDK_LEVEL" \
  -e OTA_URL="$OTA_URL" \
  -e OTA_HOST="$OTA_HOST" \
  -e OTA_PIN_1="$OTA_PIN_1" \
  -e OTA_PIN_2="$OTA_PIN_2" \
  -e OTA_PIN_EXPIRATION="$OTA_PIN_EXPIRATION" \
  -e EXPECTED_MRPHONE_CERT="$EXPECTED_MRPHONE_CERT" \
  -e INCLUDE_SINGLEREG_XML="$INCLUDE_SINGLEREG_XML" \
  -e SKIP_SMS_ROLE_CHECK="$SKIP_SMS_ROLE_CHECK" \
  -e SKIP_RCS_PERM_CHECK="$SKIP_RCS_PERM_CHECK" \
  -e SKIP_UPSTREAM_PIN_VERIFY="$SKIP_UPSTREAM_PIN_VERIFY" \
  "$IMAGE" -c '
set -euo pipefail
OTA="/stage/tegu-ota_update-${TAG}.zip"

echo "--- Gate 1: Upstream cryptographic verification (avbroot ota verify) ---"
VERIFY_ARGS=(--input "$OTA")
if [[ "$SKIP_UPSTREAM_PIN_VERIFY" != "1" && -f /repo/pinned/grapheneos-tegu-avb.avbpubkey && -f /repo/pinned/grapheneos-ota.crt ]]; then
  EXPECTED_AVB_HASH=$(tr -d "[:space:]" < /repo/pinned/grapheneos-tegu-avb.sha256)
  ACTUAL_AVB_HASH=$(sha256sum /repo/pinned/grapheneos-tegu-avb.avbpubkey | awk "{print \$1}")
  if [[ "$ACTUAL_AVB_HASH" != "$EXPECTED_AVB_HASH" ]]; then
    echo "FAIL: pinned grapheneos-tegu-avb.avbpubkey hash mismatch!" >&2
    exit 1
  fi
  VERIFY_ARGS+=(--public-key-avb /repo/pinned/grapheneos-tegu-avb.avbpubkey --cert-ota /repo/pinned/grapheneos-ota.crt)
fi
avbroot ota verify "${VERIFY_ARGS[@]}"

echo "--- Verify metadata post-timestamp, post-build-incremental, and SDK level ==="
python3 - "$OTA" "$TAG" "$TS" "$EXPECTED_SDK_LEVEL" /stage/upstream-channel.txt <<PY
import sys, zipfile
ota, tag, ts, expected_sdk, chan_path = sys.argv[1:6]
with zipfile.ZipFile(ota, "r") as zf:
    meta = dict(line.split("=", 1) for line in zf.read("META-INF/com/android/metadata").decode().splitlines() if "=" in line)
inc = meta.get("post-build-incremental")
pts = meta.get("post-timestamp")
sdk = meta.get("post-sdk-level", "")
pbuild = meta.get("post-build", "")
pspl = meta.get("post-security-patch-level", "")
assert inc == tag, f"incremental mismatch: {inc} != {tag}"
assert pts == ts, f"timestamp mismatch: {pts} != {ts}"
assert sdk == expected_sdk, f"SDK level guard tripped: post-sdk-level={sdk} != EXPECTED_SDK_LEVEL={expected_sdk}"
with open(chan_path, "a", encoding="utf-8") as cf:
    cf.write(f"post-sdk-level={sdk}\npost-build={pbuild}\npost-security-patch-level={pspl}\n")
print(f"OK: OTA metadata verified ({tag}, ts={ts}, sdk={sdk}, spl={pspl})")
PY

echo "--- Extract system and system_ext ---"
mkdir -p /stage/extracted
avbroot ota extract -i "$OTA" -p system_ext -p system -d /stage/extracted
avbroot avb unpack -i /stage/extracted/system_ext.img --output-info /stage/system_ext.avb.toml --output-raw /stage/system_ext.raw.img
avbroot avb unpack -i /stage/extracted/system.img --output-info /stage/system.avb.toml --output-raw /stage/system.raw.img

echo "--- Auto-detect filesystem type (ext4 or EROFS) ---"
detect_fs() {
  python3 - "$1" <<PY
import sys
with open(sys.argv[1], "rb") as f:
    f.seek(1024)
    erofs_magic = f.read(4)
    f.seek(1024 + 56)
    ext_magic = f.read(2)
if erofs_magic == b"\xe2\xe1\xf5\xe0":
    print("erofs")
elif ext_magic == b"\x53\xef":
    print("ext4")
else:
    raise SystemExit(f"Unsupported filesystem magic in {sys.argv[1]}")
PY
}
SYS_FS=$(detect_fs /stage/system.raw.img)
SYSEXT_FS=$(detect_fs /stage/system_ext.raw.img)
echo "Detected filesystems: system=$SYS_FS, system_ext=$SYSEXT_FS"

extract_fs_file() {
  local fs="$1" img="$2" inner="$3" out="$4"
  if [[ "$fs" == "erofs" ]]; then
    erofs-pax-repack extract-file "$img" "$inner" "$out"
  else
    ext4-manifest extract-file "$img" "$inner" "$out"
  fi
}

dump_fs_manifest() {
  local fs="$1" img="$2" out="$3"
  if [[ "$fs" == "erofs" ]]; then
    erofs-pax-repack manifest "$img" "$out"
  else
    ext4-manifest manifest "$img" "$out"
  fi
}

echo "--- Extract official file_contexts, framework-res.apk, and optional OverlayConfig ---"
extract_fs_file "$SYS_FS" /stage/system.raw.img /system/etc/selinux/plat_file_contexts /stage/plat_file_contexts
extract_fs_file "$SYS_FS" /stage/system.raw.img /system/framework/framework-res.apk /stage/framework-res.apk
extract_fs_file "$SYSEXT_FS" /stage/system_ext.raw.img /etc/selinux/system_ext_file_contexts /stage/system_ext_file_contexts

HAS_OVERLAY_CONFIG=0
if extract_fs_file "$SYSEXT_FS" /stage/system_ext.raw.img /overlay/config/config.xml /stage/orig-overlay-config.xml 2>/dev/null; then
  HAS_OVERLAY_CONFIG=1
  echo "Detected existing /system_ext/overlay/config/config.xml -> will append overlay entry (isStatic=false)"
else
  echo "No /system_ext/overlay/config/config.xml -> will build static RRO (isStatic=true) and NOT create config.xml"
fi

echo "--- Gate 2: APK cert (required), privapp parity vs framework-res.apk, and SMS-role components ---"
APK_GATE_ARGS=(
  --apk /stage/MrPhone.apk
  --framework-res /stage/framework-res.apk
  --privapp-xml /repo/overlay/privapp_whitelist_mrphone.xml
  --package org.moqui.phone
  --expected-cert-sha256 "$EXPECTED_MRPHONE_CERT"
)
[[ "$SKIP_SMS_ROLE_CHECK" == "1" ]] && APK_GATE_ARGS+=(--skip-sms-role-check)
[[ "$SKIP_RCS_PERM_CHECK" == "1" ]] && APK_GATE_ARGS+=(--skip-rcs-perm-check)
python3 /repo/tools/erofs-pax-repack/repack_and_verify.py verify-apk-gates "${APK_GATE_ARGS[@]}"

echo "--- Build MrUpdaterUrlOverlay.apk (uncompressed 4-byte-aligned resources.arsc) ---"
IS_STATIC="true"
[[ "$HAS_OVERLAY_CONFIG" == "1" ]] && IS_STATIC="false"
RRO_ARGS=(
  --framework-res /stage/framework-res.apk
  --ota-url "$OTA_URL"
  --static "$IS_STATIC"
  --output /stage/MrUpdaterUrlOverlay.apk
)
if [[ -n "$OTA_PIN_1" || -n "$OTA_PIN_2" ]]; then
  if [[ -z "$OTA_PIN_1" || -z "$OTA_PIN_2" || -z "$OTA_PIN_EXPIRATION" ]]; then
    echo "FAIL: TLS pinning requires non-empty OTA_PIN_1, OTA_PIN_2, and OTA_PIN_EXPIRATION" >&2
    exit 2
  fi
  RRO_ARGS+=(--ota-host "$OTA_HOST" --pin-sha256 "$OTA_PIN_1" --pin-sha256 "$OTA_PIN_2" --pin-expiration "$OTA_PIN_EXPIRATION")
fi
bash /repo/overlay/updater-rro/build-rro.sh "${RRO_ARGS[@]}"

echo "--- Gate 2b: Verify Updater RRO resources against target app.seamlessupdate.client APK ---"
UPDATER_APK=""
find_updater_in_img() {
  local fs="$1" img="$2"
  local mpath="/stage/scan_updater.manifest.json"
  dump_fs_manifest "$fs" "$img" "$mpath"
  local candidates
  candidates=$(python3 - "$mpath" <<PY
import json, sys
entries = json.load(open(sys.argv[1]))["entries"]
apks = [e["path"] for e in entries if e["type"] == "reg" and e["path"].endswith(".apk") and ("/app/" in e["path"] or "/priv-app/" in e["path"])]
# Prioritize paths with Updater or seamlessupdate in the name
apks.sort(key=lambda p: (0 if ("updater" in p.lower() or "seamlessupdate" in p.lower()) else 1, p))
for p in apks:
    print(p)
PY
)
  for p in $candidates; do
    if extract_fs_file "$fs" "$img" "$p" /stage/cand.apk 2>/dev/null; then
      local badging
      badging=$(aapt2 dump badging /stage/cand.apk 2>/dev/null || true)
      if grep -Fq "app.seamlessupdate.client" <<< "$badging" && grep -q "^package: name=" <<< "$badging"; then
        mv /stage/cand.apk /stage/Updater.apk
        rm -f "$mpath"
        echo "$p"
        return 0
      fi
    fi
  done
  rm -f /stage/cand.apk "$mpath"
  return 1
}

UPDATER_PATH=""
if UPDATER_PATH=$(find_updater_in_img "$SYS_FS" /stage/system.raw.img); then
  echo "Found target Updater APK in system:$UPDATER_PATH"
elif UPDATER_PATH=$(find_updater_in_img "$SYSEXT_FS" /stage/system_ext.raw.img); then
  echo "Found target Updater APK in system_ext:$UPDATER_PATH"
else
  avbroot ota extract -i "$OTA" -p product -d /stage/extracted
  avbroot avb unpack -i /stage/extracted/product.img --output-info /stage/product.avb.toml --output-raw /stage/product.raw.img
  PROD_FS=$(detect_fs /stage/product.raw.img)
  if UPDATER_PATH=$(find_updater_in_img "$PROD_FS" /stage/product.raw.img); then
    echo "Found target Updater APK in product:$UPDATER_PATH"
  else
    echo "FAIL: could not locate app.seamlessupdate.client APK in system, system_ext, or product" >&2
    exit 1
  fi
  rm -f /stage/product.raw.img /stage/extracted/product.img /stage/product.avb.toml
fi

python3 /repo/tools/erofs-pax-repack/repack_and_verify.py verify-updater-rro \
  --overlay-apk /stage/MrUpdaterUrlOverlay.apk \
  --target-apk /stage/Updater.apk \
  --target-package app.seamlessupdate.client

echo "--- Export original system_ext manifest & inject overlay ($SYSEXT_FS) ---"
dump_fs_manifest "$SYSEXT_FS" /stage/system_ext.raw.img /stage/orig.manifest.json

COMMON_INJECT_ARGS=(
  --orig-manifest /stage/orig.manifest.json
  --file-contexts /stage/plat_file_contexts /stage/system_ext_file_contexts
  --inject "priv-app/MrPhone/MrPhone.apk=/stage/MrPhone.apk"
  --inject "etc/permissions/privapp_whitelist_mrphone.xml=/repo/overlay/privapp_whitelist_mrphone.xml"
  --inject "overlay/MrUpdaterUrlOverlay/MrUpdaterUrlOverlay.apk=/stage/MrUpdaterUrlOverlay.apk"
  --plan-json /stage/inject-plan.json
)
if [[ "$INCLUDE_SINGLEREG_XML" == "1" ]]; then
  COMMON_INJECT_ARGS+=(--inject "etc/permissions/android.hardware.telephony.ims.singlereg.xml=/repo/overlay/android.hardware.telephony.ims.singlereg.xml")
fi
if [[ "$HAS_OVERLAY_CONFIG" == "1" ]]; then
  COMMON_INJECT_ARGS+=(--overlay-config-pkg org.moqui.updater.overlay --existing-overlay-config /stage/orig-overlay-config.xml)
fi

if [[ "$SYSEXT_FS" == "erofs" ]]; then
  erofs-pax-repack to-pax /stage/system_ext.raw.img /stage/orig.pax.tar
  python3 /repo/tools/erofs-pax-repack/repack_and_verify.py inject-pax \
    --in-tar /stage/orig.pax.tar --out-tar /stage/new.pax.tar "${COMMON_INJECT_ARGS[@]}"
  read -r ORIG_TS ORIG_UUID ORIG_BLKSZ ORIG_PCLUSTER <<< "$(python3 - /stage/orig.manifest.json <<PY
import json, sys
sb = json.load(open(sys.argv[1]))["superblock"]
pc = max(sb["blksz"], sb.get("max_pcluster", 0))
print(sb["build_time"], sb["uuid"], sb["blksz"], pc)
PY
)"
  mkfs.erofs --tar=f \
    -zlz4hc \
    -b "$ORIG_BLKSZ" \
    -C "$ORIG_PCLUSTER" \
    -T "$ORIG_TS" --mkfs-time \
    -U "$ORIG_UUID" \
    /stage/system_ext.raw.new.img /stage/new.pax.tar
else
  python3 /repo/tools/erofs-pax-repack/repack_and_verify.py inject-ext4 \
    --in-img /stage/system_ext.raw.img --out-img /stage/system_ext.raw.new.img "${COMMON_INJECT_ARGS[@]}"
fi

echo "--- Gate 3 & 4: Full tree-diff (metadata/xattrs/hardlinks/mtime/sha256) + feature_incompat ---"
dump_fs_manifest "$SYSEXT_FS" /stage/system_ext.raw.new.img /stage/new.manifest.json
python3 /repo/tools/erofs-pax-repack/repack_and_verify.py verify-tree-diff \
  --orig-manifest /stage/orig.manifest.json \
  --new-manifest /stage/new.manifest.json \
  --plan-json /stage/inject-plan.json

echo "--- Pack unsigned system_ext AVB hashtree + FEC footer (no signing key needed) ---"
avbroot avb pack \
  --input-info /stage/system_ext.avb.toml \
  --input-raw /stage/system_ext.raw.new.img \
  --output /stage/system_ext.modified.img \
  --recompute-size

echo "--- Gate 5: super dynamic partition group headroom ---"
python3 /repo/tools/erofs-pax-repack/repack_and_verify.py verify-super-headroom \
  --ota-zip "$OTA" \
  --partition system_ext \
  --replaced-img /stage/system_ext.modified.img

rm -f /stage/orig.pax.tar /stage/new.pax.tar /stage/system.raw.img /stage/extracted/system.img /stage/Updater.apk
echo "STAGE 1 PASSED ALL GATES for $TAG!"
'

date -u +%Y-%m-%dT%H:%M:%SZ > "$STAGE_DIR/.stage1-ok"
echo ""
echo "Stage 1 green for GrapheneOS $TAG. Run: ./scripts/sign-and-ship.sh $TAG"
