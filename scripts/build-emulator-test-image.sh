#!/usr/bin/env bash
set -euo pipefail

# Builds a bootable Android 17 (default: android-37.0;default;x86_64) AVD system image with
# the exact mr-android /system_ext/ overlay (org.moqui.phone priv-app + privapp_whitelist_mrphone.xml +
# android.hardware.telephony.ims.singlereg.xml + MrUpdaterUrlOverlay.apk + live RRO check)
# AND full AVB Verified Boot (dm-verity + updated vbmeta + VerifiedBootParams.textproto).
#
# Leaves the stock SDK system image 100% untouched.
#
# Usage:
#   MRPHONE_APK=/path/to/mr-phone-x86_64.apk [MRPHONE_UPDATE_APK=/path/to/v2.apk] ./scripts/build-emulator-test-image.sh
#   USE_PROBE_APK=1 ./scripts/build-emulator-test-image.sh   # synthetic SDK 37 probe APK

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Set ANDROID_HOME or ANDROID_SDK_ROOT}}"
AVD_HOME="${ANDROID_AVD_HOME:-$HOME/.android/avd}"
SYSIMG="${SYSIMG:-android-37.0}"
TAG="${TAG:-default}"
ABI="${ABI:-x86_64}"
AVD_NAME="${AVD_NAME:-mr_android_17}"

SRC_IMG_DIR="$SDK/system-images/$SYSIMG/$TAG/$ABI"
DST_IMG_DIR="$SDK/system-images/$SYSIMG/mr-android/$ABI"
AVD_CONF="$AVD_HOME/${AVD_NAME}.avd/config.ini"
RUNTIME="${CONTAINER_RUNTIME:-$(command -v podman || command -v docker)}"
IMAGE="${CONTAINER_IMAGE:-localhost/mr-android-repack:v1}"

USE_PROBE_APK="${USE_PROBE_APK:-0}"
MRPHONE_APK="${MRPHONE_APK:-}"
MRPHONE_UPDATE_APK="${MRPHONE_UPDATE_APK:-}"

if [[ "$USE_PROBE_APK" != "1" ]]; then
  [[ -n "$MRPHONE_APK" && -f "$MRPHONE_APK" ]] || {
    echo "Set MRPHONE_APK=/path/to/mr-phone-${ABI}.apk (or USE_PROBE_APK=1 for synthetic SDK 37 probe)" >&2
    exit 2
  }
fi

[[ -f "$SRC_IMG_DIR/system.img" ]] || {
  echo "Missing $SRC_IMG_DIR/system.img. Install with:" >&2
  echo "  sdkmanager --channel=3 \"system-images;${SYSIMG};${TAG};${ABI}\" emulator" >&2
  exit 2
}

if [[ ! -f "$AVD_CONF" ]]; then
  AVDMANAGER="${SDK}/cmdline-tools/latest/bin/avdmanager"
  [[ -x "$AVDMANAGER" ]] || AVDMANAGER="$(command -v avdmanager || true)"
  [[ -n "$AVDMANAGER" && -x "$AVDMANAGER" ]] || { echo "Missing $AVD_CONF and avdmanager not found" >&2; exit 2; }
  echo "=== Creating AVD $AVD_NAME for system-images;${SYSIMG};${TAG};${ABI} ==="
  echo no | "$AVDMANAGER" create avd --force -n "$AVD_NAME" -k "system-images;${SYSIMG};${TAG};${ABI}" -d pixel_8a
fi

echo "=== 1. Cloning stock $SYSIMG/$TAG/$ABI system image to mr-android test image ==="
rm -rf "$DST_IMG_DIR"
mkdir -p "$DST_IMG_DIR"
cp -a "$SRC_IMG_DIR"/. "$DST_IMG_DIR"/
# Prevent sdkmanager duplicate package.xml warnings on cloned directory.
rm -f "$DST_IMG_DIR/package.xml"

mkdir -p "${XDG_CACHE_HOME:-$HOME/.cache}/mr-android"
WORK=$(mktemp -d "${XDG_CACHE_HOME:-$HOME/.cache}/mr-android/emubuild-XXXXXX")
trap 'rm -rf "$WORK"' EXIT

if [[ "$USE_PROBE_APK" != "1" ]]; then
  cp "$MRPHONE_APK" "$WORK/input_mrphone.apk"
  if [[ -n "$MRPHONE_UPDATE_APK" && -f "$MRPHONE_UPDATE_APK" ]]; then
    cp "$MRPHONE_UPDATE_APK" "$WORK/input_mrphone_v2.apk"
  fi
fi

echo "=== 2. Repacking AVD system_ext ($SYSIMG) with mr-android overlay + AVB Verified Boot ==="
"$RUNTIME" run --rm \
  -e P=testpass \
  -e USE_PROBE_APK="$USE_PROBE_APK" \
  -e ABI="$ABI" \
  -v "$REPO_DIR:/repo:ro,z" \
  -v "$DST_IMG_DIR:/img:Z" \
  -v "$WORK:/work:Z" \
  "$IMAGE" -c '
set -euo pipefail

# Dynamically parse GPT in /img/system.img to locate vbmeta and super by partition name.
read -r VBMETA_START VBMETA_COUNT SUPER_START SUPER_COUNT <<< "$(python3 - /img/system.img <<PY
import struct, sys
with open(sys.argv[1], "rb") as f:
    f.seek(512)
    hdr = f.read(92)
    assert hdr[:8] == b"EFI PART", "No GPT header in system.img"
    part_lba = struct.unpack("<Q", hdr[72:80])[0]
    num_parts = struct.unpack("<I", hdr[80:84])[0]
    part_sz = struct.unpack("<I", hdr[84:88])[0]
    f.seek(part_lba * 512)
    parts = {}
    for _ in range(num_parts):
        ent = f.read(part_sz)
        if ent[:16] == b"\x00" * 16:
            continue
        first_lba, last_lba = struct.unpack("<QQ", ent[32:48])
        name = ent[56:128].decode("utf-16-le").rstrip("\x00")
        parts[name] = (first_lba, last_lba - first_lba + 1)
    assert "vbmeta" in parts, f"GPT missing vbmeta; found: {sorted(parts)}"
    assert "super" in parts, f"GPT missing super; found: {sorted(parts)}"
    vb_s, vb_c = parts["vbmeta"]
    su_s, su_c = parts["super"]
    print(vb_s, vb_c, su_s, su_c)
PY
)"
echo "Parsed GPT: vbmeta=${VBMETA_START}+${VBMETA_COUNT} sectors, super=${SUPER_START}+${SUPER_COUNT} sectors"

dd if=/img/system.img of=/work/vbmeta.img bs=512 skip="$VBMETA_START" count="$VBMETA_COUNT" status=none
dd if=/img/system.img of=/work/super.img  bs=512 skip="$SUPER_START" count="$SUPER_COUNT" status=none

echo "--- Unpacking super partition with avbroot lp unpack ---"
avbroot lp unpack -i /work/super.img --output-info /work/lp.toml --output-images /work/lp_images
rm -f /work/super.img

avbroot avb unpack -i /work/vbmeta.img --output-info /work/vbmeta.toml --no-output-raw >/dev/null
avbroot avb unpack -i /work/lp_images/system.img --output-info /work/system.avb.toml --output-raw /work/system.raw.img >/dev/null
avbroot avb unpack -i /work/lp_images/system_ext.img --output-info /work/system_ext.avb.toml --output-raw /work/system_ext.raw.img >/dev/null

ORIG_DIGEST_LINE=$(grep "androidboot.vbmeta.digest=" /img/VerifiedBootParams.textproto | head -n 1)
echo "Original VerifiedBootParams: $ORIG_DIGEST_LINE"

detect_fs() {
  python3 - "$1" <<PY
import sys
with open(sys.argv[1], "rb") as f:
    f.seek(1024)
    if f.read(4) == b"\xe2\xe1\xf5\xe0":
        print("erofs"); sys.exit(0)
    f.seek(1024 + 56)
    if f.read(2) == b"\x53\xef":
        print("ext4"); sys.exit(0)
raise SystemExit("Unknown fs")
PY
}
SYS_FS=$(detect_fs /work/system.raw.img)
SYSEXT_FS=$(detect_fs /work/system_ext.raw.img)
echo "Detected AVD filesystems: system=$SYS_FS, system_ext=$SYSEXT_FS"

extract_file() {
  if [[ "$1" == "erofs" ]]; then erofs-pax-repack extract-file "$2" "$3" "$4"
  else ext4-manifest extract-file "$2" "$3" "$4"; fi
}
dump_manifest() {
  if [[ "$1" == "erofs" ]]; then erofs-pax-repack manifest "$2" "$3"
  else ext4-manifest manifest "$2" "$3"; fi
}

extract_file "$SYS_FS" /work/system.raw.img /system/etc/selinux/plat_file_contexts /work/plat_file_contexts
extract_file "$SYS_FS" /work/system.raw.img /system/framework/framework-res.apk /work/framework-res.apk
extract_file "$SYS_FS" /work/system.raw.img /system/build.prop /work/system.build.prop
rm -f /work/system.raw.img
extract_file "$SYSEXT_FS" /work/system_ext.raw.img /etc/selinux/system_ext_file_contexts /work/system_ext_file_contexts

AVD_SDK=$(grep -m1 "^ro.system.build.version.sdk=" /work/system.build.prop | cut -d= -f2 || echo "37")
echo "Detected AVD system SDK level: $AVD_SDK"

HAS_OVERLAY_CONFIG=0
if extract_file "$SYSEXT_FS" /work/system_ext.raw.img /overlay/config/config.xml /work/orig-overlay-config.xml 2>/dev/null; then
  HAS_OVERLAY_CONFIG=1
  echo "AVD system_ext has /overlay/config/config.xml"
else
  echo "AVD system_ext has no /overlay/config/config.xml -> static RRO"
fi

avbroot key generate-key -t rsa4096 -o /work/avb.key --pass-env-var P
avbroot key generate-key -t rsa4096 -o /work/ota.key --pass-env-var P

if [[ "$USE_PROBE_APK" == "1" ]]; then
  echo "--- Building SYNTHETIC SDK $AVD_SDK probe APK (USE_PROBE_APK=1) ---"
  mkdir -p /work/mrphone_src
  cat > /work/mrphone_src/AndroidManifest.xml <<XML
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.moqui.phone" android:versionCode="1" android:versionName="0.1.34-synthetic-sdk${AVD_SDK}">
    <uses-sdk android:minSdkVersion="31" android:targetSdkVersion="${AVD_SDK}" />
    <uses-permission android:name="android.permission.MODIFY_PHONE_STATE" />
    <uses-permission android:name="android.permission.CONNECTIVITY_USE_RESTRICTED_NETWORKS" />
    <uses-permission android:name="android.permission.READ_PRIVILEGED_PHONE_STATE" />
    <uses-permission android:name="android.permission.PERFORM_IMS_SINGLE_REGISTRATION" />
    <uses-permission android:name="android.permission.ACCESS_RCS_USER_CAPABILITY_EXCHANGE" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
    <application android:label="MR Phone" android:hasCode="false">
        <receiver android:name=".SmsReceiver" android:exported="true"
            android:permission="android.permission.BROADCAST_SMS">
            <intent-filter><action android:name="android.provider.Telephony.SMS_DELIVER" /></intent-filter>
        </receiver>
        <receiver android:name=".MmsReceiver" android:exported="true"
            android:permission="android.permission.BROADCAST_WAP_PUSH">
            <intent-filter>
                <action android:name="android.provider.Telephony.WAP_PUSH_DELIVER" />
                <data android:mimeType="application/vnd.wap.mms-message" />
            </intent-filter>
        </receiver>
        <service android:name=".HeadlessSms" android:exported="true"
            android:permission="android.permission.SEND_RESPOND_VIA_MESSAGE">
            <intent-filter>
                <action android:name="android.intent.action.RESPOND_VIA_MESSAGE" />
                <data android:scheme="smsto" />
            </intent-filter>
        </service>
        <activity android:name=".ComposeActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.SENDTO" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="sms" />
                <data android:scheme="smsto" />
                <data android:scheme="mms" />
                <data android:scheme="mmsto" />
            </intent-filter>
        </activity>
    </application>
</manifest>
XML
  aapt2 link -I /work/framework-res.apk --manifest /work/mrphone_src/AndroidManifest.xml --no-compress -o /work/mrphone_u.apk
  zipalign -f -p 4 /work/mrphone_u.apk /work/mrphone_a.apk
  openssl req -x509 -newkey rsa:4096 -nodes -keyout /work/mp.key -out /work/mp.crt -days 3650 -subj "/CN=MrPhoneTest" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in /work/mp.key -outform DER -out /work/mp.pk8
  apksigner sign --key /work/mp.pk8 --cert /work/mp.crt --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --out /work/MrPhone.apk /work/mrphone_a.apk

  sed "s/versionCode=\"1\"/versionCode=\"2\"/" /work/mrphone_src/AndroidManifest.xml > /work/mrphone_src/AndroidManifest_v2.xml
  aapt2 link -I /work/framework-res.apk --manifest /work/mrphone_src/AndroidManifest_v2.xml --no-compress -o /work/mrphone_v2_u.apk
  zipalign -f -p 4 /work/mrphone_v2_u.apk /work/mrphone_v2_a.apk
  apksigner sign --key /work/mp.pk8 --cert /work/mp.crt --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --out /img/MrPhone-v2-update.apk /work/mrphone_v2_a.apk
else
  echo "--- Checking real MRPHONE_APK ABI compatibility for $ABI ---"
  python3 - /work/input_mrphone.apk "$ABI" <<PY
import sys, zipfile
apk, abi = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(apk, "r") as zf:
    libs = [n for n in zf.namelist() if n.startswith("lib/") and n.endswith(".so")]
abis = sorted({n.split("/")[1] for n in libs if len(n.split("/")) >= 3})
if abis and abi not in abis:
    raise SystemExit(f"FAIL: {apk} has native libs for {abis} only (missing {abi}); default {abi} AVD would skip scanning it!")
label = abis if abis else "none"
print(f"OK: APK ABI check passed (native_abis={label})")
PY
  cp /work/input_mrphone.apk /work/MrPhone.apk
  if [[ -f /work/input_mrphone_v2.apk ]]; then
    cp /work/input_mrphone_v2.apk /img/MrPhone-v2-update.apk
  else
    rm -f /img/MrPhone-v2-update.apk
  fi
fi

echo "--- Running APK gates on MrPhone.apk ---"
python3 /repo/tools/erofs-pax-repack/repack_and_verify.py verify-apk-gates \
  --apk /work/MrPhone.apk \
  --framework-res /work/framework-res.apk \
  --privapp-xml /repo/overlay/privapp_whitelist_mrphone.xml \
  --package org.moqui.phone

echo "--- Building MrUpdaterUrlOverlay.apk + live RRO check targeting com.android.shell ---"
IS_STATIC="true"
[[ "$HAS_OVERLAY_CONFIG" == "1" ]] && IS_STATIC="false"
bash /repo/overlay/updater-rro/build-rro.sh \
  --framework-res /work/framework-res.apk \
  --ota-url "https://ota.example.invalid/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/" \
  --static "$IS_STATIC" \
  --output /work/MrUpdaterUrlOverlay.apk

mkdir -p /work/rro_shell/res/values
cat > /work/rro_shell/AndroidManifest.xml <<XML
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.moqui.mrandroid.rrocheck" android:versionCode="1" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="31" android:targetSdkVersion="${AVD_SDK}" />
    <application android:hasCode="false" />
    <overlay android:targetPackage="com.android.shell" android:isStatic="true" android:priority="100" />
</manifest>
XML
cat > /work/rro_shell/res/values/strings.xml <<XML
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_label">Shell (mr-android)</string>
</resources>
XML
aapt2 compile --dir /work/rro_shell/res -o /work/rro_shell/res.zip
aapt2 link -I /work/framework-res.apk --manifest /work/rro_shell/AndroidManifest.xml --no-compress -o /work/rro_shell_u.apk /work/rro_shell/res.zip
zipalign -f -p 4 /work/rro_shell_u.apk /work/rro_shell_a.apk
openssl req -x509 -newkey rsa:4096 -nodes -keyout /work/rro.key -out /work/rro.crt -days 3650 -subj "/CN=MrAndroidRroCheck" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in /work/rro.key -outform DER -out /work/rro.pk8
apksigner sign --key /work/rro.pk8 --cert /work/rro.crt --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --out /work/MrAndroidLiveRroCheck.apk /work/rro_shell_a.apk

echo "--- Injecting mr-android overlay into AVD system_ext ($SYSEXT_FS) ---"
dump_manifest "$SYSEXT_FS" /work/system_ext.raw.img /work/orig.manifest.json

INJECT_ARGS=(
  --orig-manifest /work/orig.manifest.json
  --file-contexts /work/plat_file_contexts /work/system_ext_file_contexts
  --inject "priv-app/MrPhone/MrPhone.apk=/work/MrPhone.apk"
  --inject "etc/permissions/privapp_whitelist_mrphone.xml=/repo/overlay/privapp_whitelist_mrphone.xml"
  --inject "etc/permissions/android.hardware.telephony.ims.singlereg.xml=/repo/overlay/android.hardware.telephony.ims.singlereg.xml"
  --inject "overlay/MrUpdaterUrlOverlay/MrUpdaterUrlOverlay.apk=/work/MrUpdaterUrlOverlay.apk"
  --inject "overlay/MrAndroidLiveRroCheck/MrAndroidLiveRroCheck.apk=/work/MrAndroidLiveRroCheck.apk"
  --plan-json /work/inject-plan.json
)
[[ "$HAS_OVERLAY_CONFIG" == "1" ]] && INJECT_ARGS+=(--overlay-config-pkg org.moqui.updater.overlay --existing-overlay-config /work/orig-overlay-config.xml)

if [[ "$SYSEXT_FS" == "erofs" ]]; then
  erofs-pax-repack to-pax /work/system_ext.raw.img /work/orig.pax.tar
  python3 /repo/tools/erofs-pax-repack/repack_and_verify.py inject-pax \
    --in-tar /work/orig.pax.tar --out-tar /work/new.pax.tar "${INJECT_ARGS[@]}"
  read -r ORIG_TS ORIG_UUID ORIG_BLKSZ ORIG_PCLUSTER <<< "$(python3 - /work/orig.manifest.json <<PY
import json, sys
sb = json.load(open(sys.argv[1]))["superblock"]
print(sb["build_time"], sb["uuid"], sb["blksz"], max(sb["blksz"], sb.get("max_pcluster", 0)))
PY
)"
  mkfs.erofs --tar=f -zlz4hc -b "$ORIG_BLKSZ" -C "$ORIG_PCLUSTER" -T "$ORIG_TS" --mkfs-time -U "$ORIG_UUID" \
    /work/system_ext.raw.new.img /work/new.pax.tar
else
  python3 /repo/tools/erofs-pax-repack/repack_and_verify.py inject-ext4 \
    --in-img /work/system_ext.raw.img --out-img /work/system_ext.raw.new.img "${INJECT_ARGS[@]}"
fi

echo "--- Running full tree-diff gate on AVD system_ext ---"
dump_manifest "$SYSEXT_FS" /work/system_ext.raw.new.img /work/new.manifest.json
python3 /repo/tools/erofs-pax-repack/repack_and_verify.py verify-tree-diff \
  --orig-manifest /work/orig.manifest.json \
  --new-manifest /work/new.manifest.json \
  --plan-json /work/inject-plan.json

echo "--- Packing modified system_ext AVB footer & updating vbmeta ---"
avbroot avb pack \
  --input-info /work/system_ext.avb.toml \
  --input-raw /work/system_ext.raw.new.img \
  --output /work/lp_images/system_ext.img \
  --output-info /work/system_ext.new.avb.toml \
  --recompute-size >/dev/null
rm -f /work/system_ext.raw.img /work/system_ext.raw.new.img

python3 - <<PY
vb = open("/work/vbmeta.toml").read()
se = open("/work/system_ext.new.avb.toml").read()
def split_descs(txt):
    idx = txt.find("[[header.descriptors]]")
    prefix = txt[:idx]
    blocks = ["[[header.descriptors]]" + b for b in txt[idx:].split("[[header.descriptors]]")[1:]]
    return prefix, blocks
vb_pre, vb_blocks = split_descs(vb)
_, se_blocks = split_descs(se)
new_se_ht = next(b for b in se_blocks if "type = \"HashTree\"" in b and "partition_name = \"system_ext\"" in b)
replaced = False
out_blocks = []
for b in vb_blocks:
    if "type = \"HashTree\"" in b and "partition_name = \"system_ext\"" in b:
        out_blocks.append(new_se_ht)
        replaced = True
    else:
        out_blocks.append(b)
assert replaced, "Could not find system_ext HashTree descriptor in vbmeta.toml"
open("/work/vbmeta.new.toml", "w").write(vb_pre + "".join(out_blocks))
PY

avbroot avb pack \
  --input-info /work/vbmeta.new.toml \
  --output /work/vbmeta.new.img \
  --key /work/avb.key \
  --pass-env-var P >/dev/null

VBMETA_BYTES=$(( VBMETA_COUNT * 512 ))
truncate -s "$VBMETA_BYTES" /work/vbmeta.new.img

read -r VB_SIZE VB_DIGEST <<< "$(python3 - <<PY
import hashlib, struct
def read_vbmeta_struct(path):
    with open(path, "rb") as f:
        d = f.read(65536)
    if d[:4] == b"AVB0":
        auth_sz = struct.unpack(">Q", d[12:20])[0]
        aux_sz = struct.unpack(">Q", d[20:28])[0]
        return d[:256 + auth_sz + aux_sz]
    with open(path, "rb") as f:
        f.seek(-64, 2)
        ftr = f.read(64)
        assert ftr[:4] == b"AVBf", f"No AVB footer in {path}"
        vb_off = struct.unpack(">Q", ftr[20:28])[0]
        vb_sz = struct.unpack(">Q", ftr[28:36])[0]
        f.seek(vb_off)
        return f.read(vb_sz)

v1 = read_vbmeta_struct("/work/vbmeta.img")
vs = read_vbmeta_struct("/work/lp_images/system.img")
orig_sz = len(v1) + len(vs)
orig_dig = hashlib.sha256(v1 + vs).hexdigest()
stock = open("/img/VerifiedBootParams.textproto").read()
assert f"androidboot.vbmeta.size={orig_sz}" in stock, f"Stock size mismatch: {orig_sz}"
assert f"androidboot.vbmeta.digest={orig_dig}" in stock, f"Stock digest mismatch: {orig_dig}"

v1_new = read_vbmeta_struct("/work/vbmeta.new.img")
new_sz = len(v1_new) + len(vs)
new_dig = hashlib.sha256(v1_new + vs).hexdigest()
print(new_sz, new_dig)
PY
)"
echo "Verified libavb digest formula against stock! New vbmeta: size=$VB_SIZE digest=$VB_DIGEST"

cat > /img/VerifiedBootParams.textproto <<EOF
# androidboot.vbmeta.size=${VB_SIZE} androidboot.vbmeta.hash_alg=sha256 androidboot.vbmeta.digest=${VB_DIGEST}
major_version: 2
param: "androidboot.vbmeta.size=${VB_SIZE}"
param: "androidboot.vbmeta.hash_alg=sha256"
param: "androidboot.vbmeta.digest=${VB_DIGEST}"
EOF

cat > /img/mr-android-expected.env <<EOF
EXPECTED_SDK=${AVD_SDK}
EXPECTED_VBMETA_SIZE=${VB_SIZE}
EXPECTED_VBMETA_DIGEST=${VB_DIGEST}
USE_PROBE_APK=${USE_PROBE_APK}
EOF

echo "--- Repacking super partition with avbroot lp pack ---"
avbroot lp pack --input-info /work/lp.toml --input-images /work/lp_images -o /work/super.new.img >/dev/null

echo "--- Writing updated vbmeta + super into mr-android AVD system.img ---"
dd if=/work/vbmeta.new.img of=/img/system.img bs=512 seek="$VBMETA_START" conv=notrunc status=none
dd if=/work/super.new.img  of=/img/system.img bs=512 seek="$SUPER_START" conv=notrunc status=none
echo "SUCCESS: Bootable mr-android AVD image built at /img/system.img (SDK $AVD_SDK)!"
'

echo "=== 3. Pointing $AVD_NAME AVD at system-images/$SYSIMG/mr-android/$ABI/ (cold boot) ==="
python3 - "$AVD_CONF" "system-images/${SYSIMG}/mr-android/${ABI}/" <<'PY'
import sys
p, sysdir = sys.argv[1], sys.argv[2]
lines = open(p).read().splitlines()
updates = {
    "image.sysdir.1": sysdir,
    "fastboot.forceColdBoot": "yes",
    "fastboot.forceFastBoot": "no",
    "firstboot.bootFromDownloadableSnapshot": "no",
    "firstboot.bootFromLocalSnapshot": "no",
    "firstboot.saveToLocalSnapshot": "no",
}
out = []
seen = set()
for l in lines:
    if "=" in l:
        k = l.split("=", 1)[0].strip()
        if k in updates:
            if k not in seen:
                out.append(f"{k}={updates[k]}")
                seen.add(k)
            continue
    out.append(l)
for k, v in updates.items():
    if k not in seen:
        out.append(f"{k}={v}")
open(p, "w").write("\n".join(out) + "\n")
PY
echo "AVD $AVD_NAME configured for mr-android verified cold boot ($SYSIMG)!"
