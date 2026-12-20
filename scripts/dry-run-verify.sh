#!/usr/bin/env bash
set -euo pipefail

# End-to-end live dry-run proof against the real official GrapheneOS Security Preview (*01) OTA
# for Pixel 9a (tegu), using ephemeral test keys. Touches NO real keys and NO phone.
#
# By default, requires MRPHONE_APK=/path/to/mr-phone-arm64.apk and runs ALL gates with ZERO skips.
# Set USE_PROBE_APK=1 ONLY to test the pipeline with a synthetic SDK 37 probe APK.

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUNTIME="${CONTAINER_RUNTIME:-$(command -v podman || command -v docker)}"
IMAGE="${CONTAINER_IMAGE:-localhost/mr-android-repack:v1}"

USE_PROBE_APK="${USE_PROBE_APK:-0}"
if [[ "$USE_PROBE_APK" != "1" ]]; then
  MRPHONE_APK="${MRPHONE_APK:?Set MRPHONE_APK=/path/to/mr-phone-arm64.apk (or set USE_PROBE_APK=1 for synthetic probe)}"
  [[ -f "$MRPHONE_APK" ]] || { echo "MRPHONE_APK not found: $MRPHONE_APK" >&2; exit 2; }
fi

DRY_ROOT="${DRY_ROOT:-$REPO_DIR/dry-run-work}"
KEY_DIR="$DRY_ROOT/ephemeral-keys"
WORK_ROOT="$DRY_ROOT/stage"
CADDY_DIR="$DRY_ROOT/caddy-ota"
LEDGER="$DRY_ROOT/ledger.json"

mkdir -p "$KEY_DIR" "$WORK_ROOT" "$CADDY_DIR"
cp "$REPO_DIR/ledger.example.json" "$LEDGER"

echo "=== Generating ephemeral RSA-4096 test keys (never used on real device) ==="
if [[ ! -f "$KEY_DIR/avb.key" ]]; then
  "$RUNTIME" run --rm -e AVB_PASS=dryrunpass -e OTA_PASS=dryrunpass -v "$KEY_DIR:/keys:Z" "$IMAGE" -c '
    set -euo pipefail
    avbroot key generate-key -t rsa4096 -o /keys/avb.key --pass-env-var AVB_PASS
    avbroot key generate-key -t rsa4096 -o /keys/ota.key --pass-env-var OTA_PASS
    avbroot key encode-avb -k /keys/avb.key --pass-env-var AVB_PASS -o /keys/avb_pkmd.bin
    avbroot key generate-cert -k /keys/ota.key --pass-env-var OTA_PASS -o /keys/ota.crt
  '
fi

PREVIEW_TAG=$(curl -fsSL https://releases.grapheneos.org/tegu-stable-security-preview | awk '{print $1}')
echo "=== Dry-Run Target: GrapheneOS Security Preview $PREVIEW_TAG ==="

if [[ "$USE_PROBE_APK" == "1" ]]; then
  echo "=== Building SYNTHETIC org.moqui.phone SDK 37 probe APK (USE_PROBE_APK=1) ==="
  PROBE_APK="$DRY_ROOT/MrPhone-phase0-probe.apk"
  OTA_FILE="$WORK_ROOT/$PREVIEW_TAG/tegu-ota_update-${PREVIEW_TAG}.zip"
  mkdir -p "$WORK_ROOT/$PREVIEW_TAG"
  if [[ ! -f "$OTA_FILE" ]]; then
    curl -fL --retry 3 -o "${OTA_FILE}.part" "https://releases.grapheneos.org/tegu-ota_update-${PREVIEW_TAG}.zip"
    mv "${OTA_FILE}.part" "$OTA_FILE"
  fi
  "$RUNTIME" run --rm -v "$WORK_ROOT/$PREVIEW_TAG:/stage:Z" -v "$DRY_ROOT:/dry:Z" "$IMAGE" -c "
    set -euo pipefail
    mkdir -p /stage/extracted
    avbroot ota extract -i /stage/tegu-ota_update-${PREVIEW_TAG}.zip -p system -d /stage/extracted
    avbroot avb unpack -i /stage/extracted/system.img --output-info /stage/system.avb.toml --output-raw /stage/system.raw.img
    ext4-manifest extract-file /stage/system.raw.img /system/framework/framework-res.apk /dry/framework-res.apk \
      || erofs-pax-repack extract-file /stage/system.raw.img /system/framework/framework-res.apk /dry/framework-res.apk
    TMP=\$(mktemp -d)
    cat > \"\$TMP/AndroidManifest.xml\" <<'XML'
<?xml version=\"1.0\" encoding=\"utf-8\"?>
<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"
    package=\"org.moqui.phone\" android:versionCode=\"1\" android:versionName=\"0.1.34-synthetic-probe\">
    <uses-sdk android:minSdkVersion=\"31\" android:targetSdkVersion=\"37\" />
    <uses-permission android:name=\"android.permission.MODIFY_PHONE_STATE\" />
    <uses-permission android:name=\"android.permission.CONNECTIVITY_USE_RESTRICTED_NETWORKS\" />
    <uses-permission android:name=\"android.permission.READ_PRIVILEGED_PHONE_STATE\" />
    <uses-permission android:name=\"android.permission.PERFORM_IMS_SINGLE_REGISTRATION\" />
    <uses-permission android:name=\"android.permission.ACCESS_RCS_USER_CAPABILITY_EXCHANGE\" />
    <uses-permission android:name=\"android.permission.READ_CONTACTS\" />
    <application android:label=\"MR Phone Probe\" android:hasCode=\"false\">
        <receiver android:name=\".SmsReceiver\" android:exported=\"true\"
            android:permission=\"android.permission.BROADCAST_SMS\">
            <intent-filter><action android:name=\"android.provider.Telephony.SMS_DELIVER\" /></intent-filter>
        </receiver>
        <receiver android:name=\".MmsReceiver\" android:exported=\"true\"
            android:permission=\"android.permission.BROADCAST_WAP_PUSH\">
            <intent-filter>
                <action android:name=\"android.provider.Telephony.WAP_PUSH_DELIVER\" />
                <data android:mimeType=\"application/vnd.wap.mms-message\" />
            </intent-filter>
        </receiver>
        <service android:name=\".HeadlessSms\" android:exported=\"true\"
            android:permission=\"android.permission.SEND_RESPOND_VIA_MESSAGE\">
            <intent-filter>
                <action android:name=\"android.intent.action.RESPOND_VIA_MESSAGE\" />
                <data android:scheme=\"smsto\" />
            </intent-filter>
        </service>
        <activity android:name=\".ComposeActivity\" android:exported=\"true\">
            <intent-filter>
                <action android:name=\"android.intent.action.SENDTO\" />
                <category android:name=\"android.intent.category.DEFAULT\" />
                <category android:name=\"android.intent.category.BROWSABLE\" />
                <data android:scheme=\"sms\" />
                <data android:scheme=\"smsto\" />
                <data android:scheme=\"mms\" />
                <data android:scheme=\"mmsto\" />
            </intent-filter>
        </activity>
    </application>
</manifest>
XML
    aapt2 link -I /dry/framework-res.apk --manifest \"\$TMP/AndroidManifest.xml\" --no-compress -o \"\$TMP/u.apk\"
    zipalign -f -p 4 \"\$TMP/u.apk\" \"\$TMP/a.apk\"
    openssl req -x509 -newkey rsa:4096 -nodes -keyout \"\$TMP/k.pem\" -out \"\$TMP/c.pem\" -days 3650 -subj '/CN=MrPhoneDryRun' 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in \"\$TMP/k.pem\" -outform DER -out \"\$TMP/k.pk8\"
    apksigner sign --key \"\$TMP/k.pk8\" --cert \"\$TMP/c.pem\" --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --out /dry/MrPhone-phase0-probe.apk \"\$TMP/a.apk\"
    rm -rf \"\$TMP\"
  "
  MRPHONE_APK="$PROBE_APK"
fi

# Compute signer cert SHA-256 and versionName directly from MRPHONE_APK inside the container.
APK_INFO=$("$RUNTIME" run --rm -v "$(dirname "$(readlink -f "$MRPHONE_APK")"):/apkin:ro,Z" "$IMAGE" -c "
  set -euo pipefail
  APK=\"/apkin/$(basename "$MRPHONE_APK")\"
  CERT=\$(apksigner verify --print-certs \"\$APK\" | grep -m1 'certificate SHA-256 digest:' | awk '{print \$NF}')
  VER=\$(aapt2 dump badging \"\$APK\" | sed -n \"s/.*versionName='\([^']*\)'.*/\1/p\" | head -n1)
  echo \"\$CERT \$VER\"
")
read -r APK_CERT APK_VER <<< "$APK_INFO"
echo "=== Dry-Run APK: versionName=$APK_VER signer=$APK_CERT ==="

echo "=== Running Stage 1 (Upstream verify + unpack + system_ext repack + ALL gates) ==="
WORK_ROOT="$WORK_ROOT" \
LEDGER="$LEDGER" \
MRPHONE_APK="$MRPHONE_APK" \
EXPECTED_MRPHONE_CERT="$APK_CERT" \
OTA_URL="https://ota.example.invalid/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/" \
FORCE_TAG="$PREVIEW_TAG" \
  "$REPO_DIR/scripts/stage1-repack.sh"

echo "=== Running Stage 2 (Ephemeral Test Keys -> avbroot ota patch + verify + OTA staging) ==="
WORK_ROOT="$WORK_ROOT" \
LEDGER="$LEDGER" \
SIGN_MODE=files \
KEY_DIR="$KEY_DIR" \
AVB_PASS=dryrunpass \
OTA_PASS=dryrunpass \
CADDY_OTA_DIR="$CADDY_DIR" \
  "$REPO_DIR/scripts/sign-and-ship.sh" "$PREVIEW_TAG"

echo "=== Dry-Run Output Summary ==="
if [[ "$USE_PROBE_APK" == "1" ]]; then
  echo "MODE: SYNTHETIC PROBE APK (versionName=$APK_VER, signer=$APK_CERT)"
else
  echo "MODE: REAL APK (versionName=$APK_VER, signer=$APK_CERT)"
fi
ls -lh "$CADDY_DIR"
cat "$CADDY_DIR/tegu-stable-security-preview"
cat "$CADDY_DIR/tegu-stable"
echo "DRY RUN 100% PASSED!"
