#!/usr/bin/env bash
set -euo pipefail

# Build MrUpdaterUrlOverlay.apk targeting app.seamlessupdate.client (GrapheneOS Updater).
# Produces uncompressed, 4-byte-aligned resources.arsc and signs with apksigner.
#
# Note: OTA integrity is guaranteed by the OTA CMS + AVB signatures. TLS pins are
# optional and OFF by default to prevent CA-rotation update lockouts. When enabled,
# at least 2 --pin-sha256 values AND --pin-expiration YYYY-MM-DD are required.
#
# Usage:
#   build-rro.sh \
#     --framework-res /path/to/framework-res.apk \
#     --ota-url https://ota.example.com/<32-byte-random-path>/ \
#     [--ota-host ota.example.com --pin-sha256 <pin1> --pin-sha256 <pin2> --pin-expiration YYYY-MM-DD] \
#     --static true|false \
#     [--sign-key /path/to/key --sign-cert /path/to/cert] \
#     --output /path/to/MrUpdaterUrlOverlay.apk

FRAMEWORK_RES=""
OTA_URL=""
OTA_HOST=""
PIN_EXPIRATION=""
IS_STATIC="true"
SIGN_KEY=""
SIGN_CERT=""
OUTPUT=""
PINS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --framework-res) FRAMEWORK_RES="$2"; shift 2 ;;
    --ota-url) OTA_URL="$2"; shift 2 ;;
    --ota-host) OTA_HOST="$2"; shift 2 ;;
    --pin-sha256) PINS+=("$2"); shift 2 ;;
    --pin-expiration) PIN_EXPIRATION="$2"; shift 2 ;;
    --static) IS_STATIC="$2"; shift 2 ;;
    --sign-key) SIGN_KEY="$2"; shift 2 ;;
    --sign-cert) SIGN_CERT="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

[[ -f "$FRAMEWORK_RES" ]] || { echo "Missing --framework-res" >&2; exit 2; }
[[ "$OTA_URL" == */ ]] || { echo "--ota-url must end with '/'" >&2; exit 2; }
[[ -n "$OUTPUT" ]] || { echo "Missing --output" >&2; exit 2; }

if [[ ${#PINS[@]} -gt 0 ]]; then
  [[ ${#PINS[@]} -ge 2 ]] || { echo "When pinning is enabled, require at least 2 --pin-sha256 values" >&2; exit 2; }
  for pin in "${PINS[@]}"; do
    [[ -n "$pin" ]] || { echo "Empty --pin-sha256 value is not allowed" >&2; exit 2; }
  done
  [[ -n "$OTA_HOST" ]] || { echo "When pinning is enabled, require --ota-host" >&2; exit 2; }
  [[ "$PIN_EXPIRATION" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "When pinning is enabled, require --pin-expiration YYYY-MM-DD" >&2; exit 2; }
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/res/values"

STATIC_ATTR=""
if [[ "$IS_STATIC" == "true" ]]; then
  STATIC_ATTR='android:isStatic="true"'
fi

cat > "$TMP/AndroidManifest.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.moqui.updater.overlay"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="31" android:targetSdkVersion="37" />
    <application android:hasCode="false" />
    <overlay
        android:targetPackage="app.seamlessupdate.client"
        ${STATIC_ATTR}
        android:priority="100" />
</manifest>
EOF

cat > "$TMP/res/values/config.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="url" translatable="false">${OTA_URL}</string>
</resources>
EOF

if [[ ${#PINS[@]} -gt 0 ]]; then
  mkdir -p "$TMP/res/xml"
  {
    echo '<?xml version="1.0" encoding="utf-8"?>'
    echo '<network-security-config>'
    echo '    <base-config cleartextTrafficPermitted="false" />'
    echo '    <domain-config cleartextTrafficPermitted="false">'
    echo "        <domain includeSubdomains=\"false\">${OTA_HOST}</domain>"
    echo "        <pin-set expiration=\"${PIN_EXPIRATION}\">"
    for pin in "${PINS[@]}"; do
      echo "            <pin digest=\"SHA-256\">${pin}</pin>"
    done
    echo '        </pin-set>'
    echo '    </domain-config>'
    echo '</network-security-config>'
  } > "$TMP/res/xml/network_security_config.xml"
fi

# Compile with Android 17 aapt2 keeping resources.arsc uncompressed, then 4-byte align.
aapt2 compile --dir "$TMP/res" -o "$TMP/res.zip"
aapt2 link \
  -I "$FRAMEWORK_RES" \
  --manifest "$TMP/AndroidManifest.xml" \
  --no-compress \
  -o "$TMP/unsigned.apk" \
  "$TMP/res.zip"

zipalign -f -p 4 "$TMP/unsigned.apk" "$TMP/aligned.apk"

if [[ -n "$SIGN_KEY" && -n "$SIGN_CERT" ]]; then
  if grep -q "BEGIN " "$SIGN_KEY" 2>/dev/null; then
    openssl pkcs8 -topk8 -nocrypt -in "$SIGN_KEY" -outform DER -out "$TMP/sign.pk8"
    SIGN_KEY_DER="$TMP/sign.pk8"
  else
    SIGN_KEY_DER="$SIGN_KEY"
  fi
  apksigner sign \
    --key "$SIGN_KEY_DER" \
    --cert "$SIGN_CERT" \
    --v1-signing-enabled false \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$OUTPUT" \
    "$TMP/aligned.apk"
  apksigner verify --verbose "$OUTPUT" >/dev/null
else
  openssl req -x509 -newkey rsa:4096 -nodes \
    -keyout "$TMP/rro.key" -out "$TMP/rro.crt" \
    -days 36500 -subj "/CN=MrUpdaterUrlOverlay" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$TMP/rro.key" -outform DER -out "$TMP/rro.pk8"
  apksigner sign \
    --key "$TMP/rro.pk8" \
    --cert "$TMP/rro.crt" \
    --v1-signing-enabled false \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$OUTPUT" \
    "$TMP/aligned.apk"
  apksigner verify --verbose "$OUTPUT" >/dev/null
fi

# Verify resources.arsc is uncompressed (STORED) and 4-byte aligned.
python3 - "$OUTPUT" <<'PY'
import sys, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p, 'r') as zf:
    info = zf.getinfo('resources.arsc')
    assert info.compress_type == zipfile.ZIP_STORED, f"resources.arsc is compressed: {info.compress_type}"
with open(p, 'rb') as f:
    f.seek(info.header_offset)
    lh = f.read(30)
    assert lh[:4] == b'PK\x03\x04'
    fn_len = int.from_bytes(lh[26:28], 'little')
    ex_len = int.from_bytes(lh[28:30], 'little')
    data_off = info.header_offset + 30 + fn_len + ex_len
    assert data_off % 4 == 0, f"resources.arsc data offset {data_off} is not 4-byte aligned"
print(f"OK: {p} resources.arsc STORED and 4-byte aligned (offset={data_off})")
PY
