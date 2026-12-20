#!/usr/bin/env bash
set -euo pipefail

# Runtime assertion suite for a live-booted mr-android AVD.
# Writes full evidence logs OUTSIDE any git repository and exits non-zero on ANY failure.
#
# Usage:
#   ./scripts/emulator-assert.sh [adb_serial] [out_dir]

umask 077

ADB="${ADB:-$(command -v adb || true)}"
[[ -n "$ADB" && -x "$ADB" ]] || { echo "adb not found; set ADB=/path/to/adb" >&2; exit 2; }

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
SYSIMG="${SYSIMG:-android-37.0}"
ABI="${ABI:-x86_64}"
SERIAL="${1:-$("$ADB" devices | awk 'NR>1 && $2=="device"{print $1; exit}')}"
[[ -n "$SERIAL" ]] || { echo "No online adb device/emulator found" >&2; exit 2; }

DEFAULT_OUT="${XDG_STATE_HOME:-$HOME/.local/state}/mr-android/emulator-assert-$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${2:-$DEFAULT_OUT}"

check_dir="$OUT_DIR"
while [[ ! -e "$check_dir" && "$check_dir" != "/" && "$check_dir" != "." ]]; do
  check_dir="$(dirname "$check_dir")"
done
if git -C "$check_dir" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "ERROR: Refusing to write runtime logs inside a git repository: $OUT_DIR" >&2
  exit 2
fi
mkdir -p "$OUT_DIR"

EXPECTED_ENV=""
if [[ -n "$SDK" && -f "$SDK/system-images/$SYSIMG/mr-android/$ABI/mr-android-expected.env" ]]; then
  EXPECTED_ENV="$SDK/system-images/$SYSIMG/mr-android/$ABI/mr-android-expected.env"
  # shellcheck disable=SC1090
  source "$EXPECTED_ENV"
fi

EXPECTED_SDK="${EXPECTED_SDK:-37}"
EXPECTED_VBMETA_DIGEST="${EXPECTED_VBMETA_DIGEST:-}"
UPDATE_APK="${MRPHONE_UPDATE_APK:-}"
if [[ -z "$UPDATE_APK" && -n "$SDK" && -f "$SDK/system-images/$SYSIMG/mr-android/$ABI/MrPhone-v2-update.apk" ]]; then
  UPDATE_APK="$SDK/system-images/$SYSIMG/mr-android/$ABI/MrPhone-v2-update.apk"
fi

LOG="$OUT_DIR/assert.log"
exec > >(tee "$LOG") 2>&1

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

echo "=== mr-android Live AVD Assertions (serial=$SERIAL) ==="

BOOT=$("$ADB" -s "$SERIAL" shell getprop sys.boot_completed | tr -d '\r\n')
[[ "$BOOT" == "1" ]] || fail "sys.boot_completed=$BOOT (expected 1)"
pass "sys.boot_completed=1"

ACT_SDK=$("$ADB" -s "$SERIAL" shell getprop ro.build.version.sdk | tr -d '\r\n')
ACT_SDK_FULL=$("$ADB" -s "$SERIAL" shell getprop ro.build.version.sdk_full | tr -d '\r\n')
[[ "$ACT_SDK" == "$EXPECTED_SDK" ]] || fail "ro.build.version.sdk=$ACT_SDK (expected $EXPECTED_SDK)"
pass "ro.build.version.sdk=$ACT_SDK (sdk_full=$ACT_SDK_FULL)"

VB_DIGEST=$("$ADB" -s "$SERIAL" shell getprop ro.boot.vbmeta.digest | tr -d '\r\n')
VB_SIZE=$("$ADB" -s "$SERIAL" shell getprop ro.boot.vbmeta.size | tr -d '\r\n')
VERITY=$("$ADB" -s "$SERIAL" shell getprop ro.boot.veritymode | tr -d '\r\n')
if [[ -n "$EXPECTED_VBMETA_DIGEST" ]]; then
  [[ "$VB_DIGEST" == "$EXPECTED_VBMETA_DIGEST" ]] || fail "vbmeta.digest=$VB_DIGEST != expected $EXPECTED_VBMETA_DIGEST"
fi
if [[ -n "$VERITY" && "$VERITY" != "enforcing" ]]; then
  fail "ro.boot.veritymode=$VERITY (expected enforcing)"
fi
pass "Verified Boot vbmeta.digest=$VB_DIGEST (size=$VB_SIZE), veritymode=${VERITY:-<kernel-default>}"

MOUNT_LINE=$("$ADB" -s "$SERIAL" shell grep ' /system_ext ' /proc/mounts | tr -d '\r')
echo "$MOUNT_LINE" | grep -q '/dev/block/dm-' || fail "/system_ext not mounted via dm-verity: $MOUNT_LINE"
echo "$MOUNT_LINE" | grep -q ' ro,' || fail "/system_ext not mounted read-only: $MOUNT_LINE"
pass "/system_ext mounted read-only over dm-verity: $MOUNT_LINE"

ENFORCE=$("$ADB" -s "$SERIAL" shell getenforce | tr -d '\r\n')
[[ "$ENFORCE" == "Enforcing" ]] || fail "SELinux is $ENFORCE (expected Enforcing)"
pass "SELinux=Enforcing"

PRIVAPP_CTL=$("$ADB" -s "$SERIAL" shell getprop ro.control_privapp_permissions | tr -d '\r\n')
echo "INFO: ro.control_privapp_permissions=${PRIVAPP_CTL:-<unset>}"

FEAT=$("$ADB" -s "$SERIAL" shell pm has-feature android.hardware.telephony.ims.singlereg | tr -d '\r\n')
[[ "$FEAT" == "true" ]] || fail "android.hardware.telephony.ims.singlereg=$FEAT"
pass "has-feature android.hardware.telephony.ims.singlereg=true"

# Clear any stale /data update from a prior AVD run before checking /system_ext/priv-app path.
"$ADB" -s "$SERIAL" shell pm uninstall-system-updates org.moqui.phone >/dev/null 2>&1 || true

PKG_PATH=$("$ADB" -s "$SERIAL" shell pm path org.moqui.phone | tr -d '\r\n')
echo "$PKG_PATH" | grep -q '^package:/system_ext/priv-app/' || fail "org.moqui.phone path not in /system_ext/priv-app/: $PKG_PATH"
pass "pm path org.moqui.phone=$PKG_PATH"

check_perms() {
  local label="$1" require_role="$2"
  local dump
  dump=$("$ADB" -s "$SERIAL" shell dumpsys package org.moqui.phone)
  echo "$dump" > "$OUT_DIR/dumpsys-${label}.txt"
  echo "$dump" | grep -q 'PRIVILEGED' || fail "[$label] missing PRIVILEGED flag"
  echo "$dump" | grep -q 'SYSTEM_EXT' || fail "[$label] missing SYSTEM_EXT flag"
  for p in \
    android.permission.MODIFY_PHONE_STATE \
    android.permission.CONNECTIVITY_USE_RESTRICTED_NETWORKS \
    android.permission.READ_PRIVILEGED_PHONE_STATE; do
    echo "$dump" | grep -q "${p}: granted=true" || fail "[$label] missing privileged grant: $p"
  done
  if [[ "$require_role" == "1" ]]; then
    for rp in \
      android.permission.PERFORM_IMS_SINGLE_REGISTRATION \
      android.permission.ACCESS_RCS_USER_CAPABILITY_EXCHANGE; do
      echo "$dump" | grep -q "${rp}: granted=true.*GRANTED_BY_ROLE" || fail "[$label] missing GRANTED_BY_ROLE: $rp"
    done
  fi
  pass "[$label] flags + permissions verified (role_checked=$require_role)"
}

check_perms "initial-v1" 0

"$ADB" -s "$SERIAL" shell cmd role add-role-holder --user 0 android.app.role.SMS org.moqui.phone
HOLDER=$("$ADB" -s "$SERIAL" shell cmd role get-role-holders --user 0 android.app.role.SMS | tr -d '\r\n')
[[ "$HOLDER" == "org.moqui.phone" ]] || fail "SMS role holder is '$HOLDER' (expected org.moqui.phone)"
pass "android.app.role.SMS assigned to org.moqui.phone"

check_perms "after-sms-role" 1

OVERLAY_LIST=$("$ADB" -s "$SERIAL" shell cmd overlay list | tr -d '\r')
echo "$OVERLAY_LIST" | grep -q '\[x\] org.moqui.mrandroid.rrocheck' || fail "rrocheck overlay not enabled [x]"
RRO_VAL=$("$ADB" -s "$SERIAL" shell cmd overlay lookup com.android.shell com.android.shell:string/app_label | tr -d '\r\n')
[[ "$RRO_VAL" == "Shell (mr-android)" ]] || fail "live RRO lookup returned '$RRO_VAL' (expected 'Shell (mr-android)')"
pass "Static RRO active via idmap2: com.android.shell:string/app_label -> $RRO_VAL"

if [[ -n "$UPDATE_APK" && -f "$UPDATE_APK" ]]; then
  "$ADB" -s "$SERIAL" install -r "$UPDATE_APK"
  HOLDER_AFTER=$("$ADB" -s "$SERIAL" shell cmd role get-role-holders --user 0 android.app.role.SMS | tr -d '\r\n')
  [[ "$HOLDER_AFTER" == "org.moqui.phone" ]] || fail "SMS role lost after v2 update: '$HOLDER_AFTER'"
  check_perms "after-v2-update" 1
  grep -q 'UPDATED_SYSTEM_APP' "$OUT_DIR/dumpsys-after-v2-update.txt" || fail "UPDATED_SYSTEM_APP flag missing after v2 update"
  pass "Same-key v2 update preserved UPDATED_SYSTEM_APP, PRIVILEGED, SMS role, and all 5 permissions"
else
  echo "INFO: No MRPHONE_UPDATE_APK supplied; skipped v2 update check."
fi

AVCS=$("$ADB" -s "$SERIAL" logcat -d | grep "avc: denied" | grep -v "adbd service requested" | grep -iE "moqui|mrphone|mrupdater|mrandroid|singlereg|privapp_whitelist" || true)
[[ -z "$AVCS" ]] || fail "SELinux AVC denials found:\n$AVCS"
pass "Zero SELinux AVC denials for mr-android paths/packages"

echo ""
echo "ALL MR-ANDROID AVD ASSERTIONS PASSED! Evidence saved in: $OUT_DIR"
