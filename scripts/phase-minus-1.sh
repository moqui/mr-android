#!/usr/bin/env bash
set -euo pipefail

# Phase -1: Read-only pre-flight checks on stock Pixel 9a (ZERO flash, ZERO wipe).
# Run with Pixel 9a connected over USB and USB debugging enabled.
# Writes output OUTSIDE any git repository with umask 077 because dumpsys isub/phone
# contains subscriber and carrier metadata.

umask 077

ADB="${ADB:-$(command -v adb || true)}"
[[ -n "$ADB" && -x "$ADB" ]] || { echo "adb not found; install platform-tools or set ADB=/path/to/adb" >&2; exit 2; }

DEFAULT_OUT="${XDG_STATE_HOME:-$HOME/.local/state}/mr-android/phase-minus-1-$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${1:-$DEFAULT_OUT}"

# Refuse to write subscriber dumps inside any git repository worktree.
check_dir="$OUT_DIR"
while [[ ! -e "$check_dir" && "$check_dir" != "/" && "$check_dir" != "." ]]; do
  check_dir="$(dirname "$check_dir")"
done
if git -C "$check_dir" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "ERROR: Refusing to write subscriber/device dumps inside a git repository: $OUT_DIR" >&2
  echo "Pass a path outside the repo (or omit the argument to use $DEFAULT_OUT)." >&2
  exit 2
fi

mkdir -p "$OUT_DIR"

echo "=== 0. Connected devices ==="
"$ADB" devices -l | tee "$OUT_DIR/devices.txt"
"$ADB" get-state >/dev/null

echo "=== 1. OEM unlocking & bootloader lock state ==="
OEM_UNLOCK=$("$ADB" shell getprop sys.oem_unlock_allowed | tr -d '\r\n')
FLASH_LOCKED=$("$ADB" shell getprop ro.boot.flash.locked | tr -d '\r\n')
VB_STATE=$("$ADB" shell getprop ro.boot.verifiedbootstate | tr -d '\r\n')
{
  echo "sys.oem_unlock_allowed=$OEM_UNLOCK"
  echo "ro.boot.flash.locked=$FLASH_LOCKED"
  echo "ro.boot.verifiedbootstate=$VB_STATE"
} | tee "$OUT_DIR/boot-safety.txt"
if [[ "$OEM_UNLOCK" != "1" ]]; then
  echo "FAIL: sys.oem_unlock_allowed is '${OEM_UNLOCK}' (expected '1'). Enable OEM unlocking in Developer options before flashing." >&2
  exit 1
fi

echo "=== 2. Device single-registration feature flag (authoritative) ==="
"$ADB" shell pm has-feature android.hardware.telephony.ims.singlereg | tee "$OUT_DIR/has-feature-singlereg.txt"

echo "=== 3. Build, SDK level, security patch, and partition layout ==="
{
  echo "ro.product.device=$("$ADB" shell getprop ro.product.device)"
  echo "ro.build.display.id=$("$ADB" shell getprop ro.build.display.id)"
  echo "ro.build.version.sdk=$("$ADB" shell getprop ro.build.version.sdk)"
  echo "ro.build.version.sdk_full=$("$ADB" shell getprop ro.build.version.sdk_full)"
  echo "ro.build.version.incremental=$("$ADB" shell getprop ro.build.version.incremental)"
  echo "ro.build.version.security_patch=$("$ADB" shell getprop ro.build.version.security_patch)"
  echo "ro.build.date.utc=$("$ADB" shell getprop ro.build.date.utc)"
  echo "ro.boot.vbmeta.digest=$("$ADB" shell getprop ro.boot.vbmeta.digest)"
  echo "ro.control_privapp_permissions=$("$ADB" shell getprop ro.control_privapp_permissions)"
} | tr -d '\r' | tee "$OUT_DIR/props.txt"

"$ADB" shell mount | grep -E ' /system_ext | /system | /product ' | tee "$OUT_DIR/mounts.txt"
"$ADB" shell ls -la /system_ext/overlay /system_ext/overlay/config 2>&1 | tee "$OUT_DIR/overlay-config-ls.txt" || true

echo "=== 4. GrapheneOS Updater package & current URL resource ==="
"$ADB" shell pm path app.seamlessupdate.client 2>&1 | tee "$OUT_DIR/updater-path.txt" || true
"$ADB" shell cmd overlay lookup app.seamlessupdate.client app.seamlessupdate.client:string/url 2>&1 | tee "$OUT_DIR/updater-url.txt" || true

echo "=== 5. Active SIM subscriptions & slot mapping ==="
"$ADB" shell dumpsys isub > "$OUT_DIR/dumpsys-isub.txt"
grep -E "subId=|simSlotIndex=|carrierName=|mcc=|mnc=" "$OUT_DIR/dumpsys-isub.txt" | head -n 40 | tee "$OUT_DIR/isub-summary.txt"

for slot in 0 1; do
  echo "--- cmd phone src get-carrier-enabled -s $slot ---"
  "$ADB" shell cmd phone src get-carrier-enabled -s "$slot" 2>&1 || true
done | tee "$OUT_DIR/src-carrier-enabled.txt"

echo "=== 6. Baseband static IMS capabilities (zero-wipe check) ==="
"$ADB" shell dumpsys phone > "$OUT_DIR/dumpsys-phone.txt"
grep -n -C 5 -E "RcsService:|SipTransport|SIP_DELEGATE_CREATION|com\.shannon\.rcsservice|hasFeatures|retrieveStaticImsServiceCapabilities" "$OUT_DIR/dumpsys-phone.txt" | head -n 80 | tee "$OUT_DIR/shannon-phone-check.txt" || true

"$ADB" logcat -d -b all 2>/dev/null | grep -E "retrieveStaticImsServiceCapabilities|SIP_DELEGATE_CREATION|ShannonRcs|SipTransportController" | tail -n 40 | tee "$OUT_DIR/shannon-logcat-check.txt" || true

echo "=== 7. Baseline VoLTE / VoWiFi state ==="
"$ADB" shell dumpsys telephony.registry | grep -E "mServiceState|mImsRegistered|voiceRegState" | head -n 30 | tee "$OUT_DIR/volte-baseline.txt" || true

echo ""
echo "Phase -1 complete. Logs saved privately (0700) in: $OUT_DIR"
