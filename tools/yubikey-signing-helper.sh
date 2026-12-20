#!/usr/bin/env bash
set -euo pipefail

# Mode A: avbroot --signing-helper for YubiKey 5.7+ PIV (RSA-4096 via libykcs11.so).
#
# avbroot invokes this helper as:
#   <helper> <algorithm> <public_key_path> [file <pass_file> | env <pass_env>]
#
# For RSA signing, avbroot writes a PKCS#1 v1.5 padded digest to stdin and expects
# the raw RSA signature bytes on stdout. libykcs11.so supports CKM_RSA_X_509
# (pkcs11-tool --mechanism RSA-X-509), which performs raw RSA signing over the
# pre-padded digest without double-hashing.
#
# Environment variables:
#   YKCS11_MODULE   Path to libykcs11.so (default auto-detected)
#   YK_AVB_PUBKEY   Path to AVB public key PEM (mapped to PIV slot YK_AVB_SLOT, default 02 = 9c)
#   YK_OTA_PUBKEY   Path to OTA public key PEM (mapped to PIV slot YK_OTA_SLOT, default 03 = 9d)
#   YK_AVB_SLOT     PKCS#11 object ID for AVB key (default: 02 -> PIV slot 9c Digital Signature)
#   YK_OTA_SLOT     PKCS#11 object ID for OTA key (default: 03 -> PIV slot 9d Key Management)

ALGO="${1:?missing algorithm}"
PUBKEY_PATH="${2:?missing public key path}"
PASS_MODE="${3:-}"
PASS_ARG="${4:-}"

case "$ALGO" in
  SHA256_RSA4096|SHA512_RSA4096|SHA256_RSA2048|SHA512_RSA2048) ;;
  *)
    echo "Unsupported algorithm for YubiKey PIV RSA helper: $ALGO" >&2
    exit 2
    ;;
esac

MODULE="${YKCS11_MODULE:-}"
if [[ -z "$MODULE" ]]; then
  for cand in \
    /usr/lib/x86_64-linux-gnu/libykcs11.so \
    /usr/lib64/libykcs11.so \
    /usr/lib/libykcs11.so; do
    if [[ -f "$cand" ]]; then
      MODULE="$cand"
      break
    fi
  done
fi
[[ -n "$MODULE" && -f "$MODULE" ]] || { echo "libykcs11.so not found; set YKCS11_MODULE" >&2; exit 2; }

REAL_PUB=$(readlink -f "$PUBKEY_PATH")
AVB_PUB=$(readlink -f "${YK_AVB_PUBKEY:-/nonexistent}" 2>/dev/null || echo "")
OTA_PUB=$(readlink -f "${YK_OTA_PUBKEY:-/nonexistent}" 2>/dev/null || echo "")

if [[ "$REAL_PUB" == "$AVB_PUB" ]]; then
  KEY_ID="${YK_AVB_SLOT:-02}"
elif [[ "$REAL_PUB" == "$OTA_PUB" ]]; then
  KEY_ID="${YK_OTA_SLOT:-03}"
else
  echo "Public key $PUBKEY_PATH does not match YK_AVB_PUBKEY or YK_OTA_PUBKEY" >&2
  exit 2
fi

LOGIN_ARGS=()
if [[ "$PASS_MODE" == "file" && -f "$PASS_ARG" ]]; then
  PIN_VAL=$(<"$PASS_ARG")
  LOGIN_ARGS=(--login --pin "$PIN_VAL")
elif [[ "$PASS_MODE" == "env" && -n "$PASS_ARG" ]]; then
  [[ -n "${!PASS_ARG:-}" ]] && LOGIN_ARGS=(--login --pin "env:${PASS_ARG}")
elif [[ -n "${YK_PIV_PIN:-}" ]]; then
  LOGIN_ARGS=(--login --pin "env:YK_PIV_PIN")
elif [[ "${YK_PIN_POLICY:-once}" != "never" ]]; then
  LOGIN_ARGS=(--login)
fi

TMP_IN=$(mktemp)
TMP_OUT=$(mktemp)
trap 'rm -f "$TMP_IN" "$TMP_OUT"' EXIT

cat > "$TMP_IN"

pkcs11-tool \
  --module "$MODULE" \
  "${LOGIN_ARGS[@]}" \
  --sign \
  --id "$KEY_ID" \
  --mechanism RSA-X-509 \
  --input-file "$TMP_IN" \
  --output-file "$TMP_OUT" >/dev/null

cat "$TMP_OUT"
