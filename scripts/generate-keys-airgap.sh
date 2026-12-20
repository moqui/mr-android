#!/usr/bin/env bash
set -euo pipefail

# Air-gapped 2-key generation for Pixel 9a (tegu) avbroot signing (RSA-4096).
# Run ONCE in a trusted RAM directory (e.g., ramfs or live USB).
#
# Produces:
#   - avb.key, avb_pub.pem, avb_pkmd.bin
#   - ota.key, ota_pub.pem, ota.crt
#   - PUBLIC_SHA256SUMS
#   - tegu-avbroot-keys.age.b64  (when one or more age recipients are passed)

umask 077

CONTAINER_IMAGE="${CONTAINER_IMAGE:-localhost/mr-android-repack:v1}"
RUNTIME="${CONTAINER_RUNTIME:-$(command -v podman || command -v docker)}"
OUT_DIR="${1:?Usage: generate-keys-airgap.sh <ram_output_dir> [age_recipient_1 ...]}"
shift
RECIPIENTS=("$@")

mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"

TTY_FLAGS=(-it)
if [[ ! -t 0 || ! -t 1 ]]; then
  # Allow non-interactive automated test runs ONLY when AVB_KEY_PASS and OTA_KEY_PASS are set.
  if [[ -n "${AVB_KEY_PASS:-}" && -n "${OTA_KEY_PASS:-}" ]]; then
    TTY_FLAGS=()
  else
    echo "ERROR: Interactive terminal required for avbroot passphrase prompts." >&2
    exit 2
  fi
fi

echo "=== 1. Generating RSA-4096 AVB + OTA keys via avbroot ==="
if [[ -n "${AVB_KEY_PASS:-}" && -n "${OTA_KEY_PASS:-}" ]]; then
  "$RUNTIME" run --rm "${TTY_FLAGS[@]}" \
    -v "$OUT_DIR:/keys:Z" \
    -e AVB_KEY_PASS="$AVB_KEY_PASS" \
    -e OTA_KEY_PASS="$OTA_KEY_PASS" \
    "$CONTAINER_IMAGE" -c '
      set -euo pipefail
      avbroot key generate-key -t rsa4096 -o /keys/avb.key --pass-env-var AVB_KEY_PASS
      avbroot key generate-key -t rsa4096 -o /keys/ota.key --pass-env-var OTA_KEY_PASS
      avbroot key encode-avb -k /keys/avb.key --pass-env-var AVB_KEY_PASS -o /keys/avb_pkmd.bin
      avbroot key generate-cert -k /keys/ota.key --pass-env-var OTA_KEY_PASS -o /keys/ota.crt
      openssl pkey -in /keys/avb.key -passin env:AVB_KEY_PASS -pubout -out /keys/avb_pub.pem
      openssl pkey -in /keys/ota.key -passin env:OTA_KEY_PASS -pubout -out /keys/ota_pub.pem
      sha256sum /keys/avb_pkmd.bin /keys/ota.crt > /keys/PUBLIC_SHA256SUMS
    '
else
  "$RUNTIME" run --rm -it -v "$OUT_DIR:/keys:Z" "$CONTAINER_IMAGE" -c '
    set -euo pipefail
    avbroot key generate-key -t rsa4096 -o /keys/avb.key
    avbroot key generate-key -t rsa4096 -o /keys/ota.key
    avbroot key encode-avb -k /keys/avb.key -o /keys/avb_pkmd.bin
    avbroot key generate-cert -k /keys/ota.key -o /keys/ota.crt
    openssl pkey -in /keys/avb.key -pubout -out /keys/avb_pub.pem
    openssl pkey -in /keys/ota.key -pubout -out /keys/ota_pub.pem
    sha256sum /keys/avb_pkmd.bin /keys/ota.crt > /keys/PUBLIC_SHA256SUMS
  '
fi

echo "=== Public fingerprints (record these in your ledger) ==="
cat "$OUT_DIR/PUBLIC_SHA256SUMS"

if [[ ${#RECIPIENTS[@]} -gt 0 ]]; then
  echo "=== 2. Wrapping age-encrypted backup bundle (<= 64 KiB) ==="
  AGE_ARGS=()
  for r in "${RECIPIENTS[@]}"; do
    AGE_ARGS+=(-r "$r")
  done
  tar -C "$OUT_DIR" -cf - avb.key ota.key avb_pkmd.bin ota.crt avb_pub.pem ota_pub.pem \
    | gzip -9 \
    | age "${AGE_ARGS[@]}" \
    | base64 -w 0 > "$OUT_DIR/tegu-avbroot-keys.age.b64"
  BYTES=$(wc -c < "$OUT_DIR/tegu-avbroot-keys.age.b64")
  echo "Encrypted base64 bundle size: ${BYTES} bytes (limit: 60000 bytes)"
  if (( BYTES > 60000 )); then
    echo "ERROR: encrypted bundle exceeds 60000 bytes!" >&2
    exit 1
  fi
fi

cat <<'EOF'

=== Next manual steps ===
1. Store tegu-avbroot-keys.age.b64 (encrypted to your Primary + Backup YubiKey age recipients)
   in your encrypted backup / secret store plus an offline encrypted USB.
2. Copy PUBLIC files only (avb_pkmd.bin, ota.crt, avb_pub.pem, ota_pub.pem) into KEYS_PUB_DIR.
3. Import BOTH keys into your YubiKey 5.7+ PIV slots (keys stay non-extractable inside hardware):
   - For automatic unattended updates on a dedicated plugged-in YubiKey (zero passphrases on disk):
       yubico-piv-tool -s 9c -a import-key --pin-policy=never --touch-policy=never -i avb.key
       yubico-piv-tool -s 9d -a import-key --pin-policy=never --touch-policy=never -i ota.key
   - For human-touch-required signing (set AUTO_SHIP=0 in mr-android.env):
       yubico-piv-tool -s 9c -a import-key --pin-policy=once --touch-policy=always -i avb.key
       yubico-piv-tool -s 9d -a import-key --pin-policy=once --touch-policy=always -i ota.key
   Import the same keys into your Backup YubiKey as well.
4. Shred and unmount the RAM directory containing raw avb.key and ota.key.
EOF
