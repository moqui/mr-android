# `mr-android` — Rootless Binary Repack of Official GrapheneOS Releases (`tegu`, Android 17)

`mr-android` is a host-agnostic, rootless **binary repack** of official GrapheneOS Android 17 Security Preview (`*01`) releases (`tegu-ota_update-<YYYYMMDD01>.zip`) using `avbroot --rootless`. It is **not** an AOSP source fork: 20 of 24 partitions stay byte-for-byte identical to GrapheneOS, preserving 100% of embargoed `*01` security patches with zero build lag while injecting a minimal `/system_ext/` overlay for privileged `org.moqui.phone` IMS Single Registration and a custom GrapheneOS Updater URL.

## Repository Layout
- `Containerfile` — Digest/commit-pinned OCI image `localhost/mr-android-repack:v1` (`debian:trixie-slim` pinned by SHA-256 digest, `avbroot 3.41.1` SSH-verified, Android Build-Tools `37.0.0`, `erofs-utils 1.9.4`, `e2fsprogs`/`libext2fs`, `age`, `opensc`, `ykcs11`, `softhsm2`).
- `tools/erofs-pax-repack/` — Userspace `ext4` and `EROFS` manifest walkers, injectors, and automated pre-sign gates (APK cert & privapp parity, SMS role components, Updater RRO resource check, full filesystem tree-diff, `feature_incompat`, and `super` headroom).
- `tools/yubikey-signing-helper.sh` — Mode A `avbroot --signing-helper` for PKCS#11 RSA-4096 hardware tokens (YubiKey 5.7+ PIV via `libykcs11.so`, testable with SoftHSM2).
- `overlay/` — `privapp_whitelist_mrphone.xml`, optional `android.hardware.telephony.ims.singlereg.xml`, and `updater-rro/build-rro.sh`.
- `scripts/phase-minus-1.sh` — Read-only stock Pixel 9a pre-flight checks (writes outside the repo with `umask 077`).
- `scripts/generate-keys-airgap.sh` — Interactive air-gapped 2-key RSA-4096 generation and `age`-encrypted backup bundle (`<= 64 KiB`).
- `scripts/stage1-repack.sh` — Automated dual-channel watcher, SDK 37 guard, upstream verify, `system_ext` repack, and all pre-sign gates (zero signing keys).
- `scripts/sign-and-ship.sh` — Stage 2 signing (`SIGN_MODE=pkcs11` default for YubiKey 5.7+ PIV hardware keys, `SIGN_MODE=age` for `age`-encrypted RAM-only bundles, or `SIGN_MODE=files` for dry-runs), `avbroot ota patch --rootless`, `avbroot ota verify`, monotonic timestamp check, atomic HTTPS OTA publish, and old-zip pruning.
- `scripts/auto-update.sh` — Hands-free end-to-end timer entrypoint: runs Stage 1 -> Stage 2 (`AUTO_SHIP=1` default) -> prunes old work dirs (`KEEP_RELEASES=2`).
- `scripts/dry-run-verify.sh` — End-to-end verification against official `tegu-ota_update-*01.zip` using ephemeral test keys.
- `scripts/build-emulator-test-image.sh` & `scripts/emulator-assert.sh` — Android 17 (`android-37.0`) Verified Boot AVD repack and runtime assertion suite.
- `deploy/` — `Caddyfile`, `mr-android.env.example`, and `systemd` 30-minute dual-channel timer/service units.
- `INSTALL.md` — Verified step-by-step Pixel 9a installation guide.
- `CHANGE-CATALOG-AND-SAFETY-PROOF.md` — Partition/file change catalog, live verification evidence, anti-brick proof, and rollback steps.

## Quick Start
1. Build the pinned container image (once as your non-root user on any Linux `x86_64` host):
   ```bash
   podman build -t localhost/mr-android-repack:v1 -f Containerfile .
   ```
2. Run zero-wipe pre-flight checks on your stock Pixel 9a:
   ```bash
   ./scripts/phase-minus-1.sh
   ```
3. Run an end-to-end dry-run against the latest official GrapheneOS Android 17 release (uses ephemeral keys, touches no phone):
   ```bash
   MRPHONE_APK=/path/to/mr-phone-arm64.apk ./scripts/dry-run-verify.sh
   ```
4. Generate your real 2 RSA-4096 keys once in RAM, import them onto your YubiKey 5.7+ PIV slots (`9c` and `9d`) so private keys never live on disk, and back up the `age`-encrypted bundle:
   ```bash
   ./scripts/generate-keys-airgap.sh /dev/shm/tegu-keys <yubikey-1-age-recipient> <yubikey-2-age-recipient>
   ```
   Copy only the 4 public files (`avb_pub.pem`, `ota_pub.pem`, `ota.crt`, `avb_pkmd.bin`) into `KEYS_PUB_DIR`, then shred `/dev/shm/tegu-keys`.
5. Clone this repo at `~/mr-android`, copy `deploy/mr-android.env.example` to `~/.config/mr-android/mr-android.env` (`chmod 0600`), populate your values, and enable the 30-minute automatic update timer:
   ```bash
   mkdir -p ~/.config/systemd/user
   cp ~/mr-android/deploy/grapheneos-tegu-watch.service ~/mr-android/deploy/grapheneos-tegu-watch.timer ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now grapheneos-tegu-watch.timer
   loginctl enable-linger "$USER"
   ```
   - With a dedicated plugged-in YubiKey imported using `--pin-policy=never --touch-policy=never` (`SIGN_MODE=pkcs11`, `YK_PIN_POLICY=never`, `AUTO_SHIP=1`), updates repack, sign inside the YubiKey hardware, verify, publish, and prune **100% automatically with zero private keys and zero passphrases on disk**.
   - With `--pin-policy=once --touch-policy=always`, set `AUTO_SHIP=0`: Stage 1 repacks and gates automatically every 30 minutes, and you run `sign-and-ship.sh <TAG>` with a physical YubiKey touch.
6. Follow [INSTALL.md](INSTALL.md) for initial flashing and locking.
