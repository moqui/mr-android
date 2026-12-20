# `mr-android` — Change Catalog, Test Proof, Anti-Brick Proof, and Rollback Guide

This document catalogs every change `mr-android` makes to official GrapheneOS Android 17 Security Preview (`*01`) releases for Pixel 9a (`tegu`). It also records the verification results, anti-brick proof, and exact rollback steps to stock GrapheneOS.

---

## 1. Partition-Level Change Catalog (All 24 Partitions in `tegu-ota_update-2026121601.zip`)

`mr-android` is a rootless **binary repack** of official GrapheneOS releases using `avbroot --rootless`. It is not an AOSP source fork.

**20 of 24 partitions stay byte-for-byte identical to official GrapheneOS (`post-build=google/tegu/tegu:17/CP4A.261205.008.B2/2026121601`, `post-sdk-level=37`, `post-security-patch-level=2026-12-05`).**

| Partition | Status | Exact Change |
| --- | --- | --- |
| `abl` | Untouched (byte-identical) | Primary Android bootloader. Never modified. |
| `bl1` | Untouched (byte-identical) | Tensor G4 stage-1 bootloader. Never modified. |
| `bl2` | Untouched (byte-identical) | Tensor G4 stage-2 bootloader. Never modified. |
| `bl31` | Untouched (byte-identical) | ARM Trusted Firmware EL3. Never modified. |
| `pbl` | Untouched (byte-identical) | Pre-bootloader firmware. Never modified. |
| `tzsw` | Untouched (byte-identical) | TrustZone software. Never modified. |
| `ldfw` | Untouched (byte-identical) | Loadable firmware. Never modified. |
| `gcf` | Untouched (byte-identical) | Google chip firmware. Never modified. |
| `gsa` | Untouched (byte-identical) | Google Security Architecture firmware. Never modified. |
| `gsa_bl1` | Untouched (byte-identical) | GSA bootloader. Never modified. |
| `boot` | Untouched (byte-identical) | Linux kernel image. Never modified (`--rootless`). |
| `init_boot` | Untouched (byte-identical) | Generic ramdisk (`init`). Never modified (`--rootless`). |
| `dtbo` | Untouched (byte-identical) | Device tree overlays. Never modified. |
| `pvmfw` | Untouched (byte-identical) | Protected VM firmware. Never modified. |
| `vendor_kernel_boot` | Untouched (byte-identical) | Vendor kernel modules. Never modified. |
| `modem` | Untouched (byte-identical) | Baseband modem firmware. Never modified. |
| `product` | Untouched (byte-identical) | Product apps and configs. Never modified. |
| `system_dlkm` | Untouched (byte-identical) | System kernel modules. Never modified. |
| `vendor` | Untouched (byte-identical) | Pixel 9a HALs and vendor blobs. Never modified. |
| `vendor_dlkm` | Untouched (byte-identical) | Vendor kernel modules. Never modified. |
| `system_ext` | **Modified** | Injects 3–4 files under `/system_ext/` (table in Section 2). Rebuilds `ext4` hashtree footer. All 376 original entries stay byte-identical. |
| `system` | **Modified (1 file)** | Replaces `/system/etc/security/otacerts.zip` (`1,960` bytes at offset `631611392..631613352`) with your `ota.crt`, plus updated AVB hashtree and footer. Zero binaries, frameworks, or APEX files change. |
| `vendor_boot` | **Modified (1 file)** | Replaces recovery ramdisk `otacerts.zip` with your `ota.crt`, plus updated AVB hash footer. Zero drivers or DTBs change. |
| `vbmeta` | **Modified (metadata)** | Updates AVB descriptors for `system_ext`, `system`, and `vendor_boot`, then signs `vbmeta` with your `avb.key` (RSA-4096). All other descriptors stay identical. |

OTA wrapper metadata updated by `avbroot`:
- `META-INF/com/android/otacert` — replaced with your `ota.crt`.
- `payload_properties.txt` and `care_map.pb` — recomputed for the patched payload.
- Whole-zip CMS signature — signed with your `ota.key` (RSA-4096).

---

## 2. File-Level Change Catalog (Inside `/system_ext/`)

Every injected directory and file receives `uid=0`, `gid=0`, exact `0755`/`0644` permissions, deterministic `mtime` from the original superblock, and SELinux `security.selinux` xattrs resolved from the target image's own `plat_file_contexts` + `system_ext_file_contexts`.

| Path on Device | Mode | SELinux Label | Purpose |
| --- | --- | --- | --- |
| `/system_ext/priv-app/MrPhone/` | `0755` | `u:object_r:system_file:s0` | Directory for MR Phone privileged APK. |
| `/system_ext/priv-app/MrPhone/MrPhone.apk` | `0644` | `u:object_r:system_file:s0` | Signed MR Phone (`org.moqui.phone`) APK. Receives `FLAG_SYSTEM` and `FLAG_PRIVILEGED`. Later app updates install normally via `adb install -r` with the same signing key without rebuilding the OS. |
| `/system_ext/etc/permissions/privapp_whitelist_mrphone.xml` | `0644` | `u:object_r:system_file:s0` | Allowlists exactly 3 privileged permissions for `org.moqui.phone`: `MODIFY_PHONE_STATE`, `CONNECTIVITY_USE_RESTRICTED_NETWORKS`, `READ_PRIVILEGED_PHONE_STATE`. |
| `/system_ext/etc/permissions/android.hardware.telephony.ims.singlereg.xml` | `0644` | `u:object_r:system_file:s0` | **Optional.** Injected only if `scripts/phase-minus-1.sh` reports `pm has-feature android.hardware.telephony.ims.singlereg` is `false` on stock Pixel 9a. Declares `android.hardware.telephony.ims.singlereg`. |
| `/system_ext/overlay/MrUpdaterUrlOverlay/` | `0755` | `u:object_r:vendor_overlay_file:s0` | Directory for GrapheneOS Updater URL overlay. |
| `/system_ext/overlay/MrUpdaterUrlOverlay/MrUpdaterUrlOverlay.apk` | `0644` | `u:object_r:vendor_overlay_file:s0` | Static RRO targeting `app.seamlessupdate.client`. Overrides `string/url` to your HTTPS OTA endpoint (optional TLS pin-set with expiration is off by default). `resources.arsc` is `STORED` and 4-byte aligned. |

### Why No Other OS Components Change
- **PermissionController / `SmsRoleBehavior`:** Verified in GrapheneOS `17-qpr2` source (`SmsRoleBehavior.java:53-56,123-131`) and proven live on Android 17 (SDK 37) below. Stock Android automatically grants `PERFORM_IMS_SINGLE_REGISTRATION` and `ACCESS_RCS_USER_CAPABILITY_EXCHANGE` (`internal|role`) to any system app holding `android.app.role.SMS`.
- **APEX modules and SELinux policy:** Zero APEX modules are re-signed. Zero SELinux policies are altered.
- **GrapheneOS Security Preview (`*01`) patches:** Preserved 100% because every build starts from the official signed `tegu-ota_update-<YYYYMMDD01>.zip`.

---

## 3. Application Requirements (`org.moqui.phone`)

To pass Stage 1 gates and qualify for IMS Single Registration on Android 17, the `org.moqui.phone` APK must:
1. Request the 3 allowlisted privileged permissions (`MODIFY_PHONE_STATE`, `CONNECTIVITY_USE_RESTRICTED_NETWORKS`, `READ_PRIVILEGED_PHONE_STATE`) and both role permissions (`PERFORM_IMS_SINGLE_REGISTRATION`, `ACCESS_RCS_USER_CAPABILITY_EXCHANGE`).
2. Declare all 4 Android SMS-role components, including `android.intent.category.DEFAULT` on the `SENDTO` `smsto:` activity.
3. Package uncompressed native libraries and DEX (`jniLibs.useLegacyPackaging = false`, `dex.useLegacyPackaging = false`) for `/system_ext/priv-app/` installation.
4. Keep any runtime `CarrierConfigManager.overrideConfig(...)` single-registration toggle opt-in with a one-tap revert control.
5. Sign every release with the exact certificate pinned in `EXPECTED_MRPHONE_CERT`.

---

## 4. Test Matrix and Verification Results

### A. Real Pixel 9a (`tegu`) Official GrapheneOS Android 17 OTA Verification — PASSED

Tested against official upstream **`tegu-ota_update-2026121601.zip`** (`post-sdk-level=37`, `post-security-patch-level=2026-12-05`) via `scripts/dry-run-verify.sh` using the **real compiled `org.moqui.phone` `0.1.35-privapp` `arm64-v8a` APK** (`88 MiB`, `targetSdk=37`, `USE_PROBE_APK=0`, zero skip flags), plus Stage 1 idempotency, SDK guard, and Stage 2 Mode A (`SIGN_MODE=pkcs11` via SoftHSM2):

| Gate / Check | Result | Recorded Evidence |
| --- | --- | --- |
| Upstream GrapheneOS verification | **PASS** | `avbroot ota verify` with pinned `grapheneos-tegu-avb.avbpubkey` (SHA-256 `0508de44...89445b`) and `grapheneos-ota.crt`: `OK!` (0 warnings). |
| Metadata & SDK 37 guard | **PASS** | `OK: OTA metadata verified (2026121601, ts=1797388173, sdk=37, spl=2026-12-05)`. Negative test `EXPECTED_SDK_LEVEL=38` tripped guard and exited non-zero. |
| Stage 1 idempotency & lock | **PASS** | Second run exited cleanly with `Tag 2026121601 is already staged and awaiting signing (.stage1-ok). Exiting.` under `flock`. |
| Filesystem auto-detection | **PASS** | Detected `system=ext4`, `system_ext=ext4` (`shared_blocks`), no `/system_ext/overlay/config/config.xml` -> static RRO selected. |
| Gate 2: Real APK cert + privapp parity + SMS role | **PASS** | `MODE: REAL APK (versionName=0.1.35-privapp)`; required `EXPECTED_MRPHONE_CERT` checked; exact 3-permission match against Android 17 `framework-res.apk`; all 4 SMS-role components (including `CATEGORY_DEFAULT`) + both RCS role permissions verified. |
| Gate 2b: Updater RRO resource match | **PASS** | Located `system:/system/priv-app/Updater/Updater.apk` (`app.seamlessupdate.client`); `PASS: Updater RRO resources verified against app.seamlessupdate.client: matched=['string/url']`. `resources.arsc` `STORED`, 4-byte aligned (offset `672`). |
| Gate 3 & 4: Full filesystem tree-diff & `feature_incompat` | **PASS** | Verified **376 of 376** original entries byte-for-byte (SHA-256, xattrs, UID/GID, mode, mtime, nlink, symlinks, hardlinks), `+3 dirs`, `+3 files`, `feature_incompat 0x42 <= 0x42`. |
| Gate 5: `super` dynamic partition headroom | **PASS** | With real 88 MiB APK injected: `4248.8 MiB / 8132.0 MiB` in `google_dynamic_partitions` (`3883.2 MiB` free; `system_ext` delta `+87.53 MiB`). |
| Stage 2 Mode A: PKCS#11 hardware signing protocol | **PASS** | `SIGN_MODE=pkcs11` with `tools/yubikey-signing-helper.sh` and SoftHSM2 (`RSA-X-509`, RSA-4096 keys generated by `generate-keys-airgap.sh`): `avbroot ota patch --rootless` (`19.2s`) + `avbroot ota verify` (`OK!`, `14.7s`, all 24 partitions, 13 AVB descriptors, recovery `otacerts.zip`, `care_map.pb`). |

### B. Live Verified-Boot Android 17 OS Proof (`mr_android_17` AVD, SDK 37, Real MR Phone APK) — PASSED

Tested by injecting the **real compiled `org.moqui.phone` `0.1.35-privapp` `x86_64` APK** (`93 MiB`, `targetSdk=37`, `USE_PROBE_APK=0`) and same-key `0.1.36-privapp` v2 update APK into a cloned **Android 17 (`system-images;android-37.0;default;x86_64`)** AVD, dynamically parsing GPT (`vbmeta=2048+2048`, `super=4096+4931584`), recomputing AVB hashtrees and `vbmeta` (`Sha256Rsa4096`), cold-booting live, launching `org.moqui.phone`, and running `scripts/emulator-assert.sh` (exit code `0`):

| Live Android 17 Assertion | Result | Recorded Runtime Output |
| --- | --- | --- |
| Cold boot completes on Android 17 (SDK 37) | **PASS** | `sys.boot_completed=1`, `ro.build.version.sdk=37 (sdk_full=37.0)` |
| Custom `vbmeta` verified by `init` | **PASS** | `ro.boot.vbmeta.digest=50797f745a771ab362568cd450fd2ef773b0264afe5e7f64917cbc60e01d9d1f`, `ro.boot.vbmeta.size=6784` |
| `/system_ext` mounted read-only over `dm-verity` | **PASS** | `/dev/block/dm-2 /system_ext ext4 ro,seclabel,relatime 0 0` |
| SELinux Enforcing + privapp boot enforcement | **PASS** | `getenforce=Enforcing`, `ro.control_privapp_permissions=enforce`, zero SELinux AVC denials for injected paths/packages |
| Single-registration feature XML active | **PASS** | `pm has-feature android.hardware.telephony.ims.singlereg` = `true` |
| Real MR Phone installed in `/system_ext/priv-app/` | **PASS** | `pm path org.moqui.phone=package:/system_ext/priv-app/MrPhone/MrPhone.apk`, `PRIVILEGED`, `SYSTEM_EXT`, `versionCode=1035` |
| All 3 allowlisted privileged permissions granted | **PASS** | `MODIFY_PHONE_STATE`, `CONNECTIVITY_USE_RESTRICTED_NETWORKS`, `READ_PRIVILEGED_PHONE_STATE` all `granted=true` |
| Android 17 `SmsRoleBehavior` grants both RCS role permissions | **PASS** | After `cmd role add-role-holder --user 0 android.app.role.SMS org.moqui.phone`: `PERFORM_IMS_SINGLE_REGISTRATION` and `ACCESS_RCS_USER_CAPABILITY_EXCHANGE` both `granted=true, flags=[ GRANTED_BY_ROLE]` |
| Static RRO auto-discovered and active via `idmap2` | **PASS** | `[x] org.moqui.mrandroid.rrocheck` -> `cmd overlay lookup com.android.shell com.android.shell:string/app_label` = `Shell (mr-android)` |
| Same-key real APK update (`1035 -> 1036`) preserves all 5 permissions | **PASS** | `adb install -r` -> `versionName=0.1.36-privapp`, `UPDATED_SYSTEM_APP`, `PRIVILEGED`, SMS role kept, all 3 privileged + both `GRANTED_BY_ROLE` permissions still `granted=true` |
| Real MR Phone UI launches cleanly on Android 17 | **PASS** | Launched `org.moqui.phone` (`targetSdk=37`) in foreground; Chats / Contacts / Calls / Keypad UI rendered cleanly with zero crashes or SELinux AVCs |

*Source & production signing note:* The `--rcs-privapp` build changes and `SingleRegOverride`/`SipDelegateProbe` source live cleanly on branch `feature/ims-single-reg-privapp` (`06b5c3d`, based on `v0.1.34`) in `moqui/mr-phone`. The verification APKs above were signed with an ephemeral test keystore. Before flashing Pixel 9a, merge/tag that branch, build the `arm64-v8a` APK signed with your production release key, and pin its SHA-256 in `EXPECTED_MRPHONE_CERT`.

### C. Real Bugs Caught and Fixed During Verification

1. **Tightly packed `ext4` `shared_blocks` failure:** Fixed `inject-ext4` to grow the image (`resize2fs -f`) before `e2fsck -E unshare_blocks`, then shrink back cleanly with `resize2fs -M`.
2. **SMS role `CATEGORY_DEFAULT` check:** Tightened Gate 2 in `repack_and_verify.py` to require `android.intent.category.DEFAULT` on `activity(SENDTO + smsto)` after Android's `RoleController` rejected an activity lacking it.
3. **Hardcoded AVD GPT offsets:** Replaced hardcoded offsets with dynamic GPT header/entry parsing by partition name (`android-37.0` `super` is `4931584` sectors vs `3702784` on API 36).
4. **Missing `libykcs11.so` & non-interactive keygen:** Added `ykcs11` and `softhsm2` to `Containerfile`, added `-it` to `generate-keys-airgap.sh`, and mounted `KEYS_PUB_DIR` in Mode A.
5. **Updater RRO silent breakage & `pipefail` bug:** Added Gate 2b (`verify-updater-rro`) checking `aapt2 dump resources` against `app.seamlessupdate.client`, and avoided `grep -q` `SIGPIPE` under `set -o pipefail`.

### D. Remaining Hardware-Only Checks (Run on Pixel 9a Before First Flash)

The emulator cannot emulate Pixel 9a's Tensor G4 bootloader or cellular baseband. Before flashing `mr-android`:
1. Run `./scripts/phase-minus-1.sh` on stock Pixel 9a (read-only, zero wipe, saves outside the repo with `umask 077`): verifies `sys.oem_unlock_allowed=1`, bootloader lock state, `android.hardware.telephony.ims.singlereg`, Updater package path and current URL resource, active SIM/baseband IMS capabilities, and baseline VoLTE/VoWiFi state.
2. Follow [INSTALL.md](INSTALL.md): verify boot, Wi-Fi, voice, SMS, and Updater while the bootloader is **unlocked**, then lock and verify `ro.boot.verifiedbootstate=yellow`.

---

## 5. Anti-Brick Proof (Why This Cannot Hard-Brick Your Pixel 9a)

A permanent hardware brick on a Pixel requires corrupting the low-level bootloader chain (`bl1`, `bl2`, `bl31`, `abl`, `pbl`, `gsa`) or locking the bootloader onto an unbootable image with `OEM unlocking` turned off. `mr-android` eliminates both risks across 8 layers:

1. **Zero bootloader or firmware changes:** All 10 bootloader/firmware partitions (`abl`, `bl1`, `bl2`, `bl31`, `pbl`, `tzsw`, `ldfw`, `gcf`, `gsa`, `gsa_bl1`), `boot`, `init_boot`, `dtbo`, and `modem` are copied byte-for-byte from official GrapheneOS. Fastboot mode always works.
2. **Zero `system_server` privapp crash:** Android (`ro.control_privapp_permissions=enforce`) crashes on boot if a priv-app requests a privileged permission missing from its allowlist. Gate 2 parses the exact target `framework-res.apk` and aborts unless the allowlist matches 1-to-1.
3. **Zero `super` partition overflow:** Gate 5 verifies `google_dynamic_partitions` size before signing (`3,883.2 MiB` free headroom on `tegu` with the real 88 MiB APK injected).
4. **Zero broken SELinux labels or metadata:** Gate 3 verifies every pre-existing file, directory, xattr, hardlink, symlink, UID/GID, mode, and mtime byte-for-byte, and enforces `feature_incompat <= original`.
5. **Cryptographic pre-flash gate:** `avbroot ota verify` verifies every partition hash, AVB descriptor, signature, recovery `otacerts.zip`, and `care_map.pb` before any OTA is published or flashed.
6. **A/B seamless slot rollback (subsequent OTAs):** After initial install, every OTA flashes to the inactive slot (`_a` or `_b`). If a new slot fails to boot, the bootloader falls back to the last working slot. *(Note: On initial install, the inactive slot still holds stock GrapheneOS signed with GrapheneOS's key, so initial-install recovery relies on Fastboot + unlock while `OEM unlocking` is enabled.)*
7. **Unlocked boot verification before relocking:** During initial install, you verify boot and cellular connectivity while unlocked before running `fastboot flashing lock`.
8. **`OEM unlocking` kept ON:** Keep **Developer options -> OEM unlocking** enabled. You can always hold `Volume Down + Power`, enter Fastboot, unlock, and restore stock GrapheneOS.

### Hardware-Only Risk Boundary
- **Proven now:** Partition integrity, Android 17 (SDK 37) AVB Verified Boot, read-only `dm-verity` mount, SELinux Enforcing, `ro.control_privapp_permissions=enforce` boot, `SmsRoleBehavior` RCS permission grant, static RRO `idmap2` override, Updater RRO target resource match, PKCS#11 Mode A signing protocol, and same-key APK updates.
- **Only real Pixel 9a hardware can test:** Live cellular carrier IMS `SipDelegate` acceptance and baseband behavior when `KEY_IMS_SINGLE_REGISTRATION_REQUIRED_BOOL` is toggled. Because that toggle is runtime-only (not baked into the OS), a carrier incompatibility cannot break OS boot and reverts cleanly without reflashing.

---

## 6. Reversibility and Rollback Proof

### Option A: Zero-Wipe Runtime Revert of IMS Single Registration
Because the carrier override uses the non-persistent 2-argument `CarrierConfigManager.overrideConfig(subId, bundle)`:
1. Open MR Phone -> **IMS Single-Reg Probe** -> tap **Revert Override** (calls `overrideConfig(subId, null)` and clears the opt-in flag).
2. Reboot the phone (`adb reboot`) so the carrier config reloads cleanly with zero app data loss.

*(Emergency fallback: `adb shell pm clear org.moqui.phone && adb reboot` also clears the opt-in flag, but **wipes MR Phone app data**.)*

### Option B: Complete Rollback to 100% Stock GrapheneOS
`mr-android` never touches hardware fuses or anti-rollback counters beyond GrapheneOS's own version. Returning to 100% stock GrapheneOS takes 5 steps (unlocking and locking wipe `/data`, so back up first):

1. Back up user data (Seedvault or offline backup).
2. Confirm **Developer options -> OEM unlocking** is enabled.
3. Reboot to bootloader (`adb reboot bootloader` or hold `Volume Down + Power`).
4. Unlock the bootloader and erase your custom AVB key:
   ```bash
   fastboot flashing unlock
   fastboot erase avb_custom_key
   ```
5. Flash the official GrapheneOS factory image for `tegu` from [grapheneos.org/install/web](https://grapheneos.org/install/web) or `grapheneos.org/install/cli`, verify boot, then lock the bootloader:
   ```bash
   fastboot flashing lock
   ```
After Step 5, the phone is cryptographically identical to a fresh stock GrapheneOS install with GrapheneOS's official AVB key.
