# Installing `mr-android` on Pixel 9a (`tegu`)

`mr-android` is a rootless binary repack of official GrapheneOS Android 17 (`*01`) releases. Follow these steps in order. Do not skip any check.

## Safety Rules

- An **unlocked** bootloader does not verify your custom AVB key. Only **locking** tests it.
- Keep **Developer Options -> OEM unlocking** turned ON after install. If OEM unlocking is OFF and a locked boot fails, you have no clean fastboot recovery.
- Unlocking and locking both wipe `/data`. Back up your phone first.

## Prerequisites

- Pixel 9a (`tegu`) running stock GrapheneOS Android 17 with USB debugging enabled.
- Repacked and verified OTA zip (`tegu-ota_update-<TAG>.zip`) that passed `avbroot ota verify`.
- Your public AVB key file `avb_pkmd.bin` and its recorded SHA-256 hash from `PUBLIC_SHA256SUMS` / `ledger.json`.
- `avbroot`, `adb`, and `fastboot` on the host machine.

## Installation Steps

1. **Back up all user data** from the phone (Seedvault or offline backup).

2. **Run Phase -1 pre-flight on the stock phone** (read-only, zero wipe):
   ```bash
   ./scripts/phase-minus-1.sh
   ```
   Confirm `sys.oem_unlock_allowed=1`. If it is not `1`, open **Settings -> System -> Developer options** and enable **OEM unlocking**.

3. **Verify your `avb_pkmd.bin` fingerprint** before touching the device:
   ```bash
   sha256sum avb_pkmd.bin
   ```
   Confirm the hash matches `your_avb_custom_key_sha256` recorded during key generation.

4. **Extract fastboot partition images from the verified OTA zip**:
   ```bash
   mkdir -p /tmp/mr-android-flash
   avbroot ota extract --input tegu-ota_update-<TAG>.zip --fastboot --all --directory /tmp/mr-android-flash
   ```

5. **Reboot to bootloader and unlock** (wipes `/data`):
   ```bash
   adb reboot bootloader
   fastboot flashing unlock
   ```
   Confirm unlock on the phone screen.

6. **Flash all partitions and return to bootloader**:
   ```bash
   ANDROID_PRODUCT_OUT=/tmp/mr-android-flash fastboot flashall --skip-reboot
   fastboot reboot-bootloader
   ```

7. **Flash your custom AVB public key**:
   ```bash
   fastboot erase avb_custom_key
   fastboot flash avb_custom_key avb_pkmd.bin
   ```

8. **Boot while unlocked and verify basic functionality**:
   ```bash
   fastboot reboot
   ```
   Wait for Android to boot. Verify Wi-Fi, cellular voice, SMS, and that `org.moqui.phone` is present in `/system_ext/priv-app/`. Do not relock if anything fails to boot.

9. **Lock the bootloader** (wipes `/data` and activates hardware Verified Boot against your custom key):
   ```bash
   adb reboot bootloader
   fastboot flashing lock
   ```
   Confirm lock on the phone screen, then reboot.

10. **Verify locked Verified Boot state and enable Security Preview updates**:
    - On boot, confirm the yellow Verified Boot screen appears with your key fingerprint.
    - Enable USB debugging and run:
      ```bash
      adb shell getprop ro.boot.verifiedbootstate
      adb shell getprop ro.boot.vbmeta.public_key_digest
      adb shell cmd overlay lookup app.seamlessupdate.client app.seamlessupdate.client:string/url
      ```
    - Confirm `ro.boot.verifiedbootstate` is `yellow`.
    - If `ro.boot.vbmeta.public_key_digest` is present, confirm it matches `sha256sum avb_pkmd.bin`.
    - Confirm the Updater URL lookup returns your private HTTPS OTA endpoint.
    - Open **Settings -> System -> System update** and turn ON **Receive security preview releases**.
    - Keep **Developer options -> OEM unlocking** turned ON.

## Rollback to 100% Stock GrapheneOS

See [CHANGE-CATALOG-AND-SAFETY-PROOF.md](CHANGE-CATALOG-AND-SAFETY-PROOF.md) Section 6 for the runtime revert and full stock GrapheneOS restore procedure.
