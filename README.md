# 🛡 GRIM VAULT — Secret Locker for Android

![GRIM Vault](docs/preview.png)

**AES-256-GCM encrypted vault · fingerprint + 8-digit PIN · 5th wrong PIN = 24h lock · zero internet permission · 46 KB APK**

Part of the **GRIM ecosystem** by [Mirza Cyber Hub](https://github.com/myaiagenticos-stack) —
[GRIM](https://github.com/myaiagenticos-stack/grim) ·
[GRIM Network](https://github.com/myaiagenticos-stack/grim-network) ·
[RouterSploit 2026](https://github.com/myaiagenticos-stack/routersploit-2026) ·
[GRIM OSINT Hunter](https://github.com/myaiagenticos-stack/grim-osint-hunter)

Built for **Mirza Cyber Hub** · Tecno Spark 20 Pro+ (Android 14, Helio G99 Ultimate,
in-display fingerprint). Works on Android 10+ (API 29+), optimized for Android 14.

## Install
1. Download `GRIM-Vault-v1.1.apk` from [Releases](https://github.com/myaiagenticos-stack/grim-vault/releases) (only ~46 KB).
2. Tap it → allow "install unknown apps" for your file manager/browser once → Install.
3. Open GRIM VAULT → create your **8-digit PIN** → confirm → enable fingerprint.
4. Tap **＋ Import**, pick photos / videos / audio / any files. They are encrypted
   into the vault. Long-press any item for Share / Restore / Delete.

## Security design
- **AES-256-GCM** chunked encryption, unique random key per file, tamper +
  truncation detection on every chunk.
- Random 256-bit master key, wrapped two ways:
  - **PIN:** PBKDF2-HMAC-SHA256, 600,000 iterations, 32-byte salt.
  - **Fingerprint:** Android Keystore hardware key requiring strong biometric
    per use (CryptoObject); enrolling a new fingerprint invalidates it.
- **5th wrong PIN = 24-hour total lock** with countdown. Lock state is
  HMAC-signed with a non-exportable Keystore key (editing app data to reset
  the counter triggers the lock). Clock changes don't shorten it.
- **No internet permission at all.** No backup/cloud extraction, screenshots
  blocked (FLAG_SECURE), auto-lock on screen-off / 30s background, filenames
  encrypted in the index, intruder log of failed attempts.
- APK hardened: R8 obfuscation, signing-certificate self-check, anti-debug
  check, non-debuggable, no exported components except the launcher.

## Honest limits (read this)
- No APK is "impossible" to reverse-engineer — anyone claiming that is lying.
  Real protection = keys never exist inside the APK + strong encryption.
- **Forget the PIN and fingerprint stops working = data is unrecoverable.**
  That is by design; there is no backdoor and no recovery. Write the PIN
  somewhere safe offline.
- Unlock takes ~1 second on purpose (600k PBKDF2 rounds slow down guessing).
- Deleting originals after import works only where Android's picker grants
  delete permission; otherwise delete originals yourself from Gallery/Files.
- Clearing app data / uninstalling destroys the vault permanently.

## Features
6 premium AMOLED themes (Obsidian Emerald, Royal Violet, Crimson Noir,
Ocean Sapphire, Golden Onyx, Ghost Mono) · photo thumbnails · built-in
video/audio player · search + category filters · share/restore decrypted
copy on demand · change PIN · fingerprint on/off · intruder log.

## Build
`./build.sh` — manual pipeline aapt2 → javac → R8 → zipalign → apksigner.
Signing key lives in `~/.grim-signing/` OUTSIDE the repo (private — back it up;
updates must use the same key or Android will refuse them). Never commit it.
Crypto tests: `tests/` (20/20 pass — roundtrips, wrong PIN, tamper,
truncation, plaintext-leak, randomization).

ENGINEER THE IMPOSSIBLE ♾️
