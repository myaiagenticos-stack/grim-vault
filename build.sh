#!/usr/bin/env bash
# GRIM VAULT manual Android build: aapt2 -> javac -> R8 (obfuscate) -> zipalign -> apksigner
set -euo pipefail
cd "$(dirname "$0")"
SDK="$PWD/toolchain/sdk"
BT="$SDK/build-tools/34.0.0"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
SRC="app/src/main/java/com/mirzacyberhub/grimvault"
OUT="$HOME/workspace/your_files/GRIM-Vault-v1.1.apk"
BUILD="$PWD/build"
rm -rf "$BUILD" && mkdir -p "$BUILD/classes" "$BUILD/dex" "$BUILD/res"

# --- signing key (created once, kept private; back this up to update the app later) ---
KS="$HOME/.grim-signing/grimvault.keystore"  # private, OUTSIDE project tree
if [ ! -f "$KS" ]; then
  PASS=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
  mkdir -p "$HOME/.grim-signing" && chmod 700 "$HOME/.grim-signing"
  printf '%s' "$PASS" > "$HOME/.grim-signing/keystore.pass" && chmod 600 "$HOME/.grim-signing/keystore.pass"
  keytool -genkeypair -keystore "$KS" -alias grimvault -keyalg RSA -keysize 4096 \
    -validity 10000 -storepass "$PASS" -keypass "$PASS" \
    -dname "CN=Mirza Cyber Hub, O=GRIM, C=PK" >/dev/null 2>&1
  echo ">> new signing key created"
fi
PASS=$(cat "$HOME/.grim-signing/keystore.pass")

# --- embed cert hash for in-app signature self-check ---
CERT_SHA=$(keytool -exportcert -keystore "$KS" -alias grimvault -storepass "$PASS" 2>/dev/null | sha256sum | cut -d' ' -f1)
cat > "$SRC/Sig.java" <<EOF
package com.mirzacyberhub.grimvault;

/** Signing-certificate SHA-256, injected by build.sh. Public value, not a secret. */
final class Sig {
    static final String CERT_SHA256 = "$CERT_SHA";
    private Sig() {}
}
EOF
echo ">> cert sha256 $CERT_SHA"

# --- resources + manifest ---
"$BT/aapt2" compile --dir app/src/main/res -o "$BUILD/res/res.zip"
"$BT/aapt2" link -o "$BUILD/unsigned.apk" -I "$ANDROID_JAR" \
  --manifest app/src/main/AndroidManifest.xml \
  --min-sdk-version 29 --target-sdk-version 34 \
  --version-code 2 --version-name 1.1 \
  "$BUILD/res/res.zip"

# --- compile ---
javac -encoding UTF-8 -source 17 -target 17 -cp "$ANDROID_JAR" -d "$BUILD/classes" "$SRC"/*.java
echo ">> javac ok"

# --- obfuscate + dex with R8 (fallback: plain d8) ---
cat > "$BUILD/rules.pro" <<'EOF'
-keep class com.mirzacyberhub.grimvault.MainActivity { <init>(); }
-keep class com.mirzacyberhub.grimvault.VaultProvider { <init>(); }
-dontwarn **
EOF
if [ ! -f toolchain/r8.jar ]; then
  curl -sL -o toolchain/r8.jar \
    https://dl.google.com/dl/android/maven2/com/android/tools/r8/8.5.35/r8-8.5.35.jar || true
fi
if java -cp toolchain/r8.jar com.android.tools.r8.R8 --release --min-api 29 --lib "$ANDROID_JAR" \
     --pg-conf "$BUILD/rules.pro" --output "$BUILD/dex" \
     $(find "$BUILD/classes" -name '*.class') 2>"$BUILD/r8.log"; then
  echo ">> R8 obfuscation ok"
else
  echo ">> R8 failed, falling back to d8 (see build/r8.log)"
  "$BT/d8" --min-api 29 --lib "$ANDROID_JAR" --output "$BUILD/dex" \
    $(find "$BUILD/classes" -name '*.class')
fi

# --- package, align, sign, verify ---
cd "$BUILD/dex" && zip -q ../unsigned.apk classes.dex && cd ../..
"$BT/zipalign" -p -f 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"
"$BT/apksigner" sign --ks "$KS" --ks-pass "pass:$PASS" --key-pass "pass:$PASS" \
  --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
  --out "$OUT" "$BUILD/aligned.apk"
"$BT/apksigner" verify --verbose "$OUT" | head -6
"$BT/aapt2" dump badging "$OUT" | head -8
"$BT/aapt2" dump permissions "$OUT"
ls -l "$OUT"
sha256sum "$OUT"
