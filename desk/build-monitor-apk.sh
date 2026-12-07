#!/usr/bin/env bash
# Offline SDK build for the dependency-free monitor module. Run from repository root.
set -euo pipefail
: "${ANDROID_HOME:?}" "${KEYSTORE:?}" "${PASSFILE:?}" "${APK_OUT:?}"
bt="$ANDROID_HOME/build-tools/35.0.0"; platform="$ANDROID_HOME/platforms/android-35/android.jar"
src=android/monitor/src/main; tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/classes" "$tmp/dex"
# Gradle normally adds the namespace to the merged manifest.
python3 - "$src/AndroidManifest.xml" "$tmp/AndroidManifest.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
ns='http://schemas.android.com/apk/res/android'; ET.register_namespace('android',ns)
t=ET.parse(sys.argv[1]); t.getroot().set('package','net.phonebox.monitor'); t.write(sys.argv[2],encoding='utf-8',xml_declaration=True)
PY
"$bt/aapt2" link -I "$platform" --manifest "$tmp/AndroidManifest.xml" --min-sdk-version 26 --target-sdk-version 35 --version-code 1 --version-name 0.1 -o "$tmp/raw.apk"
javac --release 8 -classpath "$platform" -d "$tmp/classes" "$src/java/net/phonebox/monitor/Monitor.java"
jar cf "$tmp/classes.jar" -C "$tmp/classes" .
"$bt/d8" --lib "$platform" --min-api 26 --output "$tmp/dex" "$tmp/classes.jar"
jar uf "$tmp/raw.apk" -C "$tmp/dex" classes.dex
"$bt/zipalign" -f 4 "$tmp/raw.apk" "$tmp/aligned.apk"
"$bt/apksigner" sign --ks "$KEYSTORE" --ks-key-alias desk --ks-pass "file:$PASSFILE" --out "$APK_OUT" "$tmp/aligned.apk"
"$bt/apksigner" verify --verbose --print-certs "$APK_OUT"
"$bt/aapt" dump badging "$APK_OUT"
