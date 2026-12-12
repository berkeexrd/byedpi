#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo ndk -t arm64-v8a -t armeabi-v7a -o ./android/app/src/main/jniLibs build --release -p byedpi-ffi
echo "Android JNI kütüphaneleri hazır: android/app/src/main/jniLibs"
