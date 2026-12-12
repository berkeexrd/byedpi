#!/usr/bin/env bash
set -euo pipefail

# Builds pure-Rust aarch64-apple-ios static library + unsigned sideloadable ByeDPI-iOS.ipa
# Runs automatically on GitHub Actions (macos-15) or locally on any Mac with Xcode + XcodeGen.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[1/4] Building Rust static library for aarch64-apple-ios..."
cd "$REPO_ROOT"
rustup target add aarch64-apple-ios
cargo rustc --release -p byedpi-ffi --target aarch64-apple-ios --crate-type staticlib

mkdir -p "$SCRIPT_DIR/Libs"
cp "$REPO_ROOT/target/aarch64-apple-ios/release/libbyedpi_ffi.a" "$SCRIPT_DIR/Libs/libbyedpi_ffi.a"

echo "[2/4] Generating Xcode project via XcodeGen..."
cd "$SCRIPT_DIR"
xcodegen generate

echo "[3/4] Compiling iOS app + PacketTunnel extension (Release, iphoneos)..."
rm -rf "$SCRIPT_DIR/build"
xcodebuild \
  -project ByeDPI.xcodeproj \
  -scheme ByeDPI \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath "$SCRIPT_DIR/build/DerivedData" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  AD_HOC_CODE_SIGNING_ALLOWED=YES \
  build

echo "[4/4] Packaging ByeDPI-iOS.ipa..."
APP_PATH="$SCRIPT_DIR/build/DerivedData/Build/Products/Release-iphoneos/ByeDPI.app"
if [ ! -d "$APP_PATH" ]; then
  echo "ERROR: Built ByeDPI.app not found at $APP_PATH"
  exit 1
fi

mkdir -p "$SCRIPT_DIR/build/Payload"
cp -R "$APP_PATH" "$SCRIPT_DIR/build/Payload/ByeDPI.app"
cd "$SCRIPT_DIR/build"
zip -qr "ByeDPI-iOS.ipa" Payload

echo "SUCCESS: $SCRIPT_DIR/build/ByeDPI-iOS.ipa"
ls -lh "$SCRIPT_DIR/build/ByeDPI-iOS.ipa"
