# Builds libbyedpi_ffi.so for Android ARM64 & ARMv7 using cargo-ndk
# Prerequisites:
#   rustup target add aarch64-linux-android armv7-linux-androideabi
#   cargo install cargo-ndk
#   Android NDK installed (ANDROID_NDK_HOME set)

$ErrorActionPreference = "Stop"
Push-Location "$PSScriptRoot\.."
try {
    cargo ndk -t arm64-v8a -t armeabi-v7a -o .\android\app\src\main\jniLibs build --release -p byedpi-ffi
    Write-Host "Android JNI kütüphaneleri hazır: android\app\src\main\jniLibs" -ForegroundColor Green
} finally {
    Pop-Location
}
