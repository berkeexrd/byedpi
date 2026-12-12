# One-click Android ARM64 Rust JNI + APK builder (uses Android SDK/NDK + Studio JBR)
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$sdkDir = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }
$ndkDir = Get-ChildItem "$sdkDir\ndk" | Sort-Object Name -Descending | Select-Object -First 1
if (-not $ndkDir) { throw "Android NDK bulunamadı: $sdkDir\ndk" }

$ndkBin = "$($ndkDir.FullName)\toolchains\llvm\prebuilt\windows-x86_64\bin"
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = "$ndkBin\aarch64-linux-android29-clang.cmd"
$env:CC_aarch64_linux_android = "$ndkBin\aarch64-linux-android29-clang.cmd"
$env:AR_aarch64_linux_android = "$ndkBin\llvm-ar.exe"

Write-Host "[1/3] Rust ARM64 (aarch64-linux-android) derleniyor..." -ForegroundColor Cyan
Push-Location $repoRoot
try {
    cargo build --release -p byedpi-ffi --target aarch64-linux-android
} finally {
    Pop-Location
}

Write-Host "[2/3] libbyedpi_ffi.so kopyalanıyor..." -ForegroundColor Cyan
$jniOut = "$PSScriptRoot\app\src\main\jniLibs\arm64-v8a"
New-Item -ItemType Directory -Force -Path $jniOut | Out-Null
Copy-Item "$repoRoot\target\aarch64-linux-android\release\libbyedpi_ffi.so" "$jniOut\libbyedpi_ffi.so" -Force

# Ensure local.properties points to SDK
$escapedSdk = $sdkDir.Replace("\", "\\")
Set-Content -Path "$PSScriptRoot\local.properties" -Value "sdk.dir=$escapedSdk" -Encoding ASCII

# Find cached Gradle binary & JDK 17/21
$javaHome = if (Test-Path "C:\Program Files\Android\Android Studio\jbr") {
    "C:\Program Files\Android\Android Studio\jbr"
} else {
    $env:JAVA_HOME
}
$env:JAVA_HOME = $javaHome
$gradleBat = Get-ChildItem "$env:USERPROFILE\.gradle\wrapper\dists\gradle-8.*\*\gradle-*\bin\gradle.bat" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $gradleBat) {
    throw "Gradle 8.x bulunamadı. Android Studio ile 'android' klasörünü açıp APK derleyebilirsiniz."
}

Write-Host "[3/3] Android APK derleniyor (assembleDebug)..." -ForegroundColor Cyan
Push-Location $PSScriptRoot
try {
    & $gradleBat.FullName assembleDebug --no-daemon
} finally {
    Pop-Location
}

$apk = "$PSScriptRoot\app\build\outputs\apk\debug\app-debug.apk"
if (Test-Path $apk) {
    Write-Host "APK HAZIR: $apk" -ForegroundColor Green
}
