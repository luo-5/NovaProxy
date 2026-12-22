# build-android.ps1 - Cross-compile Android Rust targets & build single-ABI or universal APK on Windows
[CmdletBinding()]
param(
    [switch]$Release,
    [switch]$SkipCoreDownload,
    [ValidateSet("arm64", "universal")]
    [string]$Abi = "arm64",
    [ValidateSet("lite", "full")]
    [string]$CoreMode = "lite",
    [switch]$LocalDebugSign
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = $PSScriptRoot }
$projectRoot = (Get-Item -Path $scriptDir).Parent.FullName
Set-Location $projectRoot

if (-not $env:JAVA_HOME) { $env:JAVA_HOME = Join-Path $env:USERPROFILE "android-dev\jdk-17.0.20+8" }
if (-not $env:ANDROID_HOME) { $env:ANDROID_HOME = Join-Path $env:USERPROFILE "android-dev\android-sdk" }
$env:ANDROID_SDK_ROOT = $env:ANDROID_HOME
if (-not $env:NDK_HOME) { $env:NDK_HOME = Join-Path $env:ANDROID_HOME "ndk\28.2.13676358" }
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = "$env:USERPROFILE\.cargo\target_novaproxy" }

$ndkBin = Join-Path $env:NDK_HOME "toolchains\llvm\prebuilt\windows-x86_64\bin"
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$env:PATH = "$($env:JAVA_HOME)\bin;$ndkBin;$(Join-Path $env:ANDROID_HOME 'platform-tools');$cargoBin;$env:PATH"

$env:CC_aarch64_linux_android = Join-Path $ndkBin "aarch64-linux-android24-clang.cmd"
$env:CXX_aarch64_linux_android = Join-Path $ndkBin "aarch64-linux-android24-clang++.cmd"
$env:AR_aarch64_linux_android = Join-Path $ndkBin "llvm-ar.exe"
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $env:CC_aarch64_linux_android

$env:CC_x86_64_linux_android = Join-Path $ndkBin "x86_64-linux-android24-clang.cmd"
$env:CXX_x86_64_linux_android = Join-Path $ndkBin "x86_64-linux-android24-clang++.cmd"
$env:AR_x86_64_linux_android = Join-Path $ndkBin "llvm-ar.exe"
$env:CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER = $env:CC_x86_64_linux_android

$env:CC_armv7_linux_androideabi = Join-Path $ndkBin "armv7a-linux-androideabi24-clang.cmd"
$env:CXX_armv7_linux_androideabi = Join-Path $ndkBin "armv7a-linux-androideabi24-clang++.cmd"
$env:AR_armv7_linux_androideabi = Join-Path $ndkBin "llvm-ar.exe"
$env:CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER = $env:CC_armv7_linux_androideabi

Write-Host "=== 1. Building Frontend Bundle ===" -ForegroundColor Cyan
pnpm build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not (Test-Path "src-tauri\gen\android\app\build.gradle.kts")) {
    Write-Host "=== 2. Initializing Tauri Android Project ===" -ForegroundColor Cyan
    pnpm tauri android init --ci --skip-targets-install
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "=== 3. Applying NovaProxy Android Manifest & Gradle Configuration ===" -ForegroundColor Cyan
$cfgArgs = @("scripts/configure-android.mjs")
if ($Release -and $LocalDebugSign) { $cfgArgs += "--local-debug-sign-release" }
node @cfgArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipCoreDownload) {
    if ($Abi -eq "arm64") {
        Write-Host "=== 4. Fetching Android Proxy Cores (arm64, mode=$CoreMode) ===" -ForegroundColor Cyan
        ./scripts/fetch-cores.ps1 -Platform android -Arch arm64 -CoreMode $CoreMode
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        Write-Host "=== 4. Fetching Android Proxy Cores (arm64 + arm + x86_64, mode=$CoreMode) ===" -ForegroundColor Cyan
        ./scripts/fetch-cores.ps1 -Platform android -Arch arm64 -CoreMode $CoreMode
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        ./scripts/fetch-cores.ps1 -Platform android -Arch arm -CoreMode $CoreMode
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        ./scripts/fetch-cores.ps1 -Platform android -Arch amd64 -CoreMode $CoreMode
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}

$profileDir = if ($Release) { "release" } else { "debug" }
$cargoFlags = if ($Release) { @("--release", "--features", "tauri/custom-protocol") } else { @() }

Write-Host "=== 5. Cross-Compiling Rust Android Libraries ($Abi / $profileDir) ===" -ForegroundColor Cyan
Push-Location src-tauri
try {
    cargo build --target aarch64-linux-android --lib @cargoFlags; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if ($Abi -eq "universal") {
        cargo build --target armv7-linux-androideabi --lib @cargoFlags; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        cargo build --target x86_64-linux-android --lib @cargoFlags; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
} finally {
    Pop-Location
}

if ($Abi -eq "arm64") {
    # Clean stale non-arm64 Rust .so outputs so single-ABI local builds stay strictly isolated
    foreach ($staleAbi in @("armeabi-v7a", "x86_64", "x86")) {
        $staleSo = "src-tauri\gen\android\app\src\main\jniLibs\$staleAbi\libnovaproxy_lib.so"
        if (Test-Path $staleSo) { Remove-Item $staleSo -Force }
    }
}
New-Item -ItemType Directory -Force -Path "src-tauri\gen\android\app\src\main\jniLibs\arm64-v8a" | Out-Null
Copy-Item "$($env:CARGO_TARGET_DIR)\aarch64-linux-android\$profileDir\libnovaproxy_lib.so" "src-tauri\gen\android\app\src\main\jniLibs\arm64-v8a\libnovaproxy_lib.so" -Force
if ($Abi -eq "universal") {
    New-Item -ItemType Directory -Force -Path "src-tauri\gen\android\app\src\main\jniLibs\armeabi-v7a" | Out-Null
    New-Item -ItemType Directory -Force -Path "src-tauri\gen\android\app\src\main\jniLibs\x86_64" | Out-Null
    Copy-Item "$($env:CARGO_TARGET_DIR)\armv7-linux-androideabi\$profileDir\libnovaproxy_lib.so" "src-tauri\gen\android\app\src\main\jniLibs\armeabi-v7a\libnovaproxy_lib.so" -Force
    Copy-Item "$($env:CARGO_TARGET_DIR)\x86_64-linux-android\$profileDir\libnovaproxy_lib.so" "src-tauri\gen\android\app\src\main\jniLibs\x86_64\libnovaproxy_lib.so" -Force
}

$capProf = if ($Release) { "Release" } else { "Debug" }
$flavorCap = if ($Abi -eq "arm64") { "Arm64" } else { "Universal" }
$gradleTask = "assemble$flavorCap$capProf"

$abiListProp = if ($Abi -eq "arm64") { "arm64-v8a" } else { "arm64-v8a,armeabi-v7a,x86_64" }
$archListProp = if ($Abi -eq "arm64") { "arm64" } else { "arm64,arm,x86_64" }
$targetListProp = if ($Abi -eq "arm64") { "aarch64" } else { "aarch64,armv7,x86_64" }

$gradleArgs = @(
    $gradleTask,
    "-PabiList=$abiListProp",
    "-ParchList=$archListProp",
    "-PtargetList=$targetListProp",
    "-x", "rustBuildUniversal$capProf",
    "-x", "rustBuildArm64$capProf"
)
if ($Abi -eq "universal") {
    $gradleArgs += @("-x", "rustBuildArm$capProf", "-x", "rustBuildX86_64$capProf")
}

Write-Host "=== 6. Assembling APK ($gradleTask) ===" -ForegroundColor Cyan
Push-Location src-tauri\gen\android
try {
    .\gradlew.bat @gradleArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "=== Android Build Completed ===" -ForegroundColor Green
$apkOutDir = if ($Abi -eq "arm64") { "src-tauri\gen\android\app\build\outputs\apk\arm64" } else { "src-tauri\gen\android\app\build\outputs\apk\universal" }
Get-ChildItem $apkOutDir -Filter "*.apk" -Recurse | Select-Object FullName, @{N='MB';E={[math]::Round($_.Length/1MB,2)}}
