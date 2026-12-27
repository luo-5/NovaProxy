# Check the exact files included by Tauri before optional Authenticode signing.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RustTarget,
    [switch]$Installer
)

$ErrorActionPreference = "Stop"
$release = "src-tauri/target/$RustTarget/release"
$cores = "src-tauri/resources/cores"
if ($Installer) {
    $targets = @(Get-ChildItem "$release/bundle/nsis" -File -Filter "*.exe" | ForEach-Object { $_.FullName })
    if ($targets.Count -ne 1) { throw "Expected exactly one NSIS installer." }
    $required = $targets
} else {
    $targets = @("$release/novaproxy.exe", "$release/novaproxy-helper.exe", "$cores/novaproxy-helper.exe")
    $required = $targets + @("$cores/sing-box.exe", "$cores/wintun.dll")
}
foreach ($file in $required) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf) -or (Get-Item -LiteralPath $file).Length -eq 0) {
        throw "Missing or empty Windows release file: $file"
    }
}

$hasCert = -not [string]::IsNullOrWhiteSpace($env:WINDOWS_SIGN_CERT_BASE64)
$hasPass = -not [string]::IsNullOrWhiteSpace($env:WINDOWS_SIGN_CERT_PASSWORD)
if (-not ($hasCert -and $hasPass)) {
  if ($env:REQUIRE_DESKTOP_SIGNING -eq "true") {
    Write-Error "REQUIRE_DESKTOP_SIGNING=true but WINDOWS_SIGN_CERT_BASE64 / WINDOWS_SIGN_CERT_PASSWORD secrets are missing."
    exit 1
  }
  Write-Warning "Windows Authenticode signing secrets are not configured; continuing with unsigned desktop artifacts."
  exit 0
}
$pfxPath = Join-Path $env:RUNNER_TEMP "novaproxy-codesign.pfx"
try {
  $certBytes = [Convert]::FromBase64String($env:WINDOWS_SIGN_CERT_BASE64)
  [IO.File]::WriteAllBytes($pfxPath, $certBytes)
  $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
  if (-not $signtool) {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { $signtool = $cmd.Source }
  }
  if (-not $signtool) {
    throw "signtool.exe not found on runner."
  }
  foreach ($file in $targets) {
    Write-Host "Signing $file..."
    & $signtool sign /f $pfxPath /p $env:WINDOWS_SIGN_CERT_PASSWORD /fd SHA256 /tr https://timestamp.digicert.com /td SHA256 $file
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $file" }
    & $signtool verify /pa /v $file
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $file" }
  }
} finally {
  if (Test-Path $pfxPath) { Remove-Item -Force $pfxPath }
}
