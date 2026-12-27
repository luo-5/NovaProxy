# fetch-cores.ps1 - Cross-platform core downloader for NovaProxy (Windows, Linux, macOS, Android)
[CmdletBinding()]
param(
    [ValidateSet("windows", "linux", "macos", "android")]
    [string]$Platform = "windows",
    [ValidateSet("amd64", "arm64", "arm")]
    [string]$Arch = "amd64",
    [ValidateSet("lite", "full")]
    [string]$CoreMode = "lite",
    [string]$TargetDir,
    [string]$LockFile
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = $PSScriptRoot }
$projectRoot = (Get-Item -Path $scriptDir).Parent.FullName

if (-not $TargetDir) {
    if ($Platform -eq "android") {
        $abi = switch ($Arch) {
            "arm64" { "arm64-v8a" }
            "arm"   { "armeabi-v7a" }
            default { "x86_64" }
        }
        $TargetDir = Join-Path $projectRoot "src-tauri\gen\android\app\src\main\jniLibs\$abi"
    } else {
        $TargetDir = Join-Path $projectRoot "src-tauri\resources\cores"
    }
}
if (-not $LockFile) {
    $LockFile = Join-Path $projectRoot "cores.lock.json"
}

if (-not (Test-Path -Path $TargetDir)) {
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
}

$TempDir = Join-Path $env:TEMP "novaproxy_cores_$(Get-Random)"
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

function ConvertTo-HashtableCompat {
    param([Parameter(ValueFromPipeline = $true)]$InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $ht = @{}
        foreach ($key in $InputObject.Keys) {
            $ht[[string]$key] = ConvertTo-HashtableCompat -InputObject $InputObject[$key]
        }
        return $ht
    }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $ht = @{}
        foreach ($prop in $InputObject.PSObject.Properties) {
            $ht[$prop.Name] = ConvertTo-HashtableCompat -InputObject $prop.Value
        }
        return $ht
    }
    if (($InputObject -is [System.Collections.IEnumerable]) -and -not ($InputObject -is [string])) {
        $arr = @()
        foreach ($item in $InputObject) {
            $arr += ,(ConvertTo-HashtableCompat -InputObject $item)
        }
        return $arr
    }
    return $InputObject
}

function Assert-SafeAssetFilename {
    param([Parameter(Mandatory = $true)][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) {
        throw "Unsafe GitHub Release asset name: empty value"
    }
    if ($Name.Contains("/") -or $Name.Contains("\") -or $Name.Contains(":") -or $Name.Contains("..")) {
        throw "Unsafe GitHub Release asset name rejected: $Name"
    }
    if ($Name -match '[\x00-\x1F\x7F]') {
        throw "Unsafe GitHub Release asset name containing control characters rejected: $Name"
    }
    if ((Split-Path -Leaf $Name) -ne $Name) {
        throw "Unsafe GitHub Release asset name rejected (path traversal check): $Name"
    }
    return $Name
}

if (-not (Test-Path -Path $LockFile)) {
    throw "Required core lockfile not found at $LockFile (fail-closed)"
}
try {
    $rawLockObj = Get-Content -Path $LockFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $lockData = ConvertTo-HashtableCompat -InputObject $rawLockObj
    if (-not ($lockData -is [System.Collections.IDictionary])) {
        throw "Lockfile root must be a JSON object"
    }
} catch {
    throw "Failed to parse core lockfile at $LockFile (fail-closed): $($_.Exception.Message)"
}

function Get-GitHubRelease {
    param([string]$Repo, [string]$Tag)
    $apiUrl = if ($Tag) { "https://api.github.com/repos/$Repo/releases/tags/$Tag" } else { "https://api.github.com/repos/$Repo/releases/latest" }
    $headers = @{ "User-Agent" = "NovaProxy-CoreFetcher" }
    if ($env:GITHUB_TOKEN) {
        $headers["Authorization"] = "Bearer $($env:GITHUB_TOKEN)"
    }
    $resp = Invoke-RestMethod -Uri $apiUrl -Headers $headers -TimeoutSec 20
    return $resp
}

function Verify-ReleaseAssetSha256 {
    param($Release, [string]$AssetName, [string]$ArchivePath)
    $targetLower = $AssetName.ToLowerInvariant()
    $excluded = @(".sig",".asc",".minisig",".pem",".pub",".sbom",".json",".zst",".gz",".zip",".exe",".deb",".rpm")
    $csAsset = $null
    foreach ($suf in @(".dgst",".sha256",".sha256sum",".sha256.txt")) {
        $csAsset = $Release.assets | Where-Object { $_.name.ToLowerInvariant() -eq "$targetLower$suf" } | Select-Object -First 1
        if ($csAsset) { break }
    }
    if (-not $csAsset) {
        $csAsset = $Release.assets | Where-Object {
            $ln = $_.name.ToLowerInvariant()
            $isExcl = $false
            foreach ($e in $excluded) { if ($ln.EndsWith($e)) { $isExcl = $true; break } }
            if ($isExcl) { return $false }
            ($ln -in @("checksums.txt","checksums","sha256sums","sha256sums.txt","sha256sum.txt","sha256.txt")) -or (
                ($ln.Contains("sha256") -or $ln.Contains("checksum")) -and
                -not ($ln -match "\.(tar\.|zip|gz|deb|rpm)|amd64|x86|arm64|aarch64|386|windows|linux|darwin")
            )
        } | Select-Object -First 1
    }
    $targetAsset = $Release.assets | Where-Object { $_.name -ceq $AssetName } | Select-Object -First 1
    $apiHash = $null
    if ($targetAsset.digest -is [string] -and $targetAsset.digest -cmatch '\Asha256:([0-9a-fA-F]{64})\z') {
        $apiHash = $Matches[1].ToUpperInvariant()
    }
    if (-not $csAsset) {
        if ($apiHash) {
            $expected = $apiHash
            $actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($actual -ne $expected) {
                throw "SHA-256 mismatch (API digest) for ${AssetName}: expected $expected, got $actual"
            }
            Write-Host "  -> Verified SHA-256 via GitHub API digest ($AssetName): $actual" -ForegroundColor DarkGreen
            return
        }
        throw "Official SHA-256 checksum asset and API digest missing for $AssetName (fail-closed)"
    }
    $safeAssetName = Assert-SafeAssetFilename -Name $AssetName
    $csPath = Join-Path $TempDir "$safeAssetName.checksum.txt"
    Invoke-WebRequest -Uri $csAsset.browser_download_url -OutFile $csPath
    $expected = $null
    $sawFilenameEntry = $false
    $dgstCandidate = $null
    $targetNormalized = $targetLower.Replace('\', '/')
    foreach ($rawLine in (Get-Content -Path $csPath)) {
        $line = $rawLine.Trim()
        if (-not $line) { continue }
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $fname = $Matches[2].Trim().Replace('\', '/').ToLowerInvariant()
            if ($fname) {
                $sawFilenameEntry = $true
                if ($fname -eq $targetNormalized -or $fname.EndsWith("/$targetNormalized")) {
                    $expected = $Matches[1].ToUpperInvariant()
                    break
                }
                continue
            }
        }
        if (-not $dgstCandidate -and $line -match '^(?:SHA2-256|SHA256)\s*=\s*([0-9a-f]{64})$') {
            $dgstCandidate = $Matches[1].ToUpperInvariant()
        }
    }
    if (-not $expected -and -not $sawFilenameEntry) {
        $expected = $dgstCandidate
    }
    if (-not $expected) {
        throw "No valid SHA-256 digest found for $AssetName in $($csAsset.name)"
    }
    if ($apiHash -and $apiHash -ne $expected) {
        throw "Checksum asset and API digest disagree for $AssetName"
    }
    $actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for ${AssetName}: expected $expected, got $actual"
    }
    Write-Host "  -> Verified SHA-256 ($AssetName): $actual" -ForegroundColor DarkGreen
}

function Expand-GzipFile {
    param([string]$SourceGz, [string]$DestFile)
    $inStream = [System.IO.File]::OpenRead($SourceGz)
    try {
        $gzStream = New-Object System.IO.Compression.GzipStream($inStream, [System.IO.Compression.CompressionMode]::Decompress)
        try {
            $outStream = [System.IO.File]::Create($DestFile)
            try {
                $gzStream.CopyTo($outStream)
            } finally {
                $outStream.Dispose()
            }
        } finally {
            $gzStream.Dispose()
        }
    } finally {
        $inStream.Dispose()
    }
}

function Get-OutputBinaryName {
    param([string]$BaseName)
    if ($Platform -eq "windows") {
        return "$BaseName.exe"
    }
    if ($Platform -eq "android") {
        switch ($BaseName) {
            "sing-box" { return "libsingbox.so" }
            "mihomo"   { return "libmihomo.so" }
            "xray"     { return "libxray.so" }
        }
    }
    return $BaseName
}

Write-Host "=== Fetching NovaProxy Core Binaries ($Platform/$Arch, mode=$CoreMode -> $TargetDir) ===" -ForegroundColor Cyan

$includeMihomo = ($CoreMode -eq "full")
$includeXray = ($CoreMode -eq "full") -or ($Platform -eq "android")

# 1. sing-box
Write-Host "[1/3] Processing sing-box..." -ForegroundColor Yellow
$sbPin = if ($lockData["sing-box"] -and $lockData["sing-box"].version) { [string]$lockData["sing-box"].version } else { $null }
$singboxRelease = Get-GitHubRelease -Repo "SagerNet/sing-box" -Tag $sbPin
$sbOs = if ($Platform -eq "macos") { "darwin" } else { $Platform }
$sbExt = if ($Platform -eq "windows") { "zip" } else { "tar\.gz" }
$sbPattern = "^sing-box-.*-$sbOs-$Arch\.$sbExt$"
$sbAsset = $singboxRelease.assets | Where-Object { $_.name -match $sbPattern } | Select-Object -First 1
if (-not $sbAsset) {
    throw "No sing-box asset matched $sbPattern"
}
$safeSbName = Assert-SafeAssetFilename -Name $sbAsset.name
$sbArchive = Join-Path $TempDir $safeSbName
Write-Host "Downloading $($sbAsset.name)..."
Invoke-WebRequest -Uri $sbAsset.browser_download_url -OutFile $sbArchive
Verify-ReleaseAssetSha256 -Release $singboxRelease -AssetName $sbAsset.name -ArchivePath $sbArchive
$sbExtract = Join-Path $TempDir "sb_extract"
New-Item -ItemType Directory -Path $sbExtract -Force | Out-Null
if ($sbAsset.name.EndsWith(".zip")) {
    Expand-Archive -Path $sbArchive -DestinationPath $sbExtract -Force
} else {
    tar -xzf $sbArchive -C $sbExtract
}
$sbSrcName = if ($Platform -eq "windows") { "sing-box.exe" } else { "sing-box" }
$sbBin = Get-ChildItem -Path $sbExtract -Filter $sbSrcName -Recurse | Select-Object -First 1
if (-not $sbBin) {
    throw "Executable $sbSrcName not found in $($sbAsset.name)"
}
$sbDest = Join-Path $TargetDir (Get-OutputBinaryName "sing-box")
Copy-Item -Path $sbBin.FullName -Destination $sbDest -Force
Write-Host "  -> Saved $sbDest ($($singboxRelease.tag_name))" -ForegroundColor Green
if (($Platform -eq "windows") -and ($Arch -eq "amd64")) {
    $lockData["sing-box"] = @{
        version = $singboxRelease.tag_name
        sha256  = (Get-FileHash -Path $sbDest -Algorithm SHA256).Hash
        url     = $sbAsset.browser_download_url
    }
}

# 2. mihomo (bundled in full mode; optional on-demand download on desktop lite installs)
if ($includeMihomo) {
Write-Host "[2/3] Processing mihomo..." -ForegroundColor Yellow
$miPin = if ($lockData["mihomo"] -and $lockData["mihomo"].version) { [string]$lockData["mihomo"].version } else { $null }
$mihomoRelease = Get-GitHubRelease -Repo "MetaCubeX/mihomo" -Tag $miPin
$miPatterns = switch ("$Platform`:$Arch") {
    "windows:amd64" { @("^mihomo-windows-amd64-compatible-v.*\.zip$", "^mihomo-windows-amd64-v.*\.zip$") }
    "windows:arm64" { @("^mihomo-windows-arm64-v.*\.zip$", "^mihomo-windows-arm64-.*\.zip$") }
    "macos:arm64"   { @("^mihomo-darwin-arm64-v.*\.gz$") }
    "macos:amd64"   { @("^mihomo-darwin-amd64-compatible-v.*\.gz$", "^mihomo-darwin-amd64-v1\.1.*\.gz$") }
    "linux:amd64"   { @("^mihomo-linux-amd64-compatible-v.*\.gz$", "^mihomo-linux-amd64-v1\.1.*\.gz$") }
    "linux:arm64"   { @("^mihomo-linux-arm64-v.*\.gz$") }
    "android:arm64" { @("^mihomo-android-arm64-v8-v.*\.gz$") }
    "android:arm"   { @("^mihomo-android-armv7-.*\.gz$") }
    "android:amd64" { @("^mihomo-android-amd64-v.*\.gz$") }
}
$miAsset = $null
foreach ($pat in $miPatterns) {
    $miAsset = $mihomoRelease.assets | Where-Object { $_.name -match $pat } | Select-Object -First 1
    if ($miAsset) { break }
}
if (-not $miAsset) {
    throw "No mihomo asset matched $Platform/$Arch"
}
$safeMiName = Assert-SafeAssetFilename -Name $miAsset.name
$miArchive = Join-Path $TempDir $safeMiName
Write-Host "Downloading $($miAsset.name)..."
Invoke-WebRequest -Uri $miAsset.browser_download_url -OutFile $miArchive
Verify-ReleaseAssetSha256 -Release $mihomoRelease -AssetName $miAsset.name -ArchivePath $miArchive
$miDest = Join-Path $TargetDir (Get-OutputBinaryName "mihomo")
if ($miAsset.name.EndsWith(".zip")) {
    $miExtract = Join-Path $TempDir "mi_extract"
    New-Item -ItemType Directory -Path $miExtract -Force | Out-Null
    Expand-Archive -Path $miArchive -DestinationPath $miExtract -Force
    $miBin = Get-ChildItem -Path $miExtract -Filter "*.exe" -Recurse | Select-Object -First 1
    if (-not $miBin) { throw "mihomo executable missing in $($miAsset.name)" }
    Copy-Item -Path $miBin.FullName -Destination $miDest -Force
} else {
    Expand-GzipFile -SourceGz $miArchive -DestFile $miDest
}
Write-Host "  -> Saved $miDest ($($mihomoRelease.tag_name))" -ForegroundColor Green
if (($Platform -eq "windows") -and ($Arch -eq "amd64")) {
    $lockData["mihomo"] = @{
        version = $mihomoRelease.tag_name
        sha256  = (Get-FileHash -Path $miDest -Algorithm SHA256).Hash
        url     = $miAsset.browser_download_url
    }
}
} else {
    Write-Host "[2/3] Skipping mihomo in lite mode (desktop supports on-demand SHA-256 download)." -ForegroundColor DarkGray
}

# 3. Xray-core (bundled on Android for W^X + REALITY/XHTTP; on-demand on desktop lite)
if ($includeXray) {
Write-Host "[3/3] Processing Xray-core..." -ForegroundColor Yellow
$xrPin = if ($lockData["xray"] -and $lockData["xray"].version) { [string]$lockData["xray"].version } else { $null }
$xrayRelease = Get-GitHubRelease -Repo "XTLS/Xray-core" -Tag $xrPin
$xrExact = switch ("$Platform`:$Arch") {
    "windows:amd64" { "Xray-windows-64.zip" }
    "windows:arm64" { "Xray-windows-arm64-v8a.zip" }
    "macos:arm64"   { "Xray-macos-arm64-v8a.zip" }
    "macos:amd64"   { "Xray-macos-64.zip" }
    "linux:amd64"   { "Xray-linux-64.zip" }
    "linux:arm64"   { "Xray-linux-arm64-v8a.zip" }
    "android:arm64" { "Xray-android-arm64-v8a.zip" }
    "android:arm"   { "Xray-android-arm.zip" }
    "android:amd64" { "Xray-android-amd64.zip" }
}
$xrAsset = $xrayRelease.assets | Where-Object { $_.name -eq $xrExact } | Select-Object -First 1
if (-not $xrAsset) {
    if (($Platform -eq "android") -and ($Arch -eq "arm")) {
        Write-Warning "No Xray asset matched $xrExact for android/arm; skipping."
    } else {
        throw "No Xray asset matched $xrExact"
    }
} else {
    $safeXrName = Assert-SafeAssetFilename -Name $xrAsset.name
    $xrArchive = Join-Path $TempDir $safeXrName
    Write-Host "Downloading $($xrAsset.name)..."
    Invoke-WebRequest -Uri $xrAsset.browser_download_url -OutFile $xrArchive
    Verify-ReleaseAssetSha256 -Release $xrayRelease -AssetName $xrAsset.name -ArchivePath $xrArchive
    $xrExtract = Join-Path $TempDir "xr_extract"
    New-Item -ItemType Directory -Path $xrExtract -Force | Out-Null
    Expand-Archive -Path $xrArchive -DestinationPath $xrExtract -Force
    $xrSrcName = if ($Platform -eq "windows") { "xray.exe" } else { "xray" }
    $xrBin = Get-ChildItem -Path $xrExtract -Filter $xrSrcName -Recurse | Select-Object -First 1
    if (-not $xrBin) {
        throw "Executable $xrSrcName not found in $($xrAsset.name)"
    }
    $xrDest = Join-Path $TargetDir (Get-OutputBinaryName "xray")
    Copy-Item -Path $xrBin.FullName -Destination $xrDest -Force
    Write-Host "  -> Saved $xrDest ($($xrayRelease.tag_name))" -ForegroundColor Green
    if (($Platform -eq "windows") -and ($Arch -eq "amd64")) {
        $lockData["xray"] = @{
            version = $xrayRelease.tag_name
            sha256  = (Get-FileHash -Path $xrDest -Algorithm SHA256).Hash
            url     = $xrAsset.browser_download_url
        }
    }
}
} else {
    Write-Host "[3/3] Skipping Xray-core in desktop lite mode (auto-downloads with SHA-256 verification on demand)." -ForegroundColor DarkGray
}

if ($Platform -eq "windows") {
    Write-Host "[4/4] Processing wintun.dll..." -ForegroundColor Yellow
    $wintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
    $wintunArchive = Join-Path $TempDir "wintun-0.14.1.zip"
    Write-Host "Downloading wintun-0.14.1.zip..."
    Invoke-WebRequest -Uri $wintunUrl -OutFile $wintunArchive
    $wintunExpectedSha256 = "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51"
    $wintunActualSha256 = (Get-FileHash -Path $wintunArchive -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($wintunActualSha256 -ne $wintunExpectedSha256) {
        throw "SHA-256 mismatch for wintun-0.14.1.zip: expected $wintunExpectedSha256, got $wintunActualSha256"
    }
    Write-Host "  -> Verified SHA-256 (wintun-0.14.1.zip): $wintunActualSha256" -ForegroundColor DarkGreen
    $wintunExtract = Join-Path $TempDir "wintun_extract"
    New-Item -ItemType Directory -Path $wintunExtract -Force | Out-Null
    Expand-Archive -Path $wintunArchive -DestinationPath $wintunExtract -Force
    $wintunSrc = Join-Path $wintunExtract "wintun\bin\$Arch\wintun.dll"
    if (-not (Test-Path -Path $wintunSrc)) {
        throw "wintun.dll not found at $wintunSrc"
    }
    $wintunDest = Join-Path $TargetDir "wintun.dll"
    Copy-Item -Path $wintunSrc -Destination $wintunDest -Force
    Write-Host "  -> Saved $wintunDest" -ForegroundColor Green
}

if (($Platform -eq "windows") -and ($Arch -eq "amd64")) {
    $lockJson = ($lockData | ConvertTo-Json -Depth 4) -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($LockFile, ($lockJson + "`n"), [System.Text.UTF8Encoding]::new($false))
    Write-Host "Updated cores lockfile (UTF-8 without BOM) at $LockFile" -ForegroundColor Cyan
}

Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Finished fetching cores cleanly." -ForegroundColor Green
