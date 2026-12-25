<#
.SYNOPSIS
  LanDrive Dual-Installer Compliant Build Script (SPEC Section 9.3 & CR-01)
  - Strictly enforces NO UPX / NO obfuscation.
  - Generates .syso PE metadata + icon + UAC/DPI manifest via goversioninfo before compilation.
  - Compiles Server & Server-Tray with Go 1.22+ and Client strictly with Go 1.20 (Windows 7 SP1 compatible).
  - Patches Inno Setup SetupLdr stubs to embed requireAdministrator UAC manifest directly so double-click works without Temp Error 5.
  - Downloads official signed WinFsp MSI and trimmed portable PostgreSQL 16 x64 binaries.
  - Compiles LanDrive-Server-Setup.exe and LanDrive-Client-Setup.exe via Inno Setup 6.
#>
param(
  [string]$ServerGoExe = "go",
  [string]$ClientGoExe = "go",
  [string]$GoversioninfoExe = "goversioninfo",
  [string]$IsccExe = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
  [switch]$SkipInstallers,
  [switch]$ClientOnly
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir  = Join-Path $RepoRoot "dist"
$CacheDir = Join-Path $RepoRoot "build_cache"

$VersionFile = Join-Path $RepoRoot "VERSION"
if ($ClientOnly -and (Test-Path (Join-Path $RepoRoot "CLIENT_VERSION"))) {
  $VersionFile = Join-Path $RepoRoot "CLIENT_VERSION"
}
if (-not (Test-Path $VersionFile)) { throw "Missing single-source VERSION file: $VersionFile" }
$AppVersion = (Get-Content $VersionFile -Raw).Trim()
if ($AppVersion -notmatch '^(\d+)\.(\d+)\.(\d+)$') {
  throw "Invalid VERSION format '$AppVersion' (expected Major.Minor.Patch)"
}
$VerMajor = [int]$Matches[1]
$VerMinor = [int]$Matches[2]
$VerPatch = [int]$Matches[3]

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null

Write-Host "=== [1/6] Syncing HD Server/Client Icons (Version: $AppVersion) ==="

$serverIco = Join-Path $RepoRoot "packaging\landrive-server.ico"
$clientIco = Join-Path $RepoRoot "packaging\landrive-client.ico"
$genIconsScript = Join-Path $PSScriptRoot "gen_icons.ps1"
if (Test-Path $genIconsScript) {
  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $genIconsScript -PackagingDir $PSScriptRoot
  if ($LASTEXITCODE -ne 0) { throw "gen_icons.ps1 failed with exit code $LASTEXITCODE" }
}
if (-not (Test-Path $serverIco)) { throw "Missing HD server icon: $serverIco" }
if (-not (Test-Path $clientIco)) { throw "Missing HD client icon: $clientIco" }

Copy-Item -Force $serverIco (Join-Path $RepoRoot "server\cmd\landrive-server\icon.ico")
Copy-Item -Force $serverIco (Join-Path $RepoRoot "server\cmd\landrive-server-tray\icon.ico")
Copy-Item -Force $clientIco (Join-Path $RepoRoot "client\cmd\landrive-client\icon.ico")
Copy-Item -Force $clientIco (Join-Path $RepoRoot "client\internal\ui\icon.ico")
Copy-Item -Force $clientIco (Join-Path $RepoRoot "packaging\landrive.ico")

Write-Host "=== [2/6] Verifying Go Toolchains (Server: Go 1.22+, Client: Go 1.20 strict) ==="
$srvVer = & $ServerGoExe version
$cliVer = & $ClientGoExe version
Write-Host "Server Go: $srvVer"
Write-Host "Client Go: $cliVer"
if ($cliVer -notmatch "go1\.20(\.|\s)") {
  throw "HARD CONSTRAINT VIOLATION (SPEC 3): Client MUST be built with Go 1.20 for Windows 7 compatibility! Got: $cliVer"
}

Write-Host "=== [3/6] Updating versioninfo.json ($AppVersion) & Generating PE Metadata (.syso) ==="
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$cmdDirs = @(
  (Join-Path $RepoRoot "server\cmd\landrive-server"),
  (Join-Path $RepoRoot "server\cmd\landrive-server-tray"),
  (Join-Path $RepoRoot "client\cmd\landrive-client")
)
if ($ClientOnly) {
  $cmdDirs = @((Join-Path $RepoRoot "client\cmd\landrive-client"))
}
foreach ($cmdDir in $cmdDirs) {
  $viPath = Join-Path $cmdDir "versioninfo.json"
  $viObj = Get-Content $viPath -Raw -Encoding UTF8 | ConvertFrom-Json
  $viObj.FixedFileInfo.FileVersion.Major = $VerMajor
  $viObj.FixedFileInfo.FileVersion.Minor = $VerMinor
  $viObj.FixedFileInfo.FileVersion.Patch = $VerPatch
  $viObj.FixedFileInfo.ProductVersion.Major = $VerMajor
  $viObj.FixedFileInfo.ProductVersion.Minor = $VerMinor
  $viObj.FixedFileInfo.ProductVersion.Patch = $VerPatch
  $viObj.StringFileInfo.FileVersion = "$AppVersion.0"
  $viObj.StringFileInfo.ProductVersion = "$AppVersion.0"
  [System.IO.File]::WriteAllText($viPath, ($viObj | ConvertTo-Json -Depth 10), $utf8NoBom)

  Push-Location $cmdDir
  try {
    & $GoversioninfoExe -64 -o resource_windows_amd64.syso versioninfo.json
    if (-not (Test-Path "resource_windows_amd64.syso")) { throw "Failed to generate resource_windows_amd64.syso in $cmdDir" }
  } finally { Pop-Location }
}

Write-Host "=== [4/6] Compiling Binaries (CGO_ENABLED=0, NO UPX, Anti-False-Positive Compliant) ==="
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"

if (-not $ClientOnly) {
  Push-Location (Join-Path $RepoRoot "server")
  try {
    & $ServerGoExe mod tidy
    & $ServerGoExe build -trimpath -ldflags="-X landrive/shared/updater.CurrentVersion=$AppVersion" -o (Join-Path $DistDir "landrive-server.exe") ./cmd/landrive-server
    if ($LASTEXITCODE -ne 0) { throw "landrive-server.exe build failed" }
    & $ServerGoExe build -trimpath -ldflags="-H=windowsgui -X landrive/shared/updater.CurrentVersion=$AppVersion" -o (Join-Path $DistDir "landrive-server-tray.exe") ./cmd/landrive-server-tray
    if ($LASTEXITCODE -ne 0) { throw "landrive-server-tray.exe build failed" }
  } finally { Pop-Location }
}

Push-Location (Join-Path $RepoRoot "client")
try {
  & $ClientGoExe mod tidy
  & $ClientGoExe build -trimpath -ldflags="-H=windowsgui -X landrive/shared/updater.CurrentVersion=$AppVersion" -o (Join-Path $DistDir "landrive-client.exe") ./cmd/landrive-client
  if ($LASTEXITCODE -ne 0) { throw "landrive-client.exe build failed" }
} finally { Pop-Location }

# Verify compiled client binary metadata embeds go1.20 toolchain
$clientMeta = & $ServerGoExe version -m (Join-Path $DistDir "landrive-client.exe") | Select-Object -First 2
Write-Host "Verified landrive-client.exe binary header: $clientMeta"
if (($clientMeta -join " ") -notmatch "go1\.20") {
  throw "Binary verification failed: landrive-client.exe does not carry go1.20 runtime!"
}

if (-not $SkipInstallers) {
  Write-Host "=== [5/6] Preparing Signed WinFsp MSI & Portable PostgreSQL 16 x64 ==="
  $winfspMsi = Join-Path $CacheDir "winfsp.msi"
  if (-not (Test-Path $winfspMsi)) {
    $msiUrl = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi"
    try {
      $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/winfsp/winfsp/releases/latest" -UseBasicParsing -TimeoutSec 15
      $asset = $rel.assets | Where-Object { $_.name -match "\.msi$" } | Select-Object -First 1
      if ($asset -and $asset.browser_download_url) { $msiUrl = $asset.browser_download_url }
    } catch {
      Write-Host "Using fallback WinFsp release URL: $msiUrl"
    }
    Write-Host "Downloading official signed WinFsp MSI from $msiUrl ..."
    Invoke-WebRequest -Uri $msiUrl -OutFile $winfspMsi -UseBasicParsing
  }

  $pgDir = Join-Path $CacheDir "pgsql"
  if (-not $ClientOnly -and -not (Test-Path (Join-Path $pgDir "bin\postgres.exe"))) {
    $pgZip = Join-Path $CacheDir "postgresql-16-win64.zip"
    $pgUrl = "https://get.enterprisedb.com/postgresql/postgresql-16.6-1-windows-x64-binaries.zip"
    Write-Host "Downloading portable PostgreSQL 16 x64 binaries from $pgUrl ..."
    Invoke-WebRequest -Uri $pgUrl -OutFile $pgZip -UseBasicParsing
    Write-Host "Extracting portable PostgreSQL 16 ..."
    & tar.exe -xf $pgZip -C $CacheDir
    Remove-Item $pgZip -Force
    foreach ($junk in @("pgAdmin 4", "StackBuilder", "doc", "include", "symbols")) {
      $jp = Join-Path $pgDir $junk
      if (Test-Path $jp) { Remove-Item -Recurse -Force $jp }
    }
  }

  Write-Host "=== [6/6] Packaging Installers with Inno Setup 6 (requireAdministrator UAC manifest + UTF-8 BOM) ==="
  $utf8Bom = New-Object System.Text.UTF8Encoding($true)
  $issFiles = @("server.iss", "client.iss", "server_notice.txt")
  if ($ClientOnly) { $issFiles = @("client.iss") }
  foreach ($issFile in $issFiles) {
    $fp = Join-Path $PSScriptRoot $issFile
    $txt = [System.IO.File]::ReadAllText($fp, [System.Text.Encoding]::UTF8)
    [System.IO.File]::WriteAllText($fp, $txt, $utf8Bom)
  }

  if (-not (Test-Path $IsccExe)) {
    $foundIscc = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($foundIscc) { $IsccExe = $foundIscc.Source } else { throw "Inno Setup 6 (ISCC.exe) not found at $IsccExe" }
  }

  # Patch SetupLdr stubs so double-clicking Setup.exe triggers UAC elevation immediately (prevents Temp Error 5)
  $innoDir = Split-Path -Parent $IsccExe
  $oldPat = [System.Text.Encoding]::ASCII.GetBytes('level="asInvoker"            ')
  $newPat = [System.Text.Encoding]::ASCII.GetBytes('level="requireAdministrator" ')
  if ($oldPat.Length -ne $newPat.Length) { throw "Manifest patch byte length mismatch" }
  foreach ($ldrName in @("SetupLdr.e32", "SetupLdr.e64", "SetupCustomStyle.e32", "SetupCustomStyle.e64")) {
    $ldrPath = Join-Path $innoDir $ldrName
    if (Test-Path $ldrPath) {
      $raw = [System.IO.File]::ReadAllBytes($ldrPath)
      $idx = -1
      for ($i = 0; $i -le $raw.Length - $oldPat.Length; $i++) {
        $match = $true
        for ($j = 0; $j -lt $oldPat.Length; $j++) {
          if ($raw[$i + $j] -ne $oldPat[$j]) { $match = $false; break }
        }
        if ($match) { $idx = $i; break }
      }
      if ($idx -ge 0) {
        [Array]::Copy($newPat, 0, $raw, $idx, $newPat.Length)
        [System.IO.File]::WriteAllBytes($ldrPath, $raw)
        Write-Host "Patched UAC requireAdministrator manifest in $ldrName"
      }
    }
  }

  & $IsccExe "/DMyAppVersion=$AppVersion" (Join-Path $PSScriptRoot "client.iss")
  if ($LASTEXITCODE -ne 0) { throw "ISCC client.iss failed" }

  if (-not $ClientOnly) {
    & $IsccExe "/DMyAppVersion=$AppVersion" (Join-Path $PSScriptRoot "server.iss")
    if ($LASTEXITCODE -ne 0) { throw "ISCC server.iss failed" }
  }

  # Verify installers embed requireAdministrator manifest
  $setupList = @("LanDrive-Client-Setup.exe", "LanDrive-Server-Setup.exe")
  if ($ClientOnly) { $setupList = @("LanDrive-Client-Setup.exe") }
  foreach ($setupExe in $setupList) {
    $setupBytes = [System.IO.File]::ReadAllBytes((Join-Path $DistDir $setupExe))
    $setupStr = [System.Text.Encoding]::ASCII.GetString($setupBytes)
    if ($setupStr -notmatch 'level="requireAdministrator"') {
      throw "Verification failed: $setupExe missing requireAdministrator manifest!"
    }
    Write-Host "Verified UAC requireAdministrator manifest in $setupExe"
  }
}

Write-Host "=== Generating SHA-256 Checksums ==="
if ($ClientOnly) {
  [System.IO.File]::WriteAllText((Join-Path $DistDir "CLIENT_VERSION"), "$AppVersion`n", $utf8NoBom)
} else {
  [System.IO.File]::WriteAllText((Join-Path $DistDir "VERSION"), "$AppVersion`n", $utf8NoBom)
}
$hashLines = Get-ChildItem $DistDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | ForEach-Object {
  $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
  "$h  $($_.Name)"
}
[System.IO.File]::WriteAllText((Join-Path $DistDir "SHA256SUMS.txt"), (($hashLines -join "`r`n") + "`r`n"), $utf8NoBom)
Get-ChildItem $DistDir | Select-Object Name, Length
Write-Host "LanDrive build completed successfully!"
