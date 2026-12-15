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
  [switch]$SkipInstallers
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir  = Join-Path $RepoRoot "dist"
$CacheDir = Join-Path $RepoRoot "build_cache"

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null

Write-Host "=== [1/6] Syncing Web Admin SPA & Generating Clean PE Icons ==="
Copy-Item -Force (Join-Path $RepoRoot "web\index.html") (Join-Path $RepoRoot "server\internal\admin\ui\index.html")

function Write-LanDriveIco([string]$DestPath) {
  $w = 32; $h = 32
  $pixelBytes = $w * $h * 4
  $maskBytes = 4 * $h
  $dibSize = 40 + $pixelBytes + $maskBytes
  $ms = New-Object System.IO.MemoryStream
  $bw = New-Object System.IO.BinaryWriter($ms)
  $bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]1)
  $bw.Write([byte]$w); $bw.Write([byte]$h); $bw.Write([byte]0); $bw.Write([byte]0)
  $bw.Write([uint16]1); $bw.Write([uint16]32)
  $bw.Write([uint32]$dibSize); $bw.Write([uint32]22)
  $bw.Write([uint32]40); $bw.Write([int32]$w); $bw.Write([int32]($h * 2))
  $bw.Write([uint16]1); $bw.Write([uint16]32); $bw.Write([uint32]0)
  $bw.Write([uint32]($pixelBytes + $maskBytes))
  $bw.Write([int32]0); $bw.Write([int32]0); $bw.Write([uint32]0); $bw.Write([uint32]0)
  for ($y = 0; $y -lt $h; $y++) {
    $invY = $h - 1 - $y
    for ($x = 0; $x -lt $w; $x++) {
      if ($x -ge 2 -and $x -lt 30 -and $invY -ge 4 -and $invY -lt 28) {
        [byte]$b = 0xEB; [byte]$g = 0x63; [byte]$r = 0x25; [byte]$a = 0xFF
        if ($invY -ge 20 -and $invY -le 25 -and $x -ge 5 -and $x -le 26) {
          $b = 0x2A; $g = 0x17; $r = 0x0F
          if ($x -ge 21 -and $x -le 24 -and $invY -ge 21 -and $invY -le 24) {
            $b = 0x81; $g = 0xB9; $r = 0x10
          }
        } elseif ($invY -ge 9 -and $invY -le 15 -and $x -ge 11 -and $x -le 20) {
          $b = 0xFF; $g = 0xF8; $r = 0xF1
        }
        $bw.Write($b); $bw.Write($g); $bw.Write($r); $bw.Write($a)
      } else {
        $bw.Write([uint32]0)
      }
    }
  }
  $bw.Write((New-Object byte[] $maskBytes))
  $bw.Flush()
  [System.IO.File]::WriteAllBytes($DestPath, $ms.ToArray())
}

Write-LanDriveIco (Join-Path $RepoRoot "packaging\landrive.ico")
Write-LanDriveIco (Join-Path $RepoRoot "server\cmd\landrive-server\landrive.ico")
Write-LanDriveIco (Join-Path $RepoRoot "server\cmd\landrive-server-tray\landrive.ico")
Write-LanDriveIco (Join-Path $RepoRoot "client\cmd\landrive-client\landrive.ico")

Write-Host "=== [2/6] Verifying Go Toolchains (Server: Go 1.22+, Client: Go 1.20 strict) ==="
$srvVer = & $ServerGoExe version
$cliVer = & $ClientGoExe version
Write-Host "Server Go: $srvVer"
Write-Host "Client Go: $cliVer"
if ($cliVer -notmatch "go1\.20(\.|\s)") {
  throw "HARD CONSTRAINT VIOLATION (SPEC 3): Client MUST be built with Go 1.20 for Windows 7 compatibility! Got: $cliVer"
}

Write-Host "=== [3/6] Generating PE Version Metadata & Icon (.syso via goversioninfo) ==="
foreach ($cmdDir in @(
  (Join-Path $RepoRoot "server\cmd\landrive-server"),
  (Join-Path $RepoRoot "server\cmd\landrive-server-tray"),
  (Join-Path $RepoRoot "client\cmd\landrive-client")
)) {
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

Push-Location (Join-Path $RepoRoot "server")
try {
  & $ServerGoExe mod tidy
  & $ServerGoExe build -trimpath -o (Join-Path $DistDir "landrive-server.exe") ./cmd/landrive-server
  if ($LASTEXITCODE -ne 0) { throw "landrive-server.exe build failed" }
  & $ServerGoExe build -trimpath -ldflags="-H=windowsgui" -o (Join-Path $DistDir "landrive-server-tray.exe") ./cmd/landrive-server-tray
  if ($LASTEXITCODE -ne 0) { throw "landrive-server-tray.exe build failed" }
} finally { Pop-Location }

Push-Location (Join-Path $RepoRoot "client")
try {
  & $ClientGoExe mod tidy
  & $ClientGoExe build -trimpath -ldflags="-H=windowsgui" -o (Join-Path $DistDir "landrive-client.exe") ./cmd/landrive-client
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
  if (-not (Test-Path (Join-Path $pgDir "bin\postgres.exe"))) {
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
  foreach ($issFile in @("server.iss", "client.iss", "server_notice.txt")) {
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

  & $IsccExe (Join-Path $PSScriptRoot "client.iss")
  if ($LASTEXITCODE -ne 0) { throw "ISCC client.iss failed" }

  & $IsccExe (Join-Path $PSScriptRoot "server.iss")
  if ($LASTEXITCODE -ne 0) { throw "ISCC server.iss failed" }

  # Verify both installers embed requireAdministrator manifest
  foreach ($setupExe in @("LanDrive-Client-Setup.exe", "LanDrive-Server-Setup.exe")) {
    $setupBytes = [System.IO.File]::ReadAllBytes((Join-Path $DistDir $setupExe))
    $setupStr = [System.Text.Encoding]::ASCII.GetString($setupBytes)
    if ($setupStr -notmatch 'level="requireAdministrator"') {
      throw "Verification failed: $setupExe missing requireAdministrator manifest!"
    }
    Write-Host "Verified UAC requireAdministrator manifest in $setupExe"
  }
}

Write-Host "=== Generating SHA-256 Checksums ==="
$hashLines = Get-ChildItem $DistDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | ForEach-Object {
  $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
  "$h  $($_.Name)"
}
$hashLines | Set-Content -Encoding UTF8 (Join-Path $DistDir "SHA256SUMS.txt")
Get-ChildItem $DistDir | Select-Object Name, Length
Write-Host "LanDrive build completed successfully!"
