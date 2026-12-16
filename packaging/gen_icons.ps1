param(
  [string]$PackagingDir = $PSScriptRoot
)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

function Build-MultiResIcoFromB64 {
  param(
    [string]$B64Path,
    [string]$DstIcoPath
  )
  $raw = [System.Convert]::FromBase64String((Get-Content -Raw $B64Path).Trim())
  $msIn = New-Object System.IO.MemoryStream(, $raw)
  $src = [System.Drawing.Bitmap]::FromStream($msIn)
  try {
    $canvasSize = 256
    $master = New-Object System.Drawing.Bitmap($canvasSize, $canvasSize, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($master)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $margin = 8
    $rectSize = $canvasSize - 2 * $margin
    $radius = [int]($rectSize * 0.225)
    $d = $radius * 2
    $gp = New-Object System.Drawing.Drawing2D.GraphicsPath
    $gp.AddArc($margin, $margin, $d, $d, 180, 90)
    $gp.AddArc($margin + $rectSize - $d, $margin, $d, $d, 270, 90)
    $gp.AddArc($margin + $rectSize - $d, $margin + $rectSize - $d, $d, $d, 0, 90)
    $gp.AddArc($margin, $margin + $rectSize - $d, $d, $d, 90, 90)
    $gp.CloseFigure()

    $g.SetClip($gp)
    $g.DrawImage($src, (New-Object System.Drawing.Rectangle($margin, $margin, $rectSize, $rectSize)))
    $g.Dispose()
    $gp.Dispose()

    $sizes = @(16, 24, 32, 48, 64, 128, 256)
    $chunks = New-Object System.Collections.Generic.List[byte[]]
    foreach ($sz in $sizes) {
      $bmp = New-Object System.Drawing.Bitmap($sz, $sz, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
      $gb = [System.Drawing.Graphics]::FromImage($bmp)
      $gb.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
      $gb.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
      $gb.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
      $gb.Clear([System.Drawing.Color]::Transparent)
      $gb.DrawImage($master, 0, 0, $sz, $sz)
      $gb.Dispose()
      $ms = New-Object System.IO.MemoryStream
      $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
      $chunks.Add($ms.ToArray())
      $ms.Dispose()
      $bmp.Dispose()
    }
    $master.Dispose()

    $fs = [System.IO.File]::Create($DstIcoPath)
    $bw = New-Object System.IO.BinaryWriter($fs)
    $bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
      $sz = $sizes[$i]
      $data = $chunks[$i]
      $bDim = if ($sz -ge 256) { [byte]0 } else { [byte]$sz }
      $bw.Write($bDim); $bw.Write($bDim); $bw.Write([byte]0); $bw.Write([byte]0)
      $bw.Write([uint16]1); $bw.Write([uint16]32)
      $bw.Write([uint32]$data.Length); $bw.Write([uint32]$offset)
      $offset += $data.Length
    }
    for ($i = 0; $i -lt $sizes.Count; $i++) { $bw.Write($chunks[$i]) }
    $bw.Flush(); $bw.Dispose(); $fs.Dispose()
    Write-Host "Built multi-res ICO: $DstIcoPath ($((Get-Item $DstIcoPath).Length) bytes)"
  } finally {
    $src.Dispose()
    $msIn.Dispose()
  }
}

Build-MultiResIcoFromB64 (Join-Path $PackagingDir "icon_server.jpg.b64") (Join-Path $PackagingDir "landrive-server.ico")
Build-MultiResIcoFromB64 (Join-Path $PackagingDir "icon_client.jpg.b64") (Join-Path $PackagingDir "landrive-client.ico")
