# Build a multi-resolution AppIcon.ico from the macOS EnigmaVault icon assets.
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Drawing

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $Root
$IconSet = Join-Path $RepoRoot "macos\build\AppIcon.iconset"
$MasterPng = Join-Path $RepoRoot "macos\Resources\AppIcon.png"
$OutDir = Join-Path $Root "EnigmaVault\Resources"
$OutIco = Join-Path $OutDir "AppIcon.ico"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function New-PlaceholderBitmap([int]$Size) {
    $bitmap = New-Object System.Drawing.Bitmap($Size, $Size)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.Clear([System.Drawing.Color]::FromArgb(255, 18, 28, 18))
    $brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 76, 175, 80))
    $fontSize = [Math]::Max(6, [int]($Size * 0.55))
    $font = New-Object System.Drawing.Font("Segoe UI", $fontSize, [System.Drawing.FontStyle]::Bold)
    $format = New-Object System.Drawing.StringFormat
    $format.Alignment = [System.Drawing.StringAlignment]::Center
    $format.LineAlignment = [System.Drawing.StringAlignment]::Center
    $graphics.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $graphics.DrawString("E", $font, $brush, (New-Object System.Drawing.RectangleF(0, 0, $Size, $Size)), $format)
    $graphics.Dispose()
    $brush.Dispose()
    $font.Dispose()
    return $bitmap
}

function Get-IconBitmap([int]$Size) {
    $candidates = @(
        (Join-Path $IconSet "icon_${Size}x${Size}.png"),
        (Join-Path $IconSet "icon_$([int]($Size/2))x$([int]($Size/2))@2x.png")
    )

    foreach ($path in $candidates) {
        if (Test-Path $path) {
            return [System.Drawing.Bitmap]::FromFile($path)
        }
    }

    if (-not (Test-Path $MasterPng)) {
        Write-Warning "Missing icon source: $MasterPng - generating placeholder icon."
        return New-PlaceholderBitmap -Size $Size
    }

    $source = [System.Drawing.Image]::FromFile($MasterPng)
    $scaled = New-Object System.Drawing.Bitmap($Size, $Size)
    $graphics = [System.Drawing.Graphics]::FromImage($scaled)
    $graphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $graphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $graphics.DrawImage($source, 0, 0, $Size, $Size)
    $graphics.Dispose()
    $source.Dispose()
    return $scaled
}

function Get-PngBytes([System.Drawing.Bitmap]$Bitmap) {
    $stream = New-Object System.IO.MemoryStream
    $Bitmap.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $stream.ToArray()
    $stream.Dispose()
    return $bytes
}

$sizes = @(16, 32, 48, 64, 128, 256)
$pngEntries = @()

foreach ($size in $sizes) {
    $bitmap = Get-IconBitmap -Size $size
    $pngEntries += [PSCustomObject]@{
        Size = $size
        Bytes = (Get-PngBytes -Bitmap $bitmap)
    }
    $bitmap.Dispose()
}

$count = $pngEntries.Count
$headerSize = 6 + (16 * $count)
$offset = $headerSize
$directory = New-Object System.IO.MemoryStream
$writer = New-Object System.IO.BinaryWriter($directory)

$writer.Write([UInt16]0)      # reserved
$writer.Write([UInt16]1)      # type: icon
$writer.Write([UInt16]$count)  # image count

$imageData = New-Object System.Collections.Generic.List[byte[]]

foreach ($entry in $pngEntries) {
    $bytes = $entry.Bytes
    $imageData.Add($bytes)

    $dim = if ($entry.Size -ge 256) { [byte]0 } else { [byte]$entry.Size }
    $writer.Write($dim)                    # width (0 = 256)
    $writer.Write($dim)                    # height
    $writer.Write([byte]0)                # color count
    $writer.Write([byte]0)                # reserved
    $writer.Write([UInt16]1)              # planes
    $writer.Write([UInt16]32)             # bit count
    $writer.Write([UInt32]$bytes.Length)  # bytes in resource
    $writer.Write([UInt32]$offset)         # image offset

    $offset += $bytes.Length
}

foreach ($bytes in $imageData) {
    $writer.Write($bytes)
}

$writer.Flush()
[System.IO.File]::WriteAllBytes($OutIco, $directory.ToArray())
$writer.Dispose()
$directory.Dispose()

Write-Host ("Wrote {0} ({1} sizes)" -f $OutIco, $count)