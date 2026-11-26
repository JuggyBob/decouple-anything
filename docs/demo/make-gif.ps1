param()

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$demoRoot = (Resolve-Path $PSScriptRoot).Path
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$frameDir = Join-Path $demoRoot 'frames'
New-Item -ItemType Directory -Path $frameDir -Force | Out-Null

$helpLog = Join-Path $repoRoot 'reports/cli/w2b/cli-help.log'
$statusLog = Join-Path $repoRoot 'reports/cli/w2b/cli-status-json.log'
if (-not (Test-Path -LiteralPath $helpLog) -or -not (Test-Path -LiteralPath $statusLog)) {
  throw 'missing captured CLI evidence'
}

$helpLines = @(Get-Content -LiteralPath $helpLog)
$json = (Get-Content -LiteralPath $statusLog -TotalCount 1).Trim()
if (-not $json.StartsWith('{"contractVersion"')) { throw 'captured status JSON is not the expected envelope' }

$width = 1280
$height = 720
$font = New-Object System.Drawing.Font('Consolas', 15, [System.Drawing.FontStyle]::Regular)
$small = New-Object System.Drawing.Font('Consolas', 12, [System.Drawing.FontStyle]::Regular)
$amber = [System.Drawing.Color]::FromArgb(255, 226, 176, 92)
$green = [System.Drawing.Color]::FromArgb(255, 74, 222, 128)
$text = [System.Drawing.Color]::FromArgb(255, 208, 214, 224)
$muted = [System.Drawing.Color]::FromArgb(255, 118, 130, 148)
$bg = [System.Drawing.Color]::FromArgb(255, 11, 14, 20)
$panel = [System.Drawing.Color]::FromArgb(255, 20, 25, 34)
$line = [System.Drawing.Color]::FromArgb(255, 42, 50, 64)

function Split-Lines([string]$s, [int]$size) {
  $parts = @()
  for ($i = 0; $i -lt $s.Length; $i += $size) {
    $len = [Math]::Min($size, $s.Length - $i)
    $parts += $s.Substring($i, $len)
  }
  return $parts
}

function Draw-Frame([int]$index, [string[]]$commands, [string[]]$outputs, [bool]$cursor) {
  $bmp = New-Object System.Drawing.Bitmap($width, $height)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.Clear($bg)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias

  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  $x = 40; $y = 38; $w = 1200; $h = 644; $r = 22
  [void]$path.AddArc($x, $y, $r, $r, 180, 90)
  [void]$path.AddArc($x + $w - $r, $y, $r, $r, 270, 90)
  [void]$path.AddArc($x + $w - $r, $y + $h - $r, $r, $r, 0, 90)
  [void]$path.AddArc($x, $y + $h - $r, $r, $r, 90, 90)
  [void]$path.CloseFigure()
  $g.FillPath((New-Object System.Drawing.SolidBrush($panel)), $path)
  $g.DrawPath((New-Object System.Drawing.Pen($line, 2)), $path)

  $g.FillRectangle((New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 27, 33, 44))), $x, $y, $w, 46)
  $g.DrawLine((New-Object System.Drawing.Pen($line, 1)), $x, $y + 46, $x + $w, $y + 46)
  $dots = @([System.Drawing.Color]::FromArgb(255,255,95,86), [System.Drawing.Color]::FromArgb(255,255,189,46), [System.Drawing.Color]::FromArgb(255,38,201,101))
  for ($i = 0; $i -lt 3; $i++) {
    $g.FillEllipse((New-Object System.Drawing.SolidBrush($dots[$i])), 65 + $i*28, 55, 16, 16)
  }
  $g.DrawString('~/decouple-anything · decouple-anything', $small, (New-Object System.Drawing.SolidBrush($muted)), 520, 53)

  $cy = 112
  foreach ($cmd in $commands) {
    if ($null -eq $cmd) { continue }
    if ($cmd.StartsWith('#')) {
      $g.DrawString($cmd, $font, (New-Object System.Drawing.SolidBrush($muted)), 80, $cy)
    } else {
      $g.DrawString('$ ' + $cmd, $font, (New-Object System.Drawing.SolidBrush($amber)), 80, $cy)
    }
    $cy += 30
  }
  $cy += 8

  foreach ($out in $outputs) {
    if ($null -eq $out) { continue }
    if ($cy -gt 640) { break }
    $color = if ($out.StartsWith('$')) { $amber } else { $text }
    $g.DrawString($out, $small, (New-Object System.Drawing.SolidBrush($color)), 80, $cy)
    $cy += 20
  }

  if ($cursor) {
    $g.FillRectangle((New-Object System.Drawing.SolidBrush($green)), 80, [Math]::Min($cy + 5, 650), 10, 20)
  }

  $bmp.Save((Join-Path $frameDir ('frame-{0:D2}.png' -f $index)), [System.Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose()
  $bmp.Dispose()
}

$jsonLines = @(Split-Lines $json 104)
while ($jsonLines.Count -lt 11) { $jsonLines += '' }
$help1 = [string]$helpLines[0]
$help2 = [string]$helpLines[2]

Draw-Frame 1 @('# turn a monolith into provable modules', 'decouple-anything --help') @() $true
Draw-Frame 2 @('decouple-anything --help') @('$ decouple-anything --help', $help1, $help2) $true
Draw-Frame 3 @('decouple-anything --help', 'decouple-anything --format json status') @() $true
Draw-Frame 4 @('decouple-anything --format json status') @('$ decouple-anything --format json status', $jsonLines[0], $jsonLines[1], $jsonLines[2]) $true
Draw-Frame 5 @('decouple-anything --format json status') @($jsonLines[3], $jsonLines[4], $jsonLines[5], $jsonLines[6]) $true
Draw-Frame 6 @('decouple-anything --format json status') @($jsonLines[7], $jsonLines[8], $jsonLines[9], $jsonLines[10]) $true

Write-Output 'FRAMES=6'
Write-Output 'EXIT_CODE=0'
