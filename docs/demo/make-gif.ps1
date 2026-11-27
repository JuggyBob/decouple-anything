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

$cmd1 = 'decouple-anything --help'
$cmd2 = 'decouple-anything --format json status'
$comment = '# turn a monolith into provable modules'
$helpOut = @([string]$helpLines[0], [string]$helpLines[2], [string]$helpLines[4], [string]$helpLines[5])

function Split-Lines([string]$s, [int]$size) {
  $parts = @()
  for ($i = 0; $i -lt $s.Length; $i += $size) {
    $parts += $s.Substring($i, [Math]::Min($size, $s.Length - $i))
  }
  return $parts
}
$jsonLines = @(Split-Lines $json 104)

$states = New-Object 'System.Collections.Generic.List[object]'
function Add-State([string[]]$commands, [string]$typing, [string[]]$outputs) {
  $states.Add([pscustomobject]@{ commands = $commands; typing = $typing; outputs = $outputs })
}

# Phase 1: type the first command, one character per frame.
for ($i = 1; $i -le $cmd1.Length; $i++) { Add-State @() $cmd1.Substring(0, $i) @() }
Add-State @() $cmd1 @()

# Phase 2: Enter, then the captured help output appears line by line.
for ($j = 1; $j -le $helpOut.Count; $j++) { Add-State @($cmd1) '' @($helpOut[0..($j - 1)]) }

# Phase 3: type the second command, one character per frame.
for ($i = 1; $i -le $cmd2.Length; $i++) { Add-State @($cmd1) $cmd2.Substring(0, $i) @($helpOut) }
Add-State @($cmd1) $cmd2 @($helpOut)

# Phase 4: Enter, then the captured JSON status output appears chunk by chunk.
for ($j = 1; $j -le $jsonLines.Count; $j++) { Add-State @($cmd1, $cmd2) '' @($jsonLines[0..($j - 1)]) }

$width = 1280
$height = 720
$font = New-Object System.Drawing.Font('Consolas', 15, [System.Drawing.FontStyle]::Regular)
$small = New-Object System.Drawing.Font('Consolas', 12, [System.Drawing.FontStyle]::Regular)
$amberBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 226, 176, 92))
$greenBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 74, 222, 128))
$textBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 208, 214, 224))
$mutedBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 118, 130, 148))
$bg = [System.Drawing.Color]::FromArgb(255, 11, 14, 20)
$panel = [System.Drawing.Color]::FromArgb(255, 20, 25, 34)
$lineColor = [System.Drawing.Color]::FromArgb(255, 42, 50, 64)

function Draw-State([int]$index, [string[]]$commands, [string]$typing, [string[]]$outputs) {
  $bmp = New-Object System.Drawing.Bitmap($width, $height)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.Clear($bg)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias

  $x = 40; $y = 38; $w = 1200; $h = 644; $r = 22
  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  [void]$path.AddArc($x, $y, $r, $r, 180, 90)
  [void]$path.AddArc($x + $w - $r, $y, $r, $r, 270, 90)
  [void]$path.AddArc($x + $w - $r, $y + $h - $r, $r, $r, 0, 90)
  [void]$path.AddArc($x, $y + $h - $r, $r, $r, 90, 90)
  [void]$path.CloseFigure()
  $g.FillPath((New-Object System.Drawing.SolidBrush($panel)), $path)
  $g.DrawPath((New-Object System.Drawing.Pen($lineColor, 2)), $path)

  $g.FillRectangle((New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 27, 33, 44))), $x, $y, $w, 46)
  $g.DrawLine((New-Object System.Drawing.Pen($lineColor, 1)), $x, $y + 46, $x + $w, $y + 46)
  $dots = @([System.Drawing.Color]::FromArgb(255,255,95,86), [System.Drawing.Color]::FromArgb(255,255,189,46), [System.Drawing.Color]::FromArgb(255,38,201,101))
  for ($i = 0; $i -lt 3; $i++) {
    $g.FillEllipse((New-Object System.Drawing.SolidBrush($dots[$i])), 65 + $i * 28, 55, 16, 16)
  }
  $g.DrawString('~/decouple-anything · decouple-anything', $small, $mutedBrush, 520, 53)

  $cy = 112
  $g.DrawString($comment, $font, $mutedBrush, 80, $cy)
  $cy += 34

  foreach ($c in $commands) {
    if ($null -eq $c) { continue }
    $g.DrawString('$ ' + $c, $font, $amberBrush, 80, $cy)
    $cy += 30
  }
  if (-not [string]::IsNullOrEmpty($typing)) {
    $label = '$ ' + $typing
    $g.DrawString($label, $font, $amberBrush, 80, $cy)
    $tw = $g.MeasureString($label, $font).Width
    $g.FillRectangle($greenBrush, 82 + $tw, $cy + 4, 11, 20)
    $cy += 30
  }
  $cy += 8

  foreach ($o in $outputs) {
    if ($null -eq $o) { continue }
    if ($cy -gt 640) { break }
    $g.DrawString($o, $small, $textBrush, 80, $cy)
    $cy += 20
  }

  $bmp.Save((Join-Path $frameDir ('frame-{0:D2}.png' -f $index)), [System.Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose()
  $bmp.Dispose()
}

$idx = 1
foreach ($s in $states) {
  Draw-State $idx $s.commands $s.typing $s.outputs
  $idx++
}

Write-Output ('FRAMES=' + $states.Count)
Write-Output 'EXIT_CODE=0'
