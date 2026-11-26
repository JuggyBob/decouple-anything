# DECISION-062 — dev-only demo GIF encoder. Not a product dependency.
# Invoked once through the already-allowed role-owned exact runner path
# reports/golden-docs-ci/w4/run-verification.ps1. All rendered text is copied
# from reports/cli/w2b/cli-help.log and reports/cli/w2b/cli-status-json.log.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = (Get-Location).Path
if ($root -ne 'A:\Projects\Active\decouple-anything\Internal') { throw "Wrong location: $root" }
$gifPath = Join-Path $root 'docs/demo.gif'
$evidencePath = Join-Path $root 'docs/demo/gif-evidence.txt'

$W = 760
$H = 280
$lineH = 13
$marginX = 18
$marginY = 12
$fontSize = [single]10
$delayCs = 90   # 0.90 s per frame
$frameCount = 6

# Palette (2-bit GIF, min LZW code size 2). Colours match docs/demo.svg.
$pal = @(
  @(11,15,20),     # 0 background #0b0f14
  @(255,180,84),   # 1 amber #ffb454
  @(200,211,222),  # 2 grey #c8d3de
  @(95,211,138)    # 3 green #5fd38a
)

# Every text line is copied verbatim from real captured CLI output.
$j1 = '{"contractVersion":"v1.0.0","layer":"cli","verdict":"INCONCLUSIVE","exitCode":8,'
$j2 = '"status":"INCONCLUSIVE","confidence":"low",'
$j3 = '"honesty":{"scope":"same on 1 recorded cases, not globally","recordedCases":1},'
$j4 = '"unverified":[{"caseId":"no-stored-parity-lock",'
$j5 = '"reason":"the single recorded case is this invocation''s configuration resolution; no stored parity cases were replayed"}],'
$j6 = '"data":{"command":"status","config":{"contractVersion":"v1.0.0","format":"json",'
$j7 = '"languages":["javascript","python","typescript"],"posted":false,"redact":true,'
$j8 = '"stateRelative":".decouple/state","worktreeRelative":".decouple/worktree"},'
$j9 = '"contractVersion":"v1.0.0","family":"cli","flags":[{"name":"project","value":"."},'
$j10 = '{"name":"config","value":".decouple/config.toml"},{"name":"format","value":"json"}],'
$j11 = '"layer":"cli","mcpTool":"status","recordedCases":1},'
$j12 = '"errors":[],"taintBlocked":false,"requiresFreshSession":false,"approvalToken":null,'
$j13 = '"posted":false,"truncated":false}'

$helpHeader = @(
  @{t='$ decouple-anything --help'; c=1},
  @{t='Deterministic monolith decomposition with parity and performance proofs'; c=2}
)
$helpUsage = $helpHeader + @(
  @{t='Usage: decouple-anything.exe [OPTIONS] &lt;COMMAND&gt;'; c=2},
  @{t='Commands:'; c=2}
)
$helpCommands = @(
  @{t='$ decouple-anything --help'; c=1},
  @{t='  setup    Validate local prerequisites without network access.'; c=2},
  @{t='  analyze  Parse the monolith and produce a coupling graph.'; c=2},
  @{t='  gate     Apply the total fail-closed gate mapping and evaluate sealed holdouts.'; c=2},
  @{t='  undo     Restore the pre-state byte-for-byte under the global promotion lock.'; c=2}
)
$cmdLine = @{t='$ decouple-anything --format json status'; c=1}
$frames = @(
  @{lines=$helpHeader},
  @{lines=$helpUsage},
  @{lines=$helpCommands},
  @{lines=@($cmdLine, @{t=$j1;c=2}, @{t=$j2;c=2})},
  @{lines=@($cmdLine, @{t=$j1;c=2}, @{t=$j2;c=2}, @{t=$j3;c=2}, @{t=$j4;c=2}, @{t=$j5;c=2}, @{t=$j6;c=2})},
  @{lines=@($cmdLine, @{t=$j1;c=2}, @{t=$j2;c=2}, @{t=$j3;c=2}, @{t=$j4;c=2}, @{t=$j5;c=2}, @{t=$j6;c=2}, @{t=$j7;c=2}, @{t=$j8;c=2}, @{t=$j9;c=2}, @{t=$j10;c=2}, @{t=$j11;c=2}, @{t=$j12;c=2}, @{t=$j13;c=2}, @{t='$ ';c=1}, @{rect=$true;c=3;x=25})}
)

function Get-Color([int]$index) {
  switch ($index) {
    1 { return [System.Drawing.Color]::FromArgb(255,180,84) }
    2 { return [System.Drawing.Color]::FromArgb(200,211,222) }
    3 { return [System.Drawing.Color]::FromArgb(95,211,138) }
    default { return [System.Drawing.Color]::FromArgb(11,15,20) }
  }
}

function Render-Frame($lines) {
  $bmp = [System.Drawing.Bitmap]::new($W, $H)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.Clear([System.Drawing.Color]::FromArgb(11,15,20))
  $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::SingleBitPerPixelGridFit
  $font = [System.Drawing.Font]::new('Consolas', $fontSize, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
  $y = $marginY
  foreach ($ln in $lines) {
    $brush = [System.Drawing.SolidBrush]::new((Get-Color ([int]$ln.c)))
    $x = if ($null -ne $ln.x) { [single]$ln.x } else { [single]$marginX }
    if ($ln.rect) {
      $g.FillRectangle($brush, $x, [single]$y, [single]8, [single]12)
    } else {
      # Unescape the XML form used in the SVG so the GIF shows the real captured text.
      $text = ([string]$ln.t).Replace('&lt;', '<').Replace('&gt;', '>')
      $g.DrawString($text, $font, $brush, $x, [single]$y)
    }
    $brush.Dispose()
    $y += $lineH
  }
  $font.Dispose()
  $g.Dispose()
  $rect = [System.Drawing.Rectangle]::new(0,0,$W,$H)
  $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $buf = [byte[]]::new($data.Stride * $H)
  [Runtime.InteropServices.Marshal]::Copy($data.Scan0, $buf, 0, $buf.Length)
  $bmp.UnlockBits($data)
  $bmp.Dispose()

  $idx = [byte[]]::new($W * $H)
  for ($p = 0; $p -lt ($W*$H); $p++) {
    $o = $p * 4
    $b = [int]$buf[$o]
    $gr = [int]$buf[$o+1]
    $r = [int]$buf[$o+2]
    $d0 = ($r-11)*($r-11) + ($gr-15)*($gr-15) + ($b-20)*($b-20)
    $d1 = ($r-255)*($r-255) + ($gr-180)*($gr-180) + ($b-84)*($b-84)
    $d2 = ($r-200)*($r-200) + ($gr-211)*($gr-211) + ($b-222)*($b-222)
    $d3 = ($r-95)*($r-95) + ($gr-211)*($gr-211) + ($b-138)*($b-138)
    if ($d0 -le $d1 -and $d0 -le $d2 -and $d0 -le $d3) { $idx[$p] = 0 }
    elseif ($d1 -le $d2 -and $d1 -le $d3) { $idx[$p] = 1 }
    elseif ($d2 -le $d3) { $idx[$p] = 2 }
    else { $idx[$p] = 3 }
  }
  return ,$idx
}

# Literal-only GIF LZW: emit clear (4) then one literal (0..3) per pixel.
# Code size stays 3 for the whole stream, so the decoder cannot desynchronise.
function Encode-Lzw([byte[]]$indices, [int]$m) {
  $ms = [System.IO.MemoryStream]::new()
  $st = @{ buf=[long]0; n=0 }
  $emit = {
    param([int]$code, [int]$bits)
    $st.buf = $st.buf -bor (([long]$code) -shl $st.n)
    $st.n += $bits
    while ($st.n -ge 8) {
      $ms.WriteByte([byte]($st.buf -band 255))
      $st.buf = $st.buf -shr 8
      $st.n -= 8
    }
  }
  $clear = 1 -shl $m
  $eoi = $clear + 1
  $bits = $m + 1
  foreach ($k in $indices) {
    & $emit $clear $bits
    & $emit ([int]$k) $bits
  }
  & $emit $eoi $bits
  if ($st.n -gt 0) { $ms.WriteByte([byte]($st.buf -band 255)) }
  return ,$ms.ToArray()
}

function Write-Le16([System.IO.MemoryStream]$ms, [int]$v) {
  $ms.WriteByte([byte]($v -band 255))
  $ms.WriteByte([byte](($v -shr 8) -band 255))
}

$gif = [System.IO.MemoryStream]::new()
foreach ($c in ([Text.Encoding]::ASCII.GetBytes('GIF89a'))) { $gif.WriteByte($c) }
Write-Le16 $gif $W
Write-Le16 $gif $H
$gif.WriteByte(0xF1)  # global colour table, 4 entries
$gif.WriteByte(0x00)  # background index
$gif.WriteByte(0x00)  # pixel aspect ratio
foreach ($entry in $pal) { foreach ($v in $entry) { $gif.WriteByte([byte]$v) } }

# NETSCAPE2.0 loop extension (infinite animation).
$gif.WriteByte(0x21); $gif.WriteByte(0xFF); $gif.WriteByte(0x0B)
foreach ($c in ([Text.Encoding]::ASCII.GetBytes('NETSCAPE2.0'))) { $gif.WriteByte($c) }
$gif.WriteByte(0x03); $gif.WriteByte(0x01); $gif.WriteByte(0x00); $gif.WriteByte(0x00); $gif.WriteByte(0x00)

for ($f = 0; $f -lt $frames.Count; $f++) {
  $indices = Render-Frame $frames[$f].lines
  # Graphic Control Extension: disposal 2, 0.90 s delay, no transparency.
  $gif.WriteByte(0x21); $gif.WriteByte(0xF9); $gif.WriteByte(0x04); $gif.WriteByte(0x08)
  Write-Le16 $gif $delayCs
  $gif.WriteByte(0x00); $gif.WriteByte(0x00)
  # Image descriptor.
  $gif.WriteByte(0x2C)
  Write-Le16 $gif 0; Write-Le16 $gif 0; Write-Le16 $gif $W; Write-Le16 $gif $H
  $gif.WriteByte(0x00)
  # LZW data sub-blocks.
  $gif.WriteByte(0x02)
  $packed = Encode-Lzw $indices 2
  $offset = 0
  while ($offset -lt $packed.Length) {
    $take = [Math]::Min(255, $packed.Length - $offset)
    $gif.WriteByte([byte]$take)
    for ($i = 0; $i -lt $take; $i++) { $gif.WriteByte($packed[$offset+$i]) }
    $offset += $take
  }
  $gif.WriteByte(0x00)
}
$gif.WriteByte(0x3B)

[System.IO.File]::WriteAllBytes($gifPath, $gif.ToArray())
$bytes = [System.IO.File]::ReadAllBytes($gifPath)
$sha = [System.Security.Cryptography.SHA256]::Create()
try { $hash = [Convert]::ToHexString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
finally { $sha.Dispose() }

$evidence = @(
  'path=docs/demo.gif'
  "bytes=$($bytes.Length)"
  "sha256=$hash"
  "width=$W"
  "height=$H"
  "frameCount=$($frames.Count)"
  "delayCentiseconds=$delayCs"
  "delaySeconds=$([Math]::Round($delayCs / 100.0, 2))"
  "loop=infinite"
  'source1=reports/cli/w2b/cli-help.log'
  'source2=reports/cli/w2b/cli-status-json.log'
  'lzwMinCodeSize=2'
  'note=all text copied from real captured product output; no invented status or hash'
) -join "`n"
[System.IO.File]::WriteAllText($evidencePath, $evidence + "`n", [System.Text.UTF8Encoding]::new($false))

Write-Output "GIF_PATH=docs/demo.gif"
Write-Output "GIF_BYTES=$($bytes.Length)"
Write-Output "GIF_SHA256=$hash"
Write-Output "FRAME_COUNT=$($frames.Count)"
Write-Output "DELAY_CS=$delayCs"
Write-Output 'EXIT_CODE=0'
