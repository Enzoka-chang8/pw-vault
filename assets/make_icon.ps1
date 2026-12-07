param([string]$OutDir = $PSScriptRoot)
# 產生程式 icon：藍色圓角方形 + 白色鎖頭（每個尺寸各自繪製，小尺寸才清楚）
# 用法：powershell -File assets\make_icon.ps1   → 輸出 icon.ico / icon.png / preview.png 到 assets\
# PowerShell 5.1 會先編譯整個腳本再執行，System.Drawing 必須在編譯前就載入，所以未載入時先載入再重跑自己
if (-not ('System.Drawing.Graphics' -as [type])) {
  Add-Type -AssemblyName System.Drawing
  & $PSCommandPath -OutDir $OutDir
  return
}
New-Item -ItemType Directory -Force $OutDir | Out-Null

function RoundRect([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
  $p = New-Object System.Drawing.Drawing2D.GraphicsPath
  $d = 2 * $r
  $p.AddArc($x, $y, $d, $d, 180, 90)
  $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
  $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
  $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
  $p.CloseFigure()
  return $p
}

function Draw([int]$S) {
  $bmp = New-Object System.Drawing.Bitmap $S, $S, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'; $g.Clear([System.Drawing.Color]::Transparent)

  # 背景：圓角方形，上淺下深的 Apple Blue
  $m = [Math]::Max(0.5, $S * 0.06)
  $bg = RoundRect $m $m ($S - 2*$m) ($S - 2*$m) ($S * 0.22)
  $top = [System.Drawing.Color]::FromArgb(255, 0x2E, 0x8E, 0xFF)
  $bot = [System.Drawing.Color]::FromArgb(255, 0x00, 0x5F, 0xCC)
  $rect = New-Object System.Drawing.RectangleF 0, $m, $S, ($S - 2*$m)
  $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $top, $bot, 90
  $g.FillPath($brush, $bg)

  $white = [System.Drawing.Color]::White
  # 鎖環
  $sw = [Math]::Max(1.6, $S * 0.085)
  $pen = New-Object System.Drawing.Pen $white, $sw
  $pen.StartCap = 'Flat'; $pen.EndCap = 'Flat'
  $sx = $S * 0.345; $sWidth = $S * 0.31; $sy = $S * 0.215
  $legTop = $sy + $sWidth / 2
  $legBot = $S * 0.50
  $sp = New-Object System.Drawing.Drawing2D.GraphicsPath
  $sp.AddLine([float]$sx, [float]$legBot, [float]$sx, [float]$legTop)
  $sp.AddArc([float]$sx, [float]$sy, [float]$sWidth, [float]$sWidth, 180, 180)
  $sp.AddLine([float]($sx + $sWidth), [float]$legTop, [float]($sx + $sWidth), [float]$legBot)
  $pen.LineJoin = 'Round'
  $g.DrawPath($pen, $sp)

  # 鎖身
  $body = RoundRect ($S * 0.255) ($S * 0.45) ($S * 0.49) ($S * 0.34) ([Math]::Max(1, $S * 0.07))
  $g.FillPath((New-Object System.Drawing.SolidBrush $white), $body)

  # 鑰匙孔（16px 以下太小就省略）
  if ($S -ge 24) {
    $kc = [System.Drawing.Color]::FromArgb(255, 0x00, 0x67, 0xD6)
    $kb = New-Object System.Drawing.SolidBrush $kc
    $r = $S * 0.052
    $cx = $S * 0.5; $cy = $S * 0.585
    $g.FillEllipse($kb, $cx - $r, $cy - $r, 2*$r, 2*$r)
    $kw = $S * 0.034
    $g.FillRectangle($kb, $cx - $kw, $cy, 2*$kw, $S * 0.105)
  }
  $g.Dispose()
  return $bmp
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$pngs = @()
foreach ($s in $sizes) {
  $b = Draw $s
  $ms = New-Object System.IO.MemoryStream
  $b.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
  if ($s -eq 256) { $b.Save((Join-Path $OutDir 'icon.png'), [System.Drawing.Imaging.ImageFormat]::Png) }
  $b.Dispose()
  $pngs += ,@($s, $ms.ToArray())
}

# 組 ICO（每個尺寸存 PNG 壓縮格式，Vista 之後都支援）
$out = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter $out
$w.Write([UInt16]0); $w.Write([UInt16]1); $w.Write([UInt16]$pngs.Count)
$offset = 6 + 16 * $pngs.Count
foreach ($p in $pngs) {
  $s = $p[0]; $data = $p[1]
  $dim = if ($s -ge 256) { 0 } else { $s }
  $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
  $w.Write([UInt16]1); $w.Write([UInt16]32)
  $w.Write([UInt32]$data.Length); $w.Write([UInt32]$offset)
  $offset += $data.Length
}
foreach ($p in $pngs) { $w.Write([byte[]]$p[1]) }
$w.Flush()
[IO.File]::WriteAllBytes((Join-Path $OutDir 'icon.ico'), $out.ToArray())

# 預覽圖：各尺寸並排（淺色與深色背景）
$prev = New-Object System.Drawing.Bitmap 760, 330
$g = [System.Drawing.Graphics]::FromImage($prev)
$g.Clear([System.Drawing.Color]::FromArgb(255, 245, 245, 247))
$g.FillRectangle((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 28, 28, 30))), 0, 165, 760, 165)
foreach ($row in 0, 1) {
  $x = 16
  foreach ($s in 16, 24, 32, 48, 64, 128) {
    $b = Draw $s
    $g.DrawImage($b, $x, 18 + 165 * $row + (128 - $s) / 2, $s, $s)
    $x += $s + 24
    $b.Dispose()
  }
}
$g.Dispose()
$prev.Save((Join-Path $OutDir 'preview.png'), [System.Drawing.Imaging.ImageFormat]::Png)
"ok"
