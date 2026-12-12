# TraceFlag · USB 抓包辅助（USBPcapCMD + 优雅退出）
#
# 为什么不用 -A 直接杀进程：USBPcapCMD 的抓包缓冲在正常退出时才落盘，
# 强杀会丢包（只留下开设备时的枚举信息）。
#
# 用法：
#   .\capture_usb.ps1 -Device '\\.\USBPcap1' -Seconds 12 -OutFile out.pcap
#   .\capture_usb.ps1 -ListDevices      # 探测可用的 \\.\USBPcapN

param(
    [string]$Device = '\\.\USBPcap1',
    [int]$Seconds = 12,
    [string]$OutFile = "usb-$([DateTime]::Now.ToString('yyyyMMdd-HHmmss')).pcap",
    [switch]$ListDevices
)

$ErrorActionPreference = 'Stop'
$exe = '%Wireshark%\extcap\USBPcapCMD.exe'
if (-not (Test-Path $exe)) {
    $exe = 'C:\Program Files\Wireshark\extcap\USBPcapCMD.exe'
}
if (-not (Test-Path $exe)) { throw "找不到 USBPcapCMD.exe" }

function Test-Device([string]$dev) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = "-d `"$dev`" -o NUL -A"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardOutput = $true
    try {
        $p = [System.Diagnostics.Process]::Start($psi)
        Start-Sleep -Milliseconds 800
        if (-not $p.HasExited) { $p.Kill(); return $true }
        return ($p.ExitCode -eq 0)
    } catch { return $false }
}

if ($ListDevices) {
    for ($i = 1; $i -le 6; $i++) {
        $dev = "\\.\USBPcap$i"
        $ok = Test-Device $dev
        Write-Output ("{0}  {1}" -f $dev, $(if ($ok) { "可用" } else { "不可用" }))
    }
    return
}

$full = [System.IO.Path]::GetFullPath($OutFile)
New-Item -ItemType Directory -Force -Path (Split-Path $full) | Out-Null
Remove-Item $full -ErrorAction SilentlyContinue

Write-Host "抓包设备：$Device   时长：${Seconds}s" -ForegroundColor Cyan
Write-Host "抓包期间请操作键盘/鼠标（打字、移动、滚轮）——数据才有内容。" -ForegroundColor Yellow

# 可见控制台：USBPcapCMD 需要在真实控制台里接收 'q' 才会把缓冲 flush 到文件
$p = Start-Process -FilePath $exe `
    -ArgumentList "-d `"$Device`" -o `"$full`" -A --inject-descriptors -s 65535" `
    -PassThru -WindowStyle Normal

Start-Sleep -Seconds $Seconds
$ws = New-Object -ComObject WScript.Shell
$ws.AppActivate($p.Id) | Out-Null
Start-Sleep -Milliseconds 400
$ws.SendKeys('q')
Start-Sleep -Seconds 3
if (-not $p.HasExited) { $p.Kill(); Write-Host "警告：未能优雅退出，可能丢缓冲" -ForegroundColor Yellow }

if (Test-Path $full) {
    $len = (Get-Item $full).Length
    Write-Host ("已保存：{0}（{1} 字节）" -f $full, $len) -ForegroundColor Green
} else {
    Write-Host "没有生成文件" -ForegroundColor Red
}
