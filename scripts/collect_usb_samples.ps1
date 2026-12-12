# TraceFlag · USB 样例采集脚本（USBPcap）
#
# 目的：采到「带 report descriptor」的 USB HID 样例（键盘/鼠标）。
# 关键：descriptor 在 control transfer（GET_DESCRIPTOR 响应）里，
#       必须「插拔后立刻开抓 + 触发一次 HID 枚举」，否则样例缺 descriptor。
#
# 用法（管理员 PowerShell）：
#   1. 先运行本脚本，按提示确认 USBPcap 设备号
#   2. 出现 "请现在插拔设备" 时，立刻插拔目标设备（键盘/鼠标）
#   3. 脚本自动抓 15 秒，产物存到 samples\usb\ 下
#
# 依赖：Wireshark 自带的 USBPcapCMD.exe（默认路径：
#   C:\Program Files\Wireshark\extcap\USBPcapCMD.exe）
#   未安装时先装 Wireshark（勾选 USBPcap）。

param(
    [string]$OutDir = "<repo>\samples\usb",
    [int]$Seconds = 15
)

$ErrorActionPreference = "Stop"
$candidates = @(
    "C:\Program Files\Wireshark\extcap\USBPcapCMD.exe",
    "C:\Program Files (x86)\Wireshark\extcap\USBPcapCMD.exe"
)
$usbpcap = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $usbpcap) {
    Write-Host "[!] 未找到 USBPcapCMD.exe，请先安装 Wireshark 并勾选 USBPcap 组件。" -ForegroundColor Yellow
    exit 1
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "=== 可用 USBPcap 设备 ===" -ForegroundColor Cyan
& $usbpcap --help 2>&1 | Out-Null
$devices = & $usbpcap -h 2>&1 | Select-String -Pattern "USBPcap\d" | ForEach-Object { $_.ToString() }
if (-not $devices) {
    Write-Host "[!] 没列出设备。请确认已安装 USBPcap 驱动（安装时勾选 'Install USBPcap'），必要时重启。" -ForegroundColor Yellow
    Write-Host "    常见设备名：\\.\USBPcap1（根集线器）" -ForegroundColor Gray
    $dev = "\\.\USBPcap1"
} else {
    $devices | ForEach-Object { Write-Host "  $_" }
    $dev = Read-Host "输入要抓的设备（例如 \\.\USBPcap1）"
    if (-not $dev) { $dev = "\\.\USBPcap1" }
}

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$out = Join-Path $OutDir "usb-$stamp.pcap"

Write-Host ""
Write-Host ">>> 现在请【插拔目标设备】（键盘先拔再插，或鼠标）" -ForegroundColor Green
Write-Host "    插拔后脚本会立刻抓 ${Seconds} 秒，务必在抓包窗口内敲几个键/移动鼠标。" -ForegroundColor Green
Write-Host ""

# 关键：先启动抓包，再提示插入——脚本在下面这行之后开始收包
$proc = Start-Process -FilePath $usbpcap `
    -ArgumentList "-d", $dev, "-o", $out, "-A" `
    -PassThru -WindowStyle Hidden

Start-Sleep -Seconds 2
Write-Host "抓包中……请现在敲键盘（含 Shift/大写）或移动鼠标。" -ForegroundColor Cyan
Start-Sleep -Seconds $Seconds
& $usbpcap -d $dev --stop 2>&1 | Out-Null
if (-not $proc.HasExited) { $proc.Kill() }

if (Test-Path $out) {
    Write-Host "[OK] 已保存：$out" -ForegroundColor Green
    Write-Host "下一步：用 tshark 验证 descriptor 是否在包里：" -ForegroundColor Gray
    Write-Host "  tshark -r `"$out`" -Y `"usb.bmRequestType == 0x80`" -c 5" -ForegroundColor Gray
} else {
    Write-Host "[!] 没有生成文件，检查设备号是否正确、是否需要管理员权限。" -ForegroundColor Yellow
}
