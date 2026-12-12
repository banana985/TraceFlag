param(
    [string]$Python = "",
    [switch]$SkipZip
)

# 打 Windows 绿色包（GUI + CLI 双 exe + 便携 tshark），输出 dist\TraceFlag-v<ver>-win64.zip
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File build_win64.ps1
#   powershell -ExecutionPolicy Bypass -File build_win64.ps1 -SkipZip
#   powershell -ExecutionPolicy Bypass -File build_win64.ps1 -Python <python.exe>
#
# 前置：pip install pyinstaller；dist\TraceFlag\tshark 里要有便携版 tshark 4.4.2
# 注意：不要设 $ErrorActionPreference='Stop'——PyInstaller 往 stderr 打 DEPRECATION 会被
#       PowerShell 当成终止错误，误判构建失败。这里统一用 2> 日志 + 查 $LASTEXITCODE。

$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

$py = $Python
if (-not $py) { $py = 'python' }
Write-Host "[0/6] Python: $py"

# 版本号唯一来源：src\traceflag\__init__.py
$init = Get-Content "$here\src\traceflag\__init__.py" -Raw
if ($init -notmatch '__version__\s*=\s*"([^"]+)"') { throw "读不到版本号" }
$Version = $Matches[1]
Write-Host "[1/6] 版本 $Version"

$dist = "$here\dist"
$app = "$dist\TraceFlag"
$tmp = "$env:TEMP\tf-pkg-$Version"
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $tmp | Out-Null

# 便携 tshark 与 GPL 文本先备份（PyInstaller 会重建 dist\TraceFlag）
if (Test-Path "$app\tshark") {
    Copy-Item "$app\tshark" $tmp -Recurse -Force
} elseif (-not (Test-Path "$tmp\tshark")) {
    throw "缺便携 tshark：$app\tshark"
}
if (Test-Path "$app\LICENSE-TSHARK-GPLv2.txt") {
    Copy-Item "$app\LICENSE-TSHARK-GPLv2.txt" $tmp -Force
} elseif (Test-Path "$here\LICENSE-TSHARK-GPLv2.txt") {
    Copy-Item "$here\LICENSE-TSHARK-GPLv2.txt" $tmp -Force
} else {
    Write-Host "[warn] 没找到 tshark 的 GPL 文本，包里会缺许可全文" -ForegroundColor Yellow
}
Write-Host "[2/6] 已备份 tshark 与许可文本"

$log = "$env:TEMP\tf-build-$Version.log"
Remove-Item $log -ErrorAction SilentlyContinue

Write-Host "[3/6] 构建 GUI（onedir）..."
& $py -m PyInstaller TraceFlag.spec --noconfirm --log-level ERROR 2> $log
$rc1 = $LASTEXITCODE

Write-Host "[4/6] 构建 CLI（onefile）..."
& $py -m PyInstaller TraceFlagCLI.spec --noconfirm --log-level ERROR 2>> $log
$rc2 = $LASTEXITCODE

if ($rc1 -ne 0 -or $rc2 -ne 0) {
    Write-Host "构建失败：gui=$rc1 cli=$rc2" -ForegroundColor Red
    Get-Content $log -Tail 25
    exit 1
}

Write-Host "[5/6] 组装..."
# 裁剪 PyInstaller 冗余：tkinter 只留中英文翻译，删时区/logo/演示数据
# （PyInstaller 默认把 Tcl/Tk 全语言 msg、tzdata、logo 图片全打进来，几百个文件纯噪音）
$internal = "$app\_internal"
if (Test-Path $internal) {
    $keep = @('en.msg','zh_cn.msg')
    foreach ($dir in @("$internal\_tcl_data\msgs", "$internal\_tk_data\msgs")) {
        if (Test-Path $dir) {
            Get-ChildItem $dir -File | Where-Object { $keep -notcontains $_.Name } |
                Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item "$internal\_tcl_data\tzdata" -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "$internal\_tk_data\images" -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "$internal\_tk_data\demos" -Recurse -Force -ErrorAction SilentlyContinue
    $left = (Get-ChildItem $internal -Recurse -File).Count
    Write-Host "      裁剪后 _internal 文件数：$left"
}
Copy-Item "$dist\TraceFlagCLI.exe" "$app\TraceFlagCLI.exe" -Force
Copy-Item "$tmp\tshark" "$app\" -Recurse -Force
if (Test-Path "$tmp\LICENSE-TSHARK-GPLv2.txt") {
    Copy-Item "$tmp\LICENSE-TSHARK-GPLv2.txt" "$app\" -Force
}
Copy-Item "$here\packaging\USAGE.txt" "$app\使用说明.txt" -Force
Copy-Item "$here\LICENSE" "$app\LICENSE" -Force

& "$app\TraceFlagCLI.exe" --version

if ($SkipZip) {
    Write-Host "[6/6] 跳过压缩。目录：$app"
    exit 0
}

$zip = "$dist\TraceFlag-v$Version-win64.zip"
Remove-Item $zip -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $app, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $true)

$fi = Get-Item $zip
$sha = (Get-FileHash $zip -Algorithm SHA256).Hash
Write-Host ("[6/6] 完成：{0}  {1:N1} MB  SHA256 {2}" -f $fi.Name, ($fi.Length/1MB), $sha)
