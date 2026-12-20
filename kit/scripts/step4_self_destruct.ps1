param([switch]$ForceNoPrompt)
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Host.UI.RawUI.WindowTitle = "第 4 步：按清单卸载清理本工具包（只删包内文件，不碰你的个人文件）"

$PackRoot = (Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path.TrimEnd('\')
$Manifest = Join-Path $PackRoot "MANIFEST.sha256"
if (-not (Test-Path -LiteralPath $Manifest)) {
    Write-Host "[安全保护] 未检测到 MANIFEST.sha256 哨兵文件，拒绝执行删除以防误操作！" -ForegroundColor Red
    exit 1
}

# 离开工具包目录，避免本窗口占用目录导致最后删不掉
Set-Location -LiteralPath $env:TEMP
[Environment]::CurrentDirectory = $env:TEMP

if (-not $ForceNoPrompt) {
    Write-Host "========================================================================" -ForegroundColor Yellow
    Write-Host "  即将删除本工具包的全部文件（python / adb / 脚本 / 3 号脚本下载的扫描器）：" -ForegroundColor Yellow
    Write-Host "  目标目录: $PackRoot" -ForegroundColor White
    Write-Host "  * 桌面上的《安全体检结果》与《安全排毒与加密证据包》不在删除范围内，会保留。" -ForegroundColor Green
    Write-Host "  * 只删除 MANIFEST.sha256 清单里列出的文件；目录只有在清空后才会删除。" -ForegroundColor Green
    Write-Host "    即使你把包解压在桌面/下载根目录，清单外的个人文件也不会被删。" -ForegroundColor Green
    Write-Host "  * 说明：这是普通删除，不是安全擦除；Windows 自身的预读/事件日志可能仍记录本工具运行过。" -ForegroundColor DarkGray
    Write-Host "========================================================================" -ForegroundColor Yellow
    $ans = (Read-Host "确认删除本工具包？(输入 yes 回车)").Trim().ToLower()
    if ($ans -ne "yes" -and $ans -ne "y") { Write-Host "已取消。"; exit }
}

$PackPrefix = $PackRoot + '\'
function In-Pack([string]$p) { return $p -and $p.StartsWith($PackPrefix, [System.StringComparison]::OrdinalIgnoreCase) }

# 1. 先让本包 adb 正常关闭后台服务，再结束仍在运行的【本包目录内】程序（不碰系统里其他 adb）
$adbExe = Join-Path $PackRoot "bin\adb.exe"
$packAdbRunning = @(Get-CimInstance Win32_Process -Filter "Name='adb.exe'" -ErrorAction SilentlyContinue | Where-Object { In-Pack $_.ExecutablePath }).Count -gt 0
if ($packAdbRunning -and (Test-Path -LiteralPath $adbExe)) { & $adbExe kill-server 2>$null | Out-Null }
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { In-Pack $_.ExecutablePath } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 600

# 2. 删除清单内文件 + 本包运行时可能生成的已知文件（3 号脚本下载的扫描器、Python 缓存）
$relFiles = New-Object System.Collections.Generic.List[string]
Get-Content -LiteralPath $Manifest -Encoding UTF8 | ForEach-Object {
    $l = $_.Trim()
    if ($l -match '^[0-9A-Fa-f]{64}  (.+)$') {
        $rel = $Matches[1].Replace('/', '\')
        if ($rel -notmatch '(^|\\)\.\.(\\|$)' -and -not [IO.Path]::IsPathRooted($rel)) { $relFiles.Add($rel) }
    }
}
foreach ($extra in @("tools\msert.exe", "tools\esetonlinescanner.exe", "tools\KVRT.exe")) { $relFiles.Add($extra) }

$selfPath = $MyInvocation.MyCommand.Path
$dirSet = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
foreach ($rf in $relFiles) {
    $fp = Join-Path $PackRoot $rf
    $d = Split-Path -Parent $fp
    while ((In-Pack ($d + '\')) -and $d.Length -gt $PackRoot.Length) { [void]$dirSet.Add($d); $d = Split-Path -Parent $d }
    if ($fp -eq $selfPath) { continue }
    $it = Get-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue
    if ($it -and -not $it.PSIsContainer -and (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) {
        Remove-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue
    }
}
# Python 缓存目录：只删里面的 .pyc
foreach ($sd in @("python", "ir", "scripts")) {
    $pc = Join-Path $PackRoot "$sd\__pycache__"
    if (Test-Path -LiteralPath $pc) {
        Get-ChildItem -LiteralPath $pc -File -Filter *.pyc -Force | Remove-Item -Force -ErrorAction SilentlyContinue
        [void]$dirSet.Add($pc)
    }
}

# 3. 目录只在为空时删除（由深到浅；scripts 目录留给最后的分离进程）
$scriptsDir = $PSScriptRoot.TrimEnd('\')
foreach ($d in ($dirSet | Sort-Object { $_.Length } -Descending)) {
    if ($d -ieq $scriptsDir) { continue }
    if ((Test-Path -LiteralPath $d) -and -not (Get-ChildItem -LiteralPath $d -Force)) {
        [IO.Directory]::Delete($d, $false)
    }
}

# 4. 删除清单本身，并列出清单外、因此被保留的东西
Remove-Item -LiteralPath $Manifest -Force -ErrorAction SilentlyContinue
$left = @(Get-ChildItem -LiteralPath $PackRoot -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $selfPath })

# 5. 分离的 cmd：等本窗口结束后删掉本脚本，再【非递归】删除 scripts 目录和包目录（非空则保留）
$cmdArgs = "/c ping 127.0.0.1 -n 4 >nul & del /f /q `"$selfPath`" 2>nul & rd `"$scriptsDir`" 2>nul & rd `"$PackRoot`" 2>nul"
Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList $cmdArgs -WorkingDirectory $env:SystemRoot -WindowStyle Hidden

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  [删除完成] 本工具包清单内的文件已删除，空目录将在几秒后自动移除。" -ForegroundColor Green
if ($left.Count -gt 0) {
    Write-Host "  以下文件不在本包清单内，已原样保留（可能是你自己的文件，请自行判断）：" -ForegroundColor Yellow
    foreach ($f in ($left | Select-Object -First 30)) { Write-Host "    - $($f.FullName)" -ForegroundColor Yellow }
}
Write-Host "  桌面的体检报告与加密证据包完好保留。现在可以关闭此窗口。" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Green
exit 0
