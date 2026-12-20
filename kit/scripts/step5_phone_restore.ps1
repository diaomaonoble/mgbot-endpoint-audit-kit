$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Host.UI.RawUI.WindowTitle = "第 5 步（出问题时用）：v3.4 手机遥测组件一键恢复"

$PackRoot = Split-Path -Parent $PSScriptRoot
$PyExe    = Join-Path $PackRoot "python\python.exe"
$AdbExe   = Join-Path $PackRoot "bin\adb.exe"
$EnginePy = Join-Path $PSScriptRoot "v3_deep_engine.py"

# v3.4: 5 号脚本同样补齐双签名 + 全包清单防篡改门禁
$pySig = Get-AuthenticodeSignature $PyExe
if ($pySig.Status -ne "Valid" -or $pySig.SignerCertificate.Subject -notmatch "Python Software Foundation") {
    Write-Host "[严重安全阻断!!] 内置 python.exe 数字签名异常，拒绝执行！" -ForegroundColor Red
    exit 1
}
$adbSig = Get-AuthenticodeSignature $AdbExe
if ($adbSig.Status -ne "Valid" -or $adbSig.SignerCertificate.Subject -notmatch "Google") {
    Write-Host "[严重安全阻断!!] 内置 adb.exe 数字签名异常，拒绝执行！" -ForegroundColor Red
    exit 1
}
$verJson = & $PyExe $EnginePy verify | ConvertFrom-Json
if (-not $verJson.ok) {
    Write-Host "[阻断] 工具包完整性校验失败，拒绝执行！" -ForegroundColor Red
    exit 1
}
Write-Host "[OK] 双签名 + 清单校验通过！12 位防伪指纹: $($verJson.short_fp)" -ForegroundColor Green
Write-Host ""
Write-Host "本脚本把手机上「已停用 / 已从主空间移除」的运营商、厂商遥测组件恢复为启用。" -ForegroundColor Cyan
Write-Host "适用场景：2 号脚本处理后出现无信号、不识别 SIM 卡、收不到短信等问题。" -ForegroundColor Cyan
Write-Host "请先用数据线连上手机，并在手机上点「允许 USB 调试」。" -ForegroundColor Cyan
Read-Host "准备好后按回车开始检查" | Out-Null

$adbWasUp = $false
try { $adbWasUp = [bool](& $PyExe $EnginePy adb-up | ConvertFrom-Json).up } catch {}
$Desktop  = [Environment]::GetFolderPath('Desktop')
$Stamp    = Get-Date -Format "yyyyMMdd_HHmm"
$RecFile  = Join-Path $Desktop "手机遥测组件恢复记录_$Stamp.json"
$ScanFile = Join-Path $env:TEMP "_phone_scan_$Stamp.json"

& $PyExe $EnginePy phone-scan $ScanFile | Out-Null
$ps = $null
try { $ps = Get-Content $ScanFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
Remove-Item $ScanFile -Force -ErrorAction SilentlyContinue
if (-not $ps) { Write-Host "手机检查失败。" -ForegroundColor Red; exit 1 }
foreach ($dv in @($ps.devices)) {
    if ($dv.state -ne "device") { Write-Host "手机 $($dv.serial) 状态=$($dv.state)：未授权或离线，请在手机开发者选项撤销授权后重开 USB 调试并点「允许」后重跑。" -ForegroundColor Yellow }
}
foreach ($e in @($ps.errors)) { if ($e) { Write-Host "手机检查出错: $e" -ForegroundColor Yellow } }
if (@($ps.scans).Count -eq 0) { Write-Host "未发现已授权的安卓手机。" -ForegroundColor Yellow }

$n = 0
foreach ($sc in @($ps.scans)) {
    Write-Host ""
    Write-Host "手机 $($sc.serial)：$($sc.props.'ro.product.brand') $($sc.props.'ro.product.model') | SIM: $($sc.sim)" -ForegroundColor Cyan
    $off = @($sc.items | Where-Object { $_.state -eq "disabled" -or $_.state -eq "removed" })
    if ($off.Count -eq 0) { Write-Host "  没有处于停用/移除状态的已知遥测组件，无需恢复。" -ForegroundColor Green; continue }
    foreach ($it in $off) { Write-Host "  [$($it.state_cn)] $($it.pkg) - $($it.what)" }
    Write-Host "  注意：其中有些可能是你自己或别的工具早先停用的，不一定都是本工具处理的。" -ForegroundColor DarkYellow
    $mode = (Read-Host "  全部恢复输入 a，逐项询问输入 y，跳过这台手机直接回车").Trim().ToLower()
    if ($mode -ne "a" -and $mode -ne "y") { continue }
    foreach ($it in $off) {
        if ($mode -eq "y") {
            $q = (Read-Host "  恢复 $($it.pkg)？[y/N]").Trim().ToLower()
            if ($q -ne "y") { continue }
        }
        $res = $null
        try { $res = & $PyExe $EnginePy phone-restore $RecFile $sc.serial $it.pkg | ConvertFrom-Json } catch {}
        if ($res -and $res.result -eq "ok") { $n++; Write-Host "  [已恢复] $($it.pkg)" -ForegroundColor Green }
        elseif ($res -and $res.result -eq "skipped") { Write-Host "  [无需恢复] $($it.pkg) 已是启用状态" }
        else { Write-Host "  [未成功] $($it.pkg)：$(if($res){$res.advice}else{'没有返回结果'})" -ForegroundColor Yellow }
    }
}
if (-not $adbWasUp) { & $PyExe $EnginePy adb-stop | Out-Null }
Write-Host ""
if ($n -gt 0) {
    Write-Host "共恢复 $n 个组件。建议重启手机，让运营商组件重新完成注册。记录已保存：$RecFile" -ForegroundColor Green
} else {
    Write-Host "本次没有恢复任何组件。" -ForegroundColor Yellow
}
