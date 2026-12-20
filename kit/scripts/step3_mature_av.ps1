#Requires -RunAsAdministrator
$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Host.UI.RawUI.WindowTitle = "第 3 步：大厂官版杀软复扫（强制证书链校验，防范链路劫持掉包）"

$PackRoot = Split-Path -Parent $PSScriptRoot
$ToolsDir = Join-Path $PackRoot "tools"
New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null

function Download-And-Verify([string]$url, [string]$dst, [string]$expectedSignerRegex, [string]$label) {
    Write-Host "正在从官方 HTTPS 下载 $label（建议分时段或通过加密代理进行）..." -ForegroundColor Yellow
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $dst -UseBasicParsing -ErrorAction Stop
    } catch {
        Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
        Write-Host "  [下载失败] 无法连接官方下载源：$($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  请确认已重新联网，或换用加密代理后再试；也可直接选 [4]/[5] 使用本机原生 Defender。" -ForegroundColor Yellow
        return $false
    }
    $sig = Get-AuthenticodeSignature -FilePath $dst
    Write-Host "  签名状态: $($sig.Status) | 签发给: $($sig.SignerCertificate.Subject)" -ForegroundColor Cyan
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch $expectedSignerRegex -or (-not $sig.TimeStamperCertificate)) {
        Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
        Write-Host "  [安全阻断!!] 签名/时间戳校验未通过，已立刻删除（防范下载链路中间人掉包）！" -ForegroundColor Red
        return $false
    }
    Write-Host "  [校验通过] 官方正版签名 + 时间戳证书链完好！" -ForegroundColor Green
    return $true
}

while ($true) {
    Write-Host ""
    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host "    成熟官方杀毒复扫（因证据已进 .evpack 加密容器，扫全盘也不会误删证据）" -ForegroundColor Cyan
    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host "  [1] 微软官方免安装扫描器 Microsoft Safety Scanner (msert.exe)" -ForegroundColor Green
    Write-Host "  [2] 欧洲 ESET Online Scanner（公开追踪并披露 Evasive Panda / MgBot 的安全厂商）" -ForegroundColor Yellow
    Write-Host "  [3] 卡巴斯基官方免安装扫描器 KVRT" -ForegroundColor White
    Write-Host "  [4] 使用本机原生 Microsoft Defender 执行快速 / 全面扫描" -ForegroundColor White
    Write-Host "  [5] 启动 Microsoft Defender 脱机扫描（重启进入底层查杀顽固后门）" -ForegroundColor Magenta
    Write-Host "  [0] 退出" -ForegroundColor Gray
    $c = (Read-Host "请选择 (1/2/3/4/5/0)").Trim()
    if ($c -eq "0") { break }
    elseif ($c -eq "1") {
        $m = Join-Path $ToolsDir "msert.exe"
        $need = $true
        if (Test-Path $m) {
            $sig = Get-AuthenticodeSignature $m
            if (((Get-Date) - (Get-Item $m).LastWriteTime).TotalDays -lt 9 -and $sig.Status -eq "Valid" -and $sig.SignerCertificate.Subject -match "Microsoft Corporation") { $need = $false }
        }
        if ($need) { if (-not (Download-And-Verify "https://go.microsoft.com/fwlink/?LinkId=212732" $m "Microsoft Corporation" "Microsoft Safety Scanner")) { continue } }
        Start-Process -FilePath $m
    }
    elseif ($c -eq "2") {
        $e = Join-Path $ToolsDir "esetonlinescanner.exe"
        if (Download-And-Verify "https://download.eset.com/com/eset/tools/online_scanner/latest/esetonlinescanner.exe" $e "ESET" "ESET Online Scanner") { Start-Process -FilePath $e }
    }
    elseif ($c -eq "3") {
        $k = Join-Path $ToolsDir "KVRT.exe"
        if (Download-And-Verify "https://devbuilds.s.kaspersky-labs.com/devbuilds/KVRT/latest/full/KVRT.exe" $k "Kaspersky" "Kaspersky KVRT") { Start-Process -FilePath $k }
    }
    elseif ($c -eq "4") {
        Start-Service WinDefend -ErrorAction SilentlyContinue
        Update-MpSignature -ErrorAction SilentlyContinue
        $m2 = (Read-Host "  [1] 快速扫描  [2] 全面扫描").Trim()
        if ($m2 -eq "2") { Start-MpScan -ScanType FullScan } else { Start-MpScan -ScanType QuickScan }
        Write-Host "Defender 扫描完成！" -ForegroundColor Green
    }
    elseif ($c -eq "5") {
        Write-Host "  [!] 脱机扫描会在几十秒内重启电脑，进入微软恢复环境全盘查杀（约 10~15 分钟），请先保存好所有打开的文档！" -ForegroundColor Yellow
        $ok = (Read-Host "  确认立刻启动 Defender 脱机扫描并重启？(输入 yes 确认)").Trim().ToLower()
        if ($ok -eq "yes") {
            Start-Service WinDefend -ErrorAction SilentlyContinue
            Update-MpSignature -ErrorAction SilentlyContinue
            Start-MpWDOScan
        } else {
            Write-Host "  已取消脱机扫描。" -ForegroundColor Gray
        }
    }
}
