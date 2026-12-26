#Requires -RunAsAdministrator
$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Host.UI.RawUI.WindowTitle = "第 2 步：v4.2 零白名单加密留证 + 核验式抗复活清毒 + 安全加固"

$PackRoot = Split-Path -Parent $PSScriptRoot
$PyExe    = Join-Path $PackRoot "python\python.exe"
$AdbExe   = Join-Path $PackRoot "bin\adb.exe"
$EnginePy = Join-Path $PSScriptRoot "v3_deep_engine.py"
$DecPy    = Join-Path $PSScriptRoot "evpack_decryptor.py"
$DestrPs1 = Join-Path $PSScriptRoot "step4_self_destruct.ps1"
$Utf8Bom  = New-Object Text.UTF8Encoding($true)

# 2 号脚本执行写操作前同样强制双签名 + 全包清单门禁
Write-Host "[防篡改自检 1/2] 正在校验内置 Python & Google ADB 官方数字签名..." -ForegroundColor Cyan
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
Write-Host "[防篡改自检 2/2] 正在校验全包 SHA-256 清单..." -ForegroundColor Cyan
$verJson = & $PyExe $EnginePy verify | ConvertFrom-Json
if (-not $verJson.ok) {
    Write-Host "[阻断] 工具包完整性校验失败：$($verJson.mismatches -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host "[OK] 双签名 + 清单校验通过！12 位防伪指纹: $($verJson.short_fp)" -ForegroundColor Green

$confirm = (Read-Host "确认开始【认证加密留证(0杀软白名单) -> 抗复活清毒 -> 封堵公开 MgBot C2 IP】？(输入 y 继续)").Trim().ToLower()
if ($confirm -ne "y") { Write-Host "已取消。"; exit }

$Desktop  = [Environment]::GetFolderPath('Desktop')
$Stamp    = Get-Date -Format "yyyyMMdd_HHmm"
$OutBase  = $Desktop
# 检查桌面所在盘剩余空间，低于 500MB 时自动改选剩余空间最大的本地盘，防爆盘截断证据包
$deskRoot = ([IO.Path]::GetPathRoot($Desktop)).TrimEnd(':\')
$deskDrv  = Get-PSDrive -Name $deskRoot -ErrorAction SilentlyContinue
if ($deskDrv -and ($deskDrv.Free / 1MB) -lt 500) {
    $bestDrv = Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | Where-Object { $_.Used -ne $null -and ($_.Free / 1MB) -ge 1024 } | Sort-Object Free -Descending | Select-Object -First 1
    if ($bestDrv) {
        $OutBase = "$($bestDrv.Name):\"
        Write-Host "[!] 检测到 $deskRoot 盘剩余空间不足 500MB，为防止证据包写爆损坏，已改存到 $OutBase" -ForegroundColor Yellow
    }
}

$OutDir   = Join-Path $OutBase "安全排毒与加密证据包_$($env:COMPUTERNAME)_$Stamp"
$StageDir = Join-Path $OutDir "_stage_tmp_wipe"
$LogFile  = Join-Path $OutDir "排毒与加固验收日志.txt"
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

$log = New-Object System.Collections.Generic.List[string]
function Log([string]$m, [string]$col="White") {
    $s = "[$(Get-Date -Format 'HH:mm:ss')] $m"
    $log.Add($s); Write-Host $s -ForegroundColor $col
}

function Is-SafeNotReparse([string]$path) {
    if (-not (Test-Path $path)) { return $false }
    $it = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        Log "[安全阻断!!] 检测到符号链接/NTFS Junction 陷阱，拒绝操作: $path" "Red"
        return $false
    }
    return $true
}

$manifest = New-Object System.Collections.Generic.List[string]
$manifest.Add("========================================================================")
$manifest.Add("    可疑样本与隔离库 证据校验清单 (本文件明文留存，样本已加密锁入 .evpack)")
$manifest.Add("    主机: $($env:COMPUTERNAME)  时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')")
$manifest.Add("========================================================================")
$manifest.Add("")

$evCount = 0
function Stage-Ev([string]$src, [string]$rel, [string]$desc) {
    if (Is-SafeNotReparse $src) {
        $dst = Join-Path $StageDir $rel
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
        Copy-Item -LiteralPath $src -Destination $dst -Force
        $fi = Get-Item -LiteralPath $src -Force
        $h  = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
        $manifest.Add("[证据] $desc | 原路径=$src | 大小=$($fi.Length)B | 创建=$($fi.CreationTime) | SHA256=$h")
        $script:evCount++
        Log "已暂存证据: $rel" "Green"
    }
}

function Test-MgBotOdbcDir([string]$dirPath) {
    if (-not (Is-SafeNotReparse $dirPath)) { return $false }
    $pluginRe = '(?i)^(agentpwd|cbmrpa|jsontl|kstrcs|magoo|maillfpassword|prsm|qmsdp|sebasek|wcdbcrk|zydgzww)\.(dll|cfg|nom|stp)$'
    $hitFile = Get-ChildItem -LiteralPath $dirPath -Recurse -File -Depth 3 -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -match $pluginRe) -or
        ($_.Name -match '(?i)\.(udk|nom|stp)$') -or
        ($_.Name -match '(?i)^(sdjndkla\.txt|.*tree\.adfjoi|Cbmrpa\.dat|Kstrcs\.dal)$')
    } | Select-Object -First 1
    if ($hitFile) { return $true }
    $hitSub = Get-ChildItem -LiteralPath $dirPath -Directory -Depth 2 -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match '(?i)^(PStatus|pRsm|qmsdp|wcdbcrk|Sebasek)$'
    } | Select-Object -First 1
    return [bool]$hitSub
}

function Safe-RemoveVerified([string]$targetPath, [bool]$isDir = $false) {
    if (-not (Is-SafeNotReparse $targetPath)) { return $false }
    if ($isDir) {
        Remove-Item -LiteralPath $targetPath -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Remove-Item -LiteralPath $targetPath -Force -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path -LiteralPath $targetPath)) {
        Log "已核实清除: $targetPath" "Green"
        return $true
    } else {
        Log "[清除未完成!!] 文件/目录仍存在（可能被进程占用或权限受限）: $targetPath" "Red"
        return $false
    }
}

$mfClean = @()
if (Is-SafeNotReparse "C:\ProgramData\Microsoft\MF") {
    Get-ChildItem "C:\ProgramData\Microsoft\MF" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        if (Is-SafeNotReparse $_.FullName) {
            $sub = $_
            $hit = Get-ChildItem $sub.FullName -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(goopdate\.dll|evtengt\.exe)$' }
            if ($hit) {
                $mfClean += $sub.FullName
                Get-ChildItem $sub.FullName -File | ForEach-Object { Stage-Ev $_.FullName ("MF\$($sub.Name)\$($_.Name).disabled") "匹配公开 MgBot 路径特征的核心文件" }
            }
        }
    }
}
$ehomeClean = @()
foreach ($ef in @("perf.dat","status.dat","Default.def","DBTrans.db")) {
    $ep = "C:\ProgramData\Microsoft\eHome\$ef"
    if (Is-SafeNotReparse $ep) {
        $ehomeClean += $ep
        Stage-Ev $ep ("eHome\$ef.disabled") "匹配公开 MgBot eHome 特征文件"
    }
}
$odbcClean = @()
foreach ($odbcRoot in @("C:\Users\Public\AppData\Local\Microsoft\ODBC", "C:\Users\Public\AppData\Local\Windows\ODBC", "C:\Program Files\Common Files\ODBC\ODBC0", "C:\Windows\ODBC")) {
    if (Test-Path -LiteralPath $odbcRoot) {
        if (Test-MgBotOdbcDir $odbcRoot) {
            $odbcClean += $odbcRoot
            $tag = ($odbcRoot -replace '^[A-Za-z]:\\', '' -replace '[\\/:*?"<>| ]+', '_')
            Get-ChildItem $odbcRoot -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                if (Is-SafeNotReparse $_.FullName) {
                    $rel = $_.FullName.Substring($odbcRoot.Length).TrimStart('\')
                    Stage-Ev $_.FullName ("$tag\$rel.disabled") "匹配公开 MgBot ODBC 特征目录文件"
                }
            }
        } else {
            Log "[安全跳过] 目录存在但未命中任何 MgBot 特征，不采集不删除: $odbcRoot" "Yellow"
        }
    }
}
if (Is-SafeNotReparse "C:\ProgramData\Huorong\Sysdiag\QuarantineEx.db") {
    Stage-Ev "C:\ProgramData\Huorong\Sysdiag\QuarantineEx.db" "Huorong\QuarantineEx.db" "火绒隔离库索引只读快照"
}

$manifestPath = Join-Path $OutDir "SHA256_取证清单与校验摘要.txt"
[IO.File]::WriteAllText($manifestPath, ($manifest -join "`r`n"), $Utf8Bom)
Copy-Item $manifestPath (Join-Path $StageDir "SHA256_取证清单与校验摘要.txt") -Force

# Generate random 16-char password (NEVER put into clipboard!) & encrypt to .evpack
$evpackPath = Join-Path $OutDir "安全隔离加密证据包_$($env:COMPUTERNAME)_$Stamp.evpack"
$vaultReady = $false
if ($evCount -gt 0) {
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 16; $rng.GetBytes($bytes)
    $pwdRaw = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
    $vaultPwd = "$($pwdRaw.Substring(0,4))-$($pwdRaw.Substring(4,4))-$($pwdRaw.Substring(8,4))-$($pwdRaw.Substring(12,4))"

    $encRes = & $PyExe $EnginePy encrypt $StageDir $evpackPath $vaultPwd | ConvertFrom-Json
    if ($encRes.ok) {
        $vaultReady = $true
        Copy-Item $DecPy (Join-Path $OutDir "离线解密工具_evpack_decryptor.py") -Force
        Log "认证加密证据包已生成（未添加任何 Defender 排除项）" "Cyan"
        Log "  文件路径: $evpackPath" "Cyan"
        Log "  SHA-256 : $($encRes.sha256)" "Cyan"
        Write-Host ""
        Write-Host "========================================================================" -ForegroundColor Yellow
        Write-Host "  [*] 请立刻用纸笔抄下证据包解密口令（不会写入剪贴板，以防被剪贴板监听读取）：" -ForegroundColor Yellow
        Write-Host "     >>>   $vaultPwd   <<<" -ForegroundColor Green
        Write-Host "========================================================================" -ForegroundColor Yellow
        Read-Host "  抄好口令后按回车继续" | Out-Null
    }
} else {
    Log "本机未发现需打包的公开特征样本文件，跳过生成 .evpack。" "Yellow"
}

# Immediately wipe unencrypted staging folder
Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue

# 严格盘点待清理目标（校验 VTS 服务路径与 evtengt 进程路径，严禁盲删！）
$vtsMalicious = $null
$vtsCim = Get-CimInstance Win32_Service -Filter "Name='VTS'" -ErrorAction SilentlyContinue
if ($vtsCim) {
    if ($vtsCim.PathName -match '(?i)(ProgramData|Users\\Public|Common Files\\ODBC|\\Temp\\|evtengt\.exe)') {
        $vtsMalicious = $vtsCim
    } else {
        Log "[安全跳过] 存在名为 VTS 的服务但路径不在高危目录，拒绝盲删: $($vtsCim.PathName)" "Yellow"
    }
}
$evtProcs = @(Get-CimInstance Win32_Process -Filter "Name='evtengt.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.ExecutablePath -match '(?i)(ProgramData|Users\\Public|Common Files\\ODBC|\\Temp\\)'
})

$pendingSummary = New-Object System.Collections.Generic.List[string]
if ($vtsMalicious) { $pendingSummary.Add("[服务] VTS ($($vtsMalicious.PathName))") }
foreach ($epProc in $evtProcs) { $pendingSummary.Add("[进程] PID=$($epProc.ProcessId) $($epProc.ExecutablePath)") }
foreach ($md in $mfClean) { $pendingSummary.Add("[目录] $md") }
foreach ($efp in $ehomeClean) { $pendingSummary.Add("[文件] $efp") }
foreach ($od in $odbcClean) { $pendingSummary.Add("[目录] $od (已核实含 MgBot 特征)") }

# Anti-Resurrection Removal (strictly after vault sealed + itemized user confirmation!)
if ($pendingSummary.Count -eq 0) {
    Log "本机未命中任何公开 MgBot 清理目标（干净电脑无需执行清毒步骤），直接跳至可选安全加固。" "Green"
} elseif ($evCount -eq 0 -or $vaultReady) {
    Write-Host ""
    Write-Host "================ 待清理 MgBot 目标明细（请核对后决定） ================" -ForegroundColor Yellow
    foreach ($item in $pendingSummary) { Write-Host "  - $item" -ForegroundColor White }
    Write-Host "========================================================================" -ForegroundColor Yellow
    $delOk = (Read-Host "确认按上述清单执行清除？输入 y 确认删除，直接回车跳过清删并继续后续加固 [y/N]").Trim().ToLower()
    if ($delOk -eq "y") {
        $failCount = 0
        if ($vtsMalicious) {
            Stop-Service -Name "VTS" -Force -ErrorAction SilentlyContinue
            & "$env:SystemRoot\System32\sc.exe" delete VTS | Out-Null
            Start-Sleep -Milliseconds 500
            $vtsAfter = Get-CimInstance Win32_Service -Filter "Name='VTS'" -ErrorAction SilentlyContinue
            if (-not $vtsAfter) {
                Log "已核实停止并删除异常服务 VTS" "Green"
            } else {
                $failCount++
                Log "[注意] 服务 VTS 处于待删除或清除未完成状态（重启后核实）: State=$($vtsAfter.State)" "Yellow"
            }
        }
        foreach ($epProc in $evtProcs) {
            Stop-Process -Id $epProc.ProcessId -Force -ErrorAction SilentlyContinue
            if (-not (Get-Process -Id $epProc.ProcessId -ErrorAction SilentlyContinue)) {
                Log "已核实结束异常进程 evtengt.exe (PID=$($epProc.ProcessId))" "Green"
            } else {
                $failCount++
                Log "[清除未完成!!] 进程 evtengt.exe (PID=$($epProc.ProcessId)) 仍在运行" "Red"
            }
        }
        foreach ($md in $mfClean) { if (-not (Safe-RemoveVerified $md $true)) { $failCount++ } }
        foreach ($efp in $ehomeClean) { if (-not (Safe-RemoveVerified $efp $false)) { $failCount++ } }
        foreach ($od in $odbcClean) { if (-not (Safe-RemoveVerified $od $true)) { $failCount++ } }

        if ($failCount -gt 0) {
            Log "[告警] 有 $failCount 项未能即时清除，请重启进入 Windows 安全模式或运行 3 号脚本脱机扫描！" "Red"
        }

        Log "等待 10 秒执行抗复活复核（检测内存驻留模块是否原地再生）..." "Yellow"
        Start-Sleep -Seconds 10
        $vtsRev = Get-CimInstance Win32_Service -Filter "Name='VTS'" -ErrorAction SilentlyContinue
        $vtsRevHit = ($vtsRev -and $vtsRev.PathName -match '(?i)(ProgramData|Users\\Public|Common Files\\ODBC|\\Temp\\|evtengt\.exe)')
        $revived = (Test-Path "C:\ProgramData\Microsoft\eHome\perf.dat") -or $vtsRevHit
        if ($revived) {
            Log "[红灯告警!!] 检测到目标文件/服务在清除后原地再生！请勿插手机，建议进 Windows 安全模式或用 3 号脚本脱机扫描！" "Red"
        } else {
            Log "[抗复活复核通过] 10 秒内零再生痕迹！" "Green"
        }
    } else {
        Log "用户选择跳过清删，仅继续后续可选安全加固。" "Yellow"
    }
} else {
    Log "[安全阻断] 加密证据包未成功封装，已拒绝执行清删以防证据丢失。" "Red"
}

# 检测并逐项询问移除高危系统目录/系统进程 Defender 排除项（不动用户自加白名单）
$mpPref = Get-MpPreference -ErrorAction SilentlyContinue
$dangerPathRe = '(?i)^([a-z]:\\?|[a-z]:\\(users|programdata|windows|windows\\system32|windows\\syswow64|windows\\apppatch|windows\\temp|perflogs)\\?|%temp%|%appdata%|%programdata%)$'
$dangerProcRe = '(?i)^(netcfg\.exe|xwizard\.exe|powershell\.exe|cmd\.exe|wscript\.exe|cscript\.exe|rundll32\.exe|regsvr32\.exe|mshta\.exe)$'
$dPaths = @($mpPref.ExclusionPath | Where-Object { $_ -and $_ -match $dangerPathRe })
$dProcs = @($mpPref.ExclusionProcess | Where-Object { $_ -and $_ -match $dangerProcRe })
if ($dPaths.Count -gt 0 -or $dProcs.Count -gt 0) {
    Write-Host ""
    Write-Host "========================================================================" -ForegroundColor Red
    Write-Host "  [高危致盲清理] 检测到 Windows Defender 存在以下高危系统排除项：" -ForegroundColor Red
    foreach ($dp in $dPaths) { Write-Host "    - [路径] $dp" -ForegroundColor Yellow }
    foreach ($dr in $dProcs) { Write-Host "    - [进程] $dr" -ForegroundColor Yellow }
    Write-Host "  （你自己在游戏/工具目录加的普通白名单不会被触碰）" -ForegroundColor Cyan
    Write-Host "========================================================================" -ForegroundColor Red
    $qEx = (Read-Host "是否移除以上高危系统目录/进程排除项，恢复杀软正常防护？[Y/n]").Trim().ToLower()
    if ($qEx -ne "n") {
        foreach ($dp in $dPaths) { Remove-MpPreference -ExclusionPath $dp -ErrorAction SilentlyContinue; Log "已移除高危 Defender 路径排除项: $dp" "Green" }
        foreach ($dr in $dProcs) { Remove-MpPreference -ExclusionProcess $dr -ErrorAction SilentlyContinue; Log "已移除高危 Defender 进程排除项: $dr" "Green" }
    }
}

# Firewall block 12 publicly reported MgBot C2 IPs (incl. 2025 dynamic Slot 12: 38.181.175.41)
$ips = @('123.139.57.103','60.29.226.181','61.135.185.29','103.27.110.232','140.205.220.98','60.28.124.21','112.80.248.27','58.68.255.45','117.121.133.33','116.213.178.11','103.96.128.11','38.181.175.41')
foreach ($rn in @('BLOCK_APT_EvasivePanda_MgBot_C2_Outbound','BLOCK_APT_EvasivePanda_MgBot_C2_Inbound')) {
    Get-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}
New-NetFirewallRule -DisplayName 'BLOCK_APT_EvasivePanda_MgBot_C2_Outbound' -Direction Outbound -Action Block -RemoteAddress $ips -Profile Any -Enabled True | Out-Null
New-NetFirewallRule -DisplayName 'BLOCK_APT_EvasivePanda_MgBot_C2_Inbound'  -Direction Inbound  -Action Block -RemoteAddress $ips -Profile Any -Enabled True | Out-Null
Log "Windows 防火墙已双向封堵 12 个公开威胁情报披露的 MgBot C2 IP。" "Green"

# Hardening prompts
$q1 = (Read-Host "是否禁用 Guest 账户并封堵公网 SMB 445 / 全网 RDP 3389？[Y/n]").Trim().ToLower()
if ($q1 -ne "n") {
    Disable-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object {
        ($_.Profile -match 'Public' -and ($_.DisplayName -match 'SMB|445')) -or ($_.DisplayName -match '远程登录端口|RDP|3389')
    } | Disable-NetFirewallRule -ErrorAction SilentlyContinue
    Log "已禁用 Guest 并封堵公网 445 / 全网 3389。" "Green"
}

$rSvcs = Get-Service | Where-Object { $_.Name -match 'HskFileService|Sunlogin|\bToDesk|GameViewer|RemoteRegistry|TermService|WinRM|AnyDesk|TeamViewer' }
if ($rSvcs) {
    $rSvcs | Format-Table Name, Status, StartType -AutoSize
    $q2 = (Read-Host "是否全部停止并永久禁用以上远程控制服务？(若正被远程协助请选 N) [y/N]").Trim().ToLower()
    if ($q2 -eq "y") {
        foreach ($rs in $rSvcs) {
            Stop-Service -Name $rs.Name -Force -ErrorAction SilentlyContinue
            Set-Service -Name $rs.Name -StartupType Disabled -ErrorAction SilentlyContinue
            Log "已停止并禁用远程服务: $($rs.Name)" "Green"
        }
    }
}

$q3 = (Read-Host "是否启用 Microsoft Defender 12 条核心 ASR 防护规则（防宏/防注入/防 LSASS 窃密/防 WMI 持久化/防混淆脚本/防勒索）？[Y/n]").Trim().ToLower()
if ($q3 -ne "n") {
    $asr12 = @(
        "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
        "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b",
        "3b576869-a4ec-4529-8536-b80a7769e899",
        "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
        "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c",
        "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
        "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
        "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
        "e6db77e5-3df2-4cf1-b95a-636979351e5b",
        "5beb7efe-fd9a-4556-801d-275e5ffc04cc",
        "d3e037e1-3eb8-44c8-a917-57927947596d",
        "c1db55ab-c21a-4637-bb3f-a12568109d35"
    )
    foreach ($g in $asr12) {
        Add-MpPreference -AttackSurfaceReductionRules_Ids $g -AttackSurfaceReductionRules_Actions Enabled -ErrorAction SilentlyContinue
    }
    Set-MpPreference -PUAProtection Enabled -EnableNetworkProtection Enabled -ErrorAction SilentlyContinue
    $asrNow = @((Get-MpPreference -ErrorAction SilentlyContinue).AttackSurfaceReductionRules_Ids | Where-Object { $_ }).Count
    if ($asrNow -gt 0) {
        Log "已启用 Defender ASR + PUA/网络防护（实际回读已生效 ASR 规则: $asrNow 条，0 条新增白名单）。" "Green"
    } else {
        Log "已写入 Defender ASR 规则，但当前回读生效为 0 条（若本机装有火绒等第三方杀软，Defender 处于被动模式属正常现象）。" "Yellow"
    }
}

$q4 = (Read-Host "是否开启 LSA 凭据进程保护（RunAsPPL=1，防窃密工具读取登录密码，重启后生效，不影响日常使用）？[y/N]").Trim().ToLower()
if ($q4 -eq "y") {
    $lsaKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    # 安全铁律：绝不对已存在的系统关键注册表键调用 New-Item -Force（会清空原有键值！），仅在键存在且原值完整时 Set-ItemProperty
    $lsaPre = Get-ItemProperty -Path $lsaKey -ErrorAction SilentlyContinue
    if ((Test-Path -LiteralPath $lsaKey) -and $lsaPre -and $lsaPre.'Authentication Packages') {
        Set-ItemProperty -Path $lsaKey -Name "RunAsPPL" -Value 1 -Type DWord -ErrorAction SilentlyContinue
        $lsaPost = Get-ItemProperty -Path $lsaKey -ErrorAction SilentlyContinue
        if ($lsaPost.RunAsPPL -eq 1 -and $lsaPost.'Authentication Packages') {
            Log "已安全开启 LSA RunAsPPL=1（已回读确认 Authentication Packages 完好，下次重启生效）。" "Green"
        } else {
            Log "[!] RunAsPPL 写入未通过回读校验，已跳过（原有登录配置未受影响）。" "Yellow"
        }
    } else {
        Log "[!] 未能安全读取原生 Control\Lsa 键，已拒绝修改以保护系统登录配置。" "Yellow"
    }
}

# ===== 安卓手机：预装运营商 / 厂商遥测与终端管理组件逐项处理（默认不动，可恢复） =====
$phoneChanged = $false
$phoneDone = New-Object System.Collections.Generic.List[object]
Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  [可选] 安卓手机：预装运营商 / 厂商遥测与终端管理组件逐项处理" -ForegroundColor Cyan
Write-Host "  每一项都会先说明作用再问你，默认不动；处理过的可用 5 号脚本一键恢复。" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
$qp = (Read-Host "是否检查并处理已用 USB 调试连接的安卓手机？[y/N]").Trim().ToLower()
if ($qp -eq "y") {
    $adbWasUp = $false
    try { $adbWasUp = [bool](& $PyExe $EnginePy adb-up | ConvertFrom-Json).up } catch {}
    $PhoneRec  = Join-Path $OutDir "手机遥测组件处理记录.json"
    $PhoneScan = Join-Path $OutDir "_phone_scan.json"
    Write-Host "正在只读检查手机（约 10~30 秒）..." -ForegroundColor Yellow
    & $PyExe $EnginePy phone-scan $PhoneScan | Out-Null
    $ps = $null
    try { $ps = Get-Content $PhoneScan -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
    Remove-Item $PhoneScan -Force -ErrorAction SilentlyContinue
    if (-not $ps) { Log "手机检查失败，已跳过手机部分。" "Yellow"; $ps = [pscustomobject]@{ devices = @(); scans = @(); errors = @() } }
    foreach ($dv in @($ps.devices)) {
        if ($dv.state -ne "device") { Log "手机 $($dv.serial) 状态=$($dv.state)：未授权或离线，请在手机开发者选项撤销授权后重开 USB 调试并点「允许」后重跑 2 号脚本。" "Yellow" }
    }
    foreach ($e in @($ps.errors)) { if ($e) { Log "手机检查出错: $e" "Yellow" } }
    if (@($ps.scans).Count -eq 0) { Log "未发现已授权的安卓手机，跳过手机部分。" "Yellow" }

    foreach ($sc in @($ps.scans)) {
        Write-Host ""
        Log "手机 $($sc.serial)：$($sc.props.'ro.product.brand') $($sc.props.'ro.product.model') | SIM: $($sc.sim)" "Cyan"
        if (@($sc.items).Count -eq 0) { Log "  未发现清单内的预装运营商/厂商遥测组件。" "Green"; continue }
        foreach ($it in @($sc.items)) {
            $tag = $it.state_cn
            if ($it.running_pid) { $tag += "·正在运行" }
            $kind = if ($it.cat -eq "carrier") { "运营商" } else { "厂商" }
            Write-Host ("  [{0}] ({1}) {2} - {3}" -f $tag, $kind, $it.pkg, $it.what)
        }
        $offer = @($sc.items | Where-Object { $_.offer })
        $noOffer = @($sc.items | Where-Object { $_.state -eq "enabled" -and -not $_.offer })
        foreach ($it in $noOffer) { Log "  [不提供处理] $($it.pkg)：$($it.note)" "DarkYellow" }
        if ($offer.Count -eq 0) { Log "  这台手机没有可由本工具处理的启用中遥测组件。" "Green"; continue }

        Write-Host ""
        Write-Host "  下面逐项询问。停用后该组件不再运行、不再上报；通话、短信、上网一般不受影响。" -ForegroundColor Yellow
        Write-Host "  任何一项出问题：运行 5 号脚本一键恢复，或在手机「设置-应用-显示系统程序」里重新启用。" -ForegroundColor Yellow
        if ($sc.telecom_sim) { Write-Host "  [!] 这台手机插着电信卡：带「电信卡注意」说明的组件建议选 N。" -ForegroundColor Red }
        foreach ($it in $offer) {
            Write-Host ""
            $kind = if ($it.cat -eq "carrier") { "运营商" } else { "厂商" }
            Write-Host "  ($kind) $($it.pkg)  [$($it.vendor)]  当前：$($it.state_cn)$(if($it.running_pid){'·正在运行'})" -ForegroundColor White
            Write-Host "     作用：$($it.what)"
            if ($it.note) { Write-Host "     说明：$($it.note)" -ForegroundColor DarkYellow }
            $a = (Read-Host "     是否停用这一项？[y/N]").Trim().ToLower()
            if ($a -ne "y") { Log "  [保留] $($it.pkg)（你选择不处理）"; continue }
            $res = $null
            try { $res = & $PyExe $EnginePy phone-clean $PhoneRec $sc.serial $it.pkg | ConvertFrom-Json } catch {}
            if (-not $res) { Log "  [失败] $($it.pkg)：处理程序没有返回结果，手机状态请以 5 号脚本复查为准。" "Yellow"; continue }
            switch ($res.result) {
                "ok" {
                    $phoneChanged = $true
                    $phoneDone.Add($res)
                    $how = if ($res.method -eq "disable-user") { "已停用" } else { "已从主空间移除（数据保留，可恢复）" }
                    Log "  [已处理] $($it.pkg)：$how" "Green"
                }
                "skipped" { Log "  [跳过] $($it.pkg)：$($res.advice)" }
                "refused" { Log "  [未处理] $($it.pkg)：$($res.advice)" "Yellow" }
                default   { Log "  [未成功] $($it.pkg)：$($res.advice)" "Yellow" }
            }
        }
    }
    if (-not $adbWasUp) { & $PyExe $EnginePy adb-stop | Out-Null }

    if ($phoneChanged) {
        $howTo = New-Object System.Collections.Generic.List[string]
        $howTo.Add("手机遥测组件处理记录与恢复方法（$(Get-Date -Format 'yyyy-MM-dd HH:mm')）")
        $howTo.Add("")
        $howTo.Add("本次处理过的组件：")
        foreach ($d in $phoneDone) { $howTo.Add("  * 手机 $($d.serial) ($($d.model))：$($d.pkg) [$($d.vendor)] 方式=$(if($d.method -eq 'disable-user'){'停用'}else{'从主空间移除(保留数据)'})") }
        $howTo.Add("")
        $howTo.Add("如果出现无信号、不识别 SIM 卡、收不到短信等问题，任选一种办法恢复：")
        $howTo.Add("  1. 插上手机，双击工具包里的【5_手机遥测组件恢复_出问题点我.bat】，按提示恢复；")
        $howTo.Add("  2. 方式为「停用」的：手机「设置 - 应用 - 右上角显示系统程序」找到该组件，点「启用」；")
        $howTo.Add("  3. 有电脑和 adb 时执行：adb shell pm enable --user 0 <包名>  或  adb shell cmd package install-existing --user 0 <包名>；")
        $howTo.Add("  4. 最后手段：恢复出厂设置，系统自带组件会全部回来。")
        $howTo.Add("")
        $howTo.Add("说明：本工具只在主用户(user 0)上停用/移除，不删除系统分区里的安装包，不 root，不改其它设置。")
        [IO.File]::WriteAllText((Join-Path $OutDir "手机遥测组件_恢复方法.txt"), ($howTo -join "`r`n"), $Utf8Bom)
        Log "手机处理记录与恢复方法已保存到：$OutDir\手机遥测组件_恢复方法.txt" "Green"
    }
}

[IO.File]::WriteAllText($LogFile, ($log -join "`r`n"), $Utf8Bom)
Write-Host ""
Write-Host "排毒与加固全部完成！报告与加密证据包保存在：$OutDir" -ForegroundColor Green
if ($phoneChanged) {
    Write-Host "提醒：你刚处理过手机组件。建议先保留本工具包几天，确认手机信号、短信都正常后再卸载清理；" -ForegroundColor Yellow
    Write-Host "      删除后仍可按桌面「手机遥测组件_恢复方法.txt」里的办法在手机设置中恢复。" -ForegroundColor Yellow
}
$qSelf = (Read-Host "是否现在按清单卸载清理本工具包（桌面报告与加密证据包保留）？[y/N]").Trim().ToLower()
if ($qSelf -eq "y") {
    & $DestrPs1 -ForceNoPrompt
}
