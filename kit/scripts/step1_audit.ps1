#Requires -RunAsAdministrator
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Host.UI.RawUI.WindowTitle = "第 1 步：v4.3 防篡改只读体检（代码特征 + 活体互斥体 + 通用行为扫描，请先断网！）"

$PackRoot = Split-Path -Parent $PSScriptRoot
$PyExe    = Join-Path $PackRoot "python\python.exe"
$AdbExe   = Join-Path $PackRoot "bin\adb.exe"
$EnginePy = Join-Path $PSScriptRoot "v3_deep_engine.py"
$AiGuide  = Join-Path $PackRoot "AI_接手深度排查指南_发给你的AI看.txt"
$Utf8Bom  = New-Object Text.UTF8Encoding($true)

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  [防篡改自检 1/2] 正在校验内置官方程序数字签名..." -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
$pySig = Get-AuthenticodeSignature $PyExe
if ($pySig.Status -ne "Valid" -or $pySig.SignerCertificate.Subject -notmatch "Python Software Foundation") {
    Write-Host "  [严重安全阻断!!] 内置 python.exe 数字签名异常，压缩包可能被中途篡改！立刻停止！" -ForegroundColor Red
    exit 1
}
$adbSig = Get-AuthenticodeSignature $AdbExe
if ($adbSig.Status -ne "Valid" -or $adbSig.SignerCertificate.Subject -notmatch "Google") {
    Write-Host "  [严重安全阻断!!] 内置 adb.exe 数字签名异常，压缩包可能被中途篡改！立刻停止！" -ForegroundColor Red
    exit 1
}
Write-Host "  [OK] Python & Google ADB 官方数字签名校验通过！" -ForegroundColor Green

Write-Host "  [防篡改自检 2/2] 正在校验本包全部脚本/文件 SHA-256 清单..." -ForegroundColor Cyan
$verJson = & $PyExe $EnginePy verify | ConvertFrom-Json
if (-not $verJson.ok) {
    Write-Host "  [严重安全阻断!!] 包内文件被篡改或缺失：$($verJson.mismatches -join ', ')" -ForegroundColor Red
    Write-Host "  请立刻删除本文件夹并向发布方核实！" -ForegroundColor Red
    exit 1
}
Write-Host ""
Write-Host "  [*] 本工具包 12 位聚合防伪指纹： >>>  $($verJson.short_fp)  <<<" -ForegroundColor Yellow
Write-Host "  请核对这 12 位指纹与发布页或发送方通过另一信道提供的完全一致！" -ForegroundColor Yellow
Write-Host "========================================================================" -ForegroundColor Cyan

# OPSEC: Check if machine is still connected to internet
$hasNet = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne "0.0.0.0" }).Count -gt 0
if ($hasNet) {
    Write-Host ""
    Write-Host "  [!] 【离线安全提醒】检测到你的电脑当前仍连着网络！" -ForegroundColor Red
    Write-Host "  为防止潜在恶意程序在体检期间联网回传数据或自删痕迹，强烈建议现在先【拔网线 / 关 Wi-Fi】！" -ForegroundColor Yellow
    $ans = (Read-Host "  断网后直接按回车继续；若确需联网运行请输入 go 并回车").Trim().ToLower()
    if ($ans -ne "" -and $ans -ne "go") { Write-Host "已取消。"; exit }
} else {
    Write-Host "  [OK] 当前已处于断网离线安全状态！" -ForegroundColor Green
    Read-Host "  核对完上方 12 位防伪指纹无误后，按回车开始只读体检（不修改系统设置、不删除文件）" | Out-Null
}

$Stamp     = Get-Date -Format "yyyyMMdd_HHmm"
$OutDir    = Join-Path ([Environment]::GetFolderPath('Desktop')) "安全体检结果_$($env:COMPUTERNAME)_$Stamp"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$DeepJson  = Join-Path $OutDir "_deep_raw.json"
$FullJson  = Join-Path $OutDir "02_技术证据详情.json"
$ReportTxt = Join-Path $OutDir "01_安全体检报告_人话版.txt"

Write-Host ""
Write-Host "[1/5] 正在排查活跃异常服务、进程、伪装改名白加黑 EXE 与【运行中进程加载的无签名高危路径 DLL】..." -ForegroundColor Yellow
# 公开威胁情报（ESET / Symantec / Kaspersky + 2025 动态推送 Slot 12）披露的 12 组 MgBot C2 IP
$mgbotIps = @('123.139.57.103','60.29.226.181','61.135.185.29','103.27.110.232','140.205.220.98','60.28.124.21','112.80.248.27','58.68.255.45','117.121.133.33','116.213.178.11','103.96.128.11','38.181.175.41')
$vtsSvc  = Get-CimInstance Win32_Service -Filter "Name='VTS'"
$evtProc = Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'evtengt' -or $_.ExecutablePath -match 'ProgramData\\Microsoft\\MF' }

$suspLoadedDlls = New-Object System.Collections.Generic.List[string]
$renamedSideloadExes = New-Object System.Collections.Generic.List[string]
$windhawkInstalled = (Test-Path -LiteralPath 'C:\Program Files\Windhawk\windhawk.exe') -or (Test-Path -LiteralPath 'C:\ProgramData\Windhawk\windhawk.ini')
$windhawkModDlls = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $pname = $_.ProcessName
    $pid0  = $_.Id
    $exeP  = $null
    try { $exeP = $_.MainModule.FileName } catch {}
    if ($exeP -and $exeP -match '^C:\\(ProgramData|Users\\Public|Windows\\Temp)\\' -and $exeP -notmatch 'Microsoft\\Windows Defender|Package Cache|NVIDIA|Huorong') {
        try {
            $vi = (Get-Item -LiteralPath $exeP -ErrorAction SilentlyContinue).VersionInfo
            $origFn = if ($vi -and $vi.OriginalFilename) { $vi.OriginalFilename.Trim() } else { "" }
            $actFn  = Split-Path -Leaf $exeP
            if ($origFn -and $origFn -match '\.exe$' -and ($origFn.ToLower() -ne $actFn.ToLower())) {
                $renamedSideloadExes.Add("PID=$pid0 实际路径=$exeP | 内部原名=$origFn (疑似改名伪装白加黑宿主！)")
            }
        } catch {}
    }
    foreach ($m in $_.Modules) {
        $mp = $m.FileName
        if ($mp -match '^C:\\(ProgramData|Users\\Public|Windows\\Temp)\\' -and $mp -notmatch 'Microsoft\\Windows Defender|Package Cache') {
            $sig = Get-AuthenticodeSignature $mp
            if ($sig.Status -ne "Valid") {
                if ($windhawkInstalled -and $mp -match '^C:\\ProgramData\\Windhawk\\Engine\\') {
                    [void]$windhawkModDlls.Add($mp)
                } else {
                    $suspLoadedDlls.Add("PID=$pid0 ($pname) 加载了无签名高危路径模块: $mp [Sig=$($sig.Status)]")
                }
            }
        }
    }
}
$windhawkModList = @($windhawkModDlls | Sort-Object)

$skipAndroidFlag = @()
if ($vtsSvc -or $evtProc) {
    Write-Host "  [!] 检测到活跃疑似恶意进程/服务，为避免交叉风险，本轮自动跳过手机 ADB 检查！" -ForegroundColor Red
    $skipAndroidFlag = @("--skip-android")
}

Write-Host "[2/5] 正在执行 MgBot 公开特征排查 + 通用侧载/灌水行为扫描 + 火绒历史记录检查..." -ForegroundColor Yellow
& $PyExe $EnginePy audit $DeepJson @skipAndroidFlag | Out-Null
$deep = Get-Content $DeepJson -Raw -Encoding UTF8 | ConvertFrom-Json

Write-Host "[3/5] 正在排查服务、计划任务、开机自启、WMI、IFEO、AppPatch Shim 与本地账户..." -ForegroundColor Yellow
$suspServices = @(Get-CimInstance Win32_Service | Where-Object {
    $_.PathName -match 'ProgramData|Users\\Public|\\Temp\\|AppData\\Local\\Temp' -and
    $_.Name -notmatch 'Google|Edge|Update|Huorong|WinDefend|MDCoreSvc|WdNisSvc|Sense|GameViewer|NvContainer|Intel' -and
    $_.PathName -notmatch 'Windows Defender|NVIDIA Corporation|GameViewer|Huorong'
} | Select-Object Name, State, StartMode, PathName)

$suspTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
    $tname = $_.TaskName
    foreach ($act in $_.Actions) {
        $cmd = "$($act.Execute) $($act.Arguments)"
        if ($cmd -match 'ProgramData|Users\\Public|\\Temp\\|-enc|-encodedcommand|mshta|wscript|regsvr32' -and
            $tname -notmatch 'Google|Edge|Microsoft|OneDrive|Huorong|NVIDIA' -and
            $act.Execute -notmatch '^"?C:\\(ProgramData\\Microsoft\\Windows Defender\\Platform\\[\d.\-]+\\MpCmdRun\.exe|Program Files\\NVIDIA Corporation\\)') {
            "$($_.TaskPath)$tname -> $cmd"
        }
    }
})

$wmiConsumers = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate)
$ifeoHijacks = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
    $dbg = (Get-ItemProperty $_.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
    if ($dbg -and $dbg -notmatch 'vsjitdebugger|ProcessHacker|procexp') { "$($_.PSChildName) -> $dbg" }
})
$installedSdbs = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\*' -ErrorAction SilentlyContinue |
    Select-Object DatabasePath, DatabaseDescription)
$corProf = [Environment]::GetEnvironmentVariable("COR_PROFILER", "Machine")

# 采集 Run / RunOnce 启动项，写入 JSON 供 AI 接手深度核查
$runEntries = New-Object System.Collections.Generic.List[string]
foreach ($rk in @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)) {
    $p = Get-ItemProperty $rk -ErrorAction SilentlyContinue
    if ($p) {
        $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
            $runEntries.Add("$rk | $($_.Name) = $($_.Value)")
        }
    }
}

# 排查本机用户账户（帮助机主核对是否均为本人建立）
$adminMembers = @(Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | ForEach-Object { ($_.Name -split '\\')[-1] })
$localUsers = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('DefaultAccount','WDAGUtilityAccount') } | ForEach-Object {
    [pscustomobject]@{
        Name      = $_.Name
        Enabled   = [bool]$_.Enabled
        IsAdmin   = ($adminMembers -contains $_.Name)
        LastLogon = if ($_.LastLogon) { $_.LastLogon.ToString("yyyy-MM-dd HH:mm") } else { "从未登录" }
    }
})

# 系统级 PATH 中包含用户可写路径（经典本地提权隐患）
$machinePathRaw = [Environment]::GetEnvironmentVariable("Path", "Machine")
$suspSysPath = @()
if ($machinePathRaw) {
    $suspSysPath = @($machinePathRaw -split ';' | Where-Object { $_ -and $_ -match '(?i)^([a-z]:\\Users\\|[a-z]:\\Windows\\Temp|[a-z]:\\Temp)' })
}

# 排查可疑自签/抓包 Root CA 根证书（比对 HKCU 注册表指纹以精确识别用户级根证书）
$suspRootCerts = New-Object System.Collections.Generic.List[string]
$hkcuRootThumbs = @(Get-ChildItem 'HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName.ToUpper() })
if ($hkcuRootThumbs.Count -gt 0) {
    Get-ChildItem 'Cert:\CurrentUser\Root' -ErrorAction SilentlyContinue | Where-Object { $hkcuRootThumbs -contains $_.Thumbprint.ToUpper() } | ForEach-Object {
        $suspRootCerts.Add("[当前用户 Root CA] $($_.Subject) | Thumb=$($_.Thumbprint.Substring(0,12))... | 过期=$($_.NotAfter.ToString('yyyy-MM-dd'))")
    }
}
$mitmRe = '(?i)(Fiddler|Charles|mitmproxy|PortSwigger|Burp|Reqable|DO_NOT_TRUST|Superfish|Proxyman|AutoHotkey|SunnyNet|Whistle)'
Get-ChildItem 'Cert:\LocalMachine\Root' -ErrorAction SilentlyContinue | Where-Object { $_.Subject -match $mitmRe -or $_.Issuer -match $mitmRe } | ForEach-Object {
    $suspRootCerts.Add("[本机疑似抓包/非标 Root CA] $($_.Subject) | Thumb=$($_.Thumbprint.Substring(0,12))... | 过期=$($_.NotAfter.ToString('yyyy-MM-dd'))")
}

Write-Host "[4/5] 正在排查 Defender 排除项、网络连接、防火墙异常放行、磁盘余量与暴露面..." -ForegroundColor Yellow
$c2Conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $mgbotIps -contains $_.RemoteAddress } | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess)
$defEvents = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117} -MaxEvents 15 -ErrorAction SilentlyContinue |
    Select-Object TimeCreated, Id, @{N='Msg';E={($_.Message -split "`n" | Where-Object { $_ -match '名称:|路径:|Name:|Path:' }) -join ' | '}})
$mpThreats = @(Get-MpThreat -ErrorAction SilentlyContinue | Select-Object ThreatID, ThreatName, SeverityID, IsActive)
$activeThreats = @($mpThreats | Where-Object { $_.IsActive })

$avList = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName, productState)
$defStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected

# 检查 Windows Defender 排除项（参考公开安全报告披露的银狐/ValleyRAT 添加系统目录排除项绕过防护手法）
$mpPref = Get-MpPreference -ErrorAction SilentlyContinue
$defQueryOk = ($null -ne $mpPref)
$exclPaths = @($mpPref.ExclusionPath | Where-Object { $_ })
$exclProcs = @($mpPref.ExclusionProcess | Where-Object { $_ })
$exclExts  = @($mpPref.ExclusionExtension | Where-Object { $_ })
$dangerPathRe = '(?i)^([a-z]:\\?|[a-z]:\\(users|programdata|windows|windows\\system32|windows\\syswow64|windows\\apppatch|windows\\temp|perflogs)\\?|%temp%|%appdata%|%programdata%)$'
$dangerProcRe = '(?i)^(netcfg\.exe|xwizard\.exe|powershell\.exe|cmd\.exe|wscript\.exe|cscript\.exe|rundll32\.exe|regsvr32\.exe|mshta\.exe)$'
$dangerExclPaths = @($exclPaths | Where-Object { $_ -match $dangerPathRe })
$dangerExclProcs = @($exclProcs | Where-Object { $_ -match $dangerProcRe })

# 高速防火墙扫描：一次性查询 ApplicationFilter 再映射启用的入站规则
$fwSuspAllow = New-Object System.Collections.Generic.List[string]
$inAllowMap = @{}
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | ForEach-Object {
    $inAllowMap[$_.Name] = $_
}
if ($inAllowMap.Count -gt 0) {
    Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object {
        $_.Program -and $_.Program -match '(?i)^C:\\(ProgramData|Users\\Public|Windows\\Temp)\\' -and
        $_.Program -notmatch '(?i)Windows Defender|NVIDIA|GameViewer|Huorong|SakuraFrp|Microsoft'
    } | ForEach-Object {
        $rObj = $inAllowMap[$_.InstanceID]
        if ($rObj) {
            $fwSuspAllow.Add("$($rObj.DisplayName) [$($rObj.Profile)] -> $($_.Program)")
        }
    }
}

# 检测 C 盘及各盘剩余空间
$drivesInfo = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | Where-Object { $_.Used -ne $null } | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; FreeMB = [math]::Round($_.Free / 1MB); UsedGB = [math]::Round($_.Used / 1GB, 1) }
})
$cDrive = $drivesInfo | Where-Object { $_.Name -eq 'C' } | Select-Object -First 1

$guestEnabled = (Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue).Enabled
$open445Pub = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.Profile -match 'Public' -and $_.DisplayName -match 'SMB|445' })
$open3389 = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match '远程登录端口|RDP|3389' })
$remoteSvcs = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match 'HskFileService|Sunlogin|\bToDesk|GameViewer|TeamViewer|AnyDesk|RemoteRegistry|TermService|WinRM' } | Select-Object Name, State, StartMode)
$uninstPaths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
$riskyApps = @(Get-ItemProperty $uninstPaths | Where-Object { $_.DisplayName -match '联想电脑管家|联想应用商店|爱思助手|i4Tools|QQ拼音|搜狗|有道词典|豆包输入法|2345|好压|快压|鲁大师|\bToDesk|向日葵|花生壳|迅雷' } | Select-Object DisplayName, DisplayVersion | Sort-Object DisplayName -Unique)

Write-Host "[5/5] 正在汇总大白话报告与 AI 接手数据包..." -ForegroundColor Yellow
$red  = New-Object System.Collections.Generic.List[string]
$yel  = New-Object System.Collections.Generic.List[string]
$priv = New-Object System.Collections.Generic.List[string]

if ($vtsSvc -or $evtProc) { $red.Add("发现匹配公开 MgBot 特征的活跃服务(VTS)或进程(evtengt)！") }
if ($deep.code_intel.live_mutex_hits.Count -gt 0) { $red.Add("内核只读探测命中 MgBot 活体互斥体（$($deep.code_intel.live_mutex_hits.Count) 个，内存级活跃感染现行！）") }
if ($deep.code_intel.yara_lite_hits.Count -gt 0) { $red.Add("内建 YARA-Lite 代码指纹引擎命中 MgBot 模块特征（$($deep.code_intel.yara_lite_hits.Count) 个文件，不依赖文件名与哈希！）") }
if ($renamedSideloadExes.Count -gt 0) { $red.Add("检测到高危目录运行中的改名伪装 EXE（OriginalFilename 与实际文件名不符，疑似白加黑侧载宿主，$($renamedSideloadExes.Count) 条）！") }
if ($c2Conns.Count -gt 0) { $red.Add("发现直连公开威胁情报披露的 MgBot C2 地址的外联！") }
if ($suspLoadedDlls.Count -gt 0) { $red.Add("检测到运行中进程加载了无签名高危路径 DLL（疑似白加黑侧载，$($suspLoadedDlls.Count) 条）！") }
if ($deep.mgbot.mf_hits.Count -gt 0) { $red.Add("在 ProgramData\Microsoft\MF 发现匹配公开 MgBot 路径特征的文件（$($deep.mgbot.mf_hits.Count) 个）！") }
if ($deep.mgbot.ehome_hits.Count -gt 0) { $red.Add("在 ProgramData\Microsoft\eHome 发现匹配公开 MgBot 特征的载荷/配置文件（$($deep.mgbot.ehome_hits.Count) 个）！") }
if ($deep.mgbot.odbc_public_exists -or $deep.mgbot.odbc_windows_exists -or $deep.mgbot.pstatus_and_staging_hits.Count -gt 0) { $red.Add("发现匹配公开 MgBot 特征的 ODBC / PStatus 心跳或暂存目录（插件=$($deep.mgbot.odbc_plugin_files.Count)，缓存=$($deep.mgbot.odbc_no_loot_files.Count)，PStatus/暂存=$($deep.mgbot.pstatus_and_staging_hits.Count)）！") }
if ($wmiConsumers.Count -gt 0 -or $ifeoHijacks.Count -gt 0 -or $corProf -or $installedSdbs.Count -gt 0) { $red.Add("发现 WMI/IFEO/AppPatch SDB/COR_PROFILER 隐蔽持久化痕迹，请看第四部分明细！") }
if ($activeThreats.Count -gt 0) { $red.Add("Windows Defender 报告存在活跃未处理威胁（$($activeThreats.Count) 条）！") }
if ($dangerExclPaths.Count -ge 2 -or ($dangerExclPaths.Count -ge 1 -and $dangerExclProcs.Count -ge 1)) {
    $red.Add("Windows Defender 被加入了多条高危系统目录/系统进程排除项（与公开报告披露的银狐/远控致盲手法高度吻合，请立刻核查！）")
} elseif ($dangerExclPaths.Count -gt 0 -or $dangerExclProcs.Count -gt 0) {
    $yel.Add("Windows Defender 存在高危系统目录/进程排除项（$($dangerExclPaths -join ', ') $($dangerExclProcs -join ', ')），建议运行 2 号脚本移除以免影响防护！")
}
if ($deep.behavioral.bloated_binaries.Count -gt 0) { $yel.Add("发现 $($deep.behavioral.bloated_binaries.Count) 个超过 80MB 的超大填充 DLL（参考公开报告，银狐等远控常用大体积填充绕过扫描），请核查明细！") }
if ($deep.behavioral.sideload_candidate_dirs.Count -gt 0) { $yel.Add("行为扫描在 ProgramData/Public 发现 $($deep.behavioral.sideload_candidate_dirs.Count) 个「EXE+DLL 同目录」侧载候选目录，请核查明细！") }
if ($deep.behavioral.high_entropy_blobs.Count -gt 0) { $yel.Add("行为扫描发现 $($deep.behavioral.high_entropy_blobs.Count) 个超高熵加密载荷疑似文件（>=64KB）！") }
if ($deep.huorong_lenovo.huorong_apt_or_hijack_hits.Count -gt 0) { $yel.Add("火绒隔离库命中 $($deep.huorong_lenovo.huorong_apt_or_hijack_hits.Count) 条与公开报告记录的更新劫持或常见木马关键字相关的历史拦截记录！") }
if ($deep.huorong_lenovo.lenovo_oem_huorong_detected) { $yel.Add("检测到【联想电脑管家 / 联想 OEM 安全组件】（在部分系统中可能接管或停用原生 Windows Defender，建议核查版本与防护状态并按需决定是否保留或切回原生 Defender）。") }
if ($deep.huorong_lenovo.lenovo_winring0_paths.Count -gt 0) { $yel.Add("检测到存在公开内核提权漏洞的驱动 WinRing0x64.sys（CVE-2020-14979），建议检查所属软件是否更新或按需清理！") }
if ($suspRootCerts.Count -gt 0) { $yel.Add("检测到 $($suspRootCerts.Count) 条用户级或疑似抓包 Root CA 根证书（如非本人装代理/抓包工具请立刻核查第四部分）！") }
if ($suspSysPath.Count -gt 0) { $yel.Add("系统环境变量 PATH 中包含 $($suspSysPath.Count) 条普通用户可写目录，存在本地提权隐患（见第四部分明细）。") }
if ($guestEnabled -or $open445Pub.Count -gt 0 -or $open3389.Count -gt 0) { $yel.Add("系统存在高危暴露面（Guest 开启或防火墙放行公网 445 / 全网 3389）！") }
if ($suspServices.Count -gt 0 -or $suspTasks.Count -gt 0) { $yel.Add("发现非常规路径服务($($suspServices.Count)条)或可疑计划任务($($suspTasks.Count)条)，请核对第四部分明细！") }
if ($fwSuspAllow.Count -gt 0) { $yel.Add("防火墙存在 $($fwSuspAllow.Count) 条放行高危目录程序的入站规则，请核对第四部分明细！") }
if ($cDrive -and $cDrive.FreeMB -lt 2048) { $yel.Add("C 盘剩余空间仅 $($cDrive.FreeMB) MB（偏紧），打包证据前建议清理空间或改存其他盘！") }
if ($windhawkModList.Count -gt 0 -or @($deep.behavioral.known_modding_tools).Count -gt 0) {
    $priv.Add("检测到已知系统修改器 Windhawk（本机已加载 $($windhawkModList.Count) 个无签名 Mod DLL）。Windhawk 通过侧载/注入方式运行本机编译 Mod 属于正常机制，已从红灯告警分流去噪；但因具备跨进程注入权限，请自行核对是否确为本人安装且 Mod 来源可信（注：YARA-Lite 代码指纹扫描仍照常覆盖该目录防伪装）。")
}

foreach ($aud in @($deep.android.audits)) {
    $sm = $aud.summary
    if (-not $sm) { continue }
    if (@($sm.c2_hits | Where-Object { $_ }).Count -gt 0) { $red.Add("手机 $($aud.serial) 正在连接公开威胁情报披露的 MgBot C2 地址！") }
    if ($sm.root_suspect -or $sm.user_ca_cert_count -gt 0 -or $sm.http_proxy -or @($sm.spy_keyword_hits | Where-Object { $_ }).Count -gt 0 -or @($sm.power_tool_hits | Where-Object { $_ }).Count -gt 0) {
        $yel.Add("手机 $($aud.serial) 存在 Root/抓包证书/全局代理/可疑关键词应用/高权限工具等风险项，请看第五部分明细。")
    }
    $tm = $sm.telemetry
    if ($tm -and @($tm.active | Where-Object { $_ }).Count -gt 0) {
        $priv.Add("手机 $($aud.serial) 有 $(@($tm.active).Count) 个预装运营商/厂商遥测与终端管理组件处于启用状态（其中运营商相关 $(@($tm.active_carrier).Count) 个，正在运行 $(@($tm.running).Count) 个）。这不是病毒，属于设备诊断/自注册上报；可运行 2 号脚本逐项选择是否停用，可随时用 5 号脚本恢复。")
    }
}

$verdict = "[绿灯] 未发现匹配公开 MgBot / 银狐特征或高危侧载/致盲/持久化痕迹"
$advice  = "本工具覆盖公开威胁特征和常见手法，绿灯不代表绝对安全。建议联网后可选运行 3 号脚本做大厂官版杀软复扫；拿不准时也可把本文件夹 3 个文件直接发给你信任的 AI 复核。全部结束后双击 4 号脚本卸载清理工具包。"
if ($red.Count -gt 0) {
    $verdict = "[红灯高危] 命中公开木马特征 / 白加黑侧载现行 / 杀软被致盲 / 严重持久化后门！"
    $advice  = "请保持断网！先运行【2_一键加密留证并清毒加固.bat】；若命中非 MgBot 的可疑木马（如银狐/灌水DLL），请把本文件夹 3 个文件（含 02_技术证据详情.json 与 AI_接手深度排查指南）发给你信任的 AI 按指南深度处置！"
} elseif ($yel.Count -gt 0) {
    $verdict = "[黄灯提醒] 未见活跃木马，但发现高危排除项 / 历史拦截线索 / 行为疑似项或暴露面"
    $advice  = "建议运行【2_一键加密留证并清毒加固.bat】清理高危项并加固；如有拿不准的条目，把本文件夹 3 个文件发给你信任的 AI 按指南快速复核真假，再用 3 号复扫、4 号卸载清理工具包。"
}
if ($priv.Count -gt 0 -and $red.Count -eq 0) { $advice += " 手机上的预装运营商/厂商遥测组件可在 2 号脚本最后一步逐项选择是否停用。" }

$r = New-Object System.Collections.Generic.List[string]
$r.Add("========================================================================")
$r.Add("  个人终端只读安全体检报告 v4.3（代码指纹 + 活体互斥体 + 行为扫描 + 防致盲）")
$r.Add("  声明：本工具为开源辅助自检脚本，并非商业杀软替代品，绿灯不代表绝对安全。")
$r.Add("  主机: $($env:COMPUTERNAME)  时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  防伪指纹: $($verJson.short_fp)")
$r.Add("========================================================================")
$r.Add("")
$r.Add("【总体结论】 $verdict")
$r.Add("【下一步】   $advice")
$r.Add("")
if ($red.Count -gt 0)  { $r.Add("--- [红灯命中项] ---"); foreach($x in $red){ $r.Add("  * $x") }; $r.Add("") }
if ($yel.Count -gt 0)  { $r.Add("--- [黄灯提醒项] ---"); foreach($x in $yel){ $r.Add("  * $x") }; $r.Add("") }
if ($priv.Count -gt 0) { $r.Add("--- [已知系统修改器 / 隐私与预装组件提醒]（非直接判定为病毒，请自行核对决策） ---"); foreach($x in $priv){ $r.Add("  * $x") }; $r.Add("") }

$r.Add("=== 一、MgBot 静态代码指纹（YARA-Lite，不靠哈希）+ 活体互斥体 + 公开路径排查 ===")
$r.Add("  * 内建 YARA-Lite 代码指纹扫描: 已扫 $($deep.code_intel.scanned_pe_count) 个 PE，命中 $($deep.code_intel.yara_lite_hits.Count) 个 | 内核活体互斥体命中: $($deep.code_intel.live_mutex_hits.Count) 个")
foreach ($yh in $deep.code_intel.yara_lite_hits) { $r.Add("      [YARA-Lite 命中!!] $($yh.path) | 规则=$($yh.rules -join ',') | SHA256=$($yh.sha256)") }
foreach ($mh in $deep.code_intel.live_mutex_hits) { $r.Add("      [活体互斥体命中!!] $($mh.mutex) ($($mh.desc))") }
$r.Add("  * 活跃 VTS 服务: $(if($vtsSvc){'命中!! '+$vtsSvc.PathName}else{'无'}) | evtengt 进程: $(if($evtProc){'命中!!'}else{'无'}) | 12组公开 C2 IP 外联: $(if($c2Conns.Count -gt 0){'命中!!'}else{'无'})")
$r.Add("  * MF 命中: $($deep.mgbot.mf_hits.Count) 个 | eHome 命中: $($deep.mgbot.ehome_hits.Count) 个 | Public\ODBC: $($deep.mgbot.odbc_public_exists) (插件=$($deep.mgbot.odbc_plugin_files.Count), 缓存=$($deep.mgbot.odbc_no_loot_files.Count)) | PStatus/暂存: $($deep.mgbot.pstatus_and_staging_hits.Count) 个")
foreach ($h in $deep.mgbot.mf_hits) { $r.Add("      [MF] $($h.path) | SHA256=$($h.sha256) | 命中公开加载器文件名=$($h.known_loader_name)") }
foreach ($ps in ($deep.mgbot.pstatus_and_staging_hits | Select-Object -First 15)) { $r.Add("      [PStatus/暂存] $($ps.path) ($($ps.size)B)") }
if ($deep.mgbot.status_dat_text) { $r.Add("      [status.dat 明文] $($deep.mgbot.status_dat_text)") }
$r.Add("")

$r.Add("=== 二、通用侧载、伪装改名宿主 & 银狐/ValleyRAT 手法行为扫描 ===")
$r.Add("  * 高危目录改名伪装 EXE (OriginalFilename != 文件名): $($renamedSideloadExes.Count) 条")
foreach ($rx in $renamedSideloadExes) { $r.Add("      - $rx") }
$r.Add("  * 运行中进程加载无签名高危路径模块: $($suspLoadedDlls.Count) 条")
foreach ($s in $suspLoadedDlls) { $r.Add("      - $s") }
if ($windhawkModList.Count -gt 0 -or @($deep.behavioral.known_modding_tools).Count -gt 0) {
    $r.Add("  * [已分流·用户自决] Windhawk 系统修改器 Mod DLL ($($windhawkModList.Count) 个，去重展示；如非本人安装请立刻核查):")
    foreach ($wm in ($windhawkModList | Select-Object -First 20)) { $r.Add("      - $wm") }
}
$r.Add("  * 超大(>=80MB)疑似填充 DLL: $($deep.behavioral.bloated_binaries.Count) 个")
foreach ($bb in ($deep.behavioral.bloated_binaries | Select-Object -First 15)) { $r.Add("      - $($bb.path) | $($bb.size_mb) MB | $($bb.mtime)") }
$r.Add("  * ProgramData/Public 白加黑候选目录: $($deep.behavioral.sideload_candidate_dirs.Count) 个")
foreach ($sd in ($deep.behavioral.sideload_candidate_dirs | Select-Object -First 15)) { $r.Add("      - $($sd.dir) [EXE=$($sd.exes -join ',') | DLL=$($sd.dlls -join ',')]") }
$r.Add("  * 超高熵(>=7.95, >=64KB)加密载荷疑似文件: $($deep.behavioral.high_entropy_blobs.Count) 个")
foreach ($hb in ($deep.behavioral.high_entropy_blobs | Select-Object -First 15)) { $r.Add("      - $($hb.path) | $($hb.size)B | 熵=$($hb.entropy) | $($hb.mtime)") }
$r.Add("")

$r.Add("=== 三、杀软状态、Defender 排除项与历史拦截记录 ===")
foreach ($av in $avList) { $r.Add("  * 杀软: $($av.displayName) (state=$($av.productState))") }
if ($defStatus) {
    $r.Add("  * Defender 实时=$($defStatus.RealTimeProtectionEnabled) | 行为=$($defStatus.BehaviorMonitorEnabled) | 篡改防护=$($defStatus.IsTamperProtected)")
} else {
    $r.Add("  * Defender 状态: 无法读取（可能被第三方杀软接管或服务未启动）")
}
if ($defQueryOk) {
    $r.Add("  * Defender 路径排除项($($exclPaths.Count)条): $(if($exclPaths.Count -gt 0){$exclPaths -join ' ; '}else{'无'})")
    if ($exclProcs.Count -gt 0) { $r.Add("  * Defender 进程排除项($($exclProcs.Count)条): $($exclProcs -join ' ; ')") }
    if ($exclExts.Count -gt 0)  { $r.Add("  * Defender 后缀排除项($($exclExts.Count)条): $($exclExts -join ' ; ')") }
    if ($dangerExclPaths.Count -gt 0 -or $dangerExclProcs.Count -gt 0) {
        $r.Add("  * [高危警告] 命中系统目录/系统进程排除项: $(($dangerExclPaths + $dangerExclProcs) -join ' ; ')")
    }
} else {
    $r.Add("  * Defender 排除项: 无法读取（可能被第三方杀软接管或 Defender 服务未运行）")
}
if ($mpThreats.Count -gt 0) {
    $r.Add("  * Defender 威胁历史 ($($mpThreats.Count) 类):")
    foreach ($mt in ($mpThreats | Select-Object -First 12)) {
        $r.Add("      - $($mt.ThreatName) | 严重度=$($mt.SeverityID) | 活跃=$($mt.IsActive)")
    }
}
$r.Add("  * 联想电脑管家/OEM安全组件: $($deep.huorong_lenovo.lenovo_oem_huorong_detected) | WinRing0驱动(CVE-2020-14979): $($deep.huorong_lenovo.lenovo_winring0_paths.Count) 个")
if ($deep.huorong_lenovo.huorong_apt_or_hijack_hits.Count -gt 0) {
    $r.Add("  * 火绒隔离库命中公开劫持/木马关键字历史记录 ($($deep.huorong_lenovo.huorong_apt_or_hijack_hits.Count) 条):")
    foreach ($hr in ($deep.huorong_lenovo.huorong_apt_or_hijack_hits | Select-Object -First 20)) {
        $r.Add("      - [$($hr.ts)] $($hr.vn) | $($hr.path) | SHA1=$($hr.sha1)")
    }
}
$r.Add("")

$r.Add("=== 四、暴露面、持久化明细、账户、证书、常见软件清单与磁盘空间 ===")
$r.Add("  * Guest启用=$guestEnabled | 公网445=$(if($open445Pub.Count -gt 0){'放行'}else{'安全'}) | RDP3389=$(if($open3389.Count -gt 0){'放行'}else{'安全'})")
$drvStr = ($drivesInfo | ForEach-Object { '{0}:剩余{1}MB' -f $_.Name, $_.FreeMB }) -join ' | '
$r.Add("  * 磁盘空间: $drvStr")
$acctStr = ($localUsers | ForEach-Object { "$($_.Name)[$(if($_.Enabled){'启用'}else{'禁用'})$(if($_.IsAdmin){'/管理员'}else{''}),上次=$($_.LastLogon)]" }) -join ' ; '
$r.Add("  * 本机账户核对(请确认是否均为本人建立): $acctStr")
if ($remoteSvcs.Count -gt 0)    { foreach ($rs in $remoteSvcs) { $r.Add("  * 远程服务: $($rs.Name) [$($rs.State) / $($rs.StartMode)]") } }
if ($riskyApps.Count -gt 0)     { foreach ($ra in $riskyApps)  { $r.Add("  * 已安装的常见输入法/远程/下载/管理软件(请核对渠道与版本): $($ra.DisplayName) ($($ra.DisplayVersion))") } }
if ($suspServices.Count -gt 0)  { foreach ($ss in ($suspServices | Select-Object -First 15)) { $r.Add("  * 非常规路径服务: $($ss.Name) [$($ss.State)/$($ss.StartMode)] -> $($ss.PathName)") } }
if ($suspTasks.Count -gt 0)     { foreach ($st in ($suspTasks | Select-Object -First 10)) { $r.Add("  * 可疑计划任务: $st") } }
if ($fwSuspAllow.Count -gt 0)   { foreach ($fw in ($fwSuspAllow | Select-Object -First 10)) { $r.Add("  * 防火墙高危目录放行: $fw") } }
if ($wmiConsumers.Count -gt 0)  { foreach ($wc in $wmiConsumers) { $r.Add("  * [红灯] WMI 持久化订阅: $($wc.Name) -> $($wc.CommandLineTemplate)") } }
if ($ifeoHijacks.Count -gt 0)   { foreach ($ih in $ifeoHijacks)  { $r.Add("  * [红灯] IFEO 映像劫持: $ih") } }
if ($corProf)                   { $r.Add("  * [红灯] COR_PROFILER 环境变量劫持: $corProf") }
if ($installedSdbs.Count -gt 0) { foreach ($sb in $installedSdbs) { $r.Add("  * [红灯] AppPatch InstalledSDB: $($sb.DatabasePath) ($($sb.DatabaseDescription))") } }
if ($suspRootCerts.Count -gt 0) { foreach ($rc in ($suspRootCerts | Select-Object -First 15)) { $r.Add("  * [留意] Root CA 根证书: $rc") } }
if ($suspSysPath.Count -gt 0)   { foreach ($sp in $suspSysPath) { $r.Add("  * [留意] 系统 PATH 含用户可写路径: $sp") } }
$r.Add("")

$r.Add("=== 五、安卓手机体检 ===")
if ($deep.android.skipped_for_safety) {
    $r.Add("  * [!] 因电脑存在活跃疑似恶意程序，已为安全起见自动跳过手机检查！请先清完电脑并重启后再插手机复查。")
} elseif (@($deep.android.devices).Count -eq 0) {
    if ($deep.android.usb_phone_present) {
        $r.Add("  * 检测到已插上安卓手机，但 ADB 未握手成功。请在手机「开发者选项」：1)点「撤销 USB 调试授权」 2)关开一次「USB 调试」 3)拔插数据线并在「传输文件/仅充电」间切换一次，弹窗点「允许」后重跑第 1 步。")
    } else {
        $r.Add("  * 未检测到通过 USB 连接的安卓手机（本次未启动 adb，也不会弹防火墙窗口；如需检查手机，开启 USB 调试插线后重跑第 1 步）。")
    }
} else {
    foreach ($dv in $deep.android.devices) {
        if ($dv.state -ne "device") {
            $r.Add("  * 手机 $($dv.serial) 状态=$($dv.state)：未授权或离线！请在手机「开发者选项」点「撤销 USB 调试授权」-> 关开「USB 调试」-> 拔插线切换「传输文件/仅充电」并点「允许 USB 调试」后重跑第 1 步。")
        }
    }
    foreach ($aud in $deep.android.audits) {
        $sm = $aud.summary
        $r.Add("  * 手机 $($aud.serial): $($sm.brand) $($sm.model) | Android $($sm.android) | 安全补丁 $($sm.security_patch)")
        $r.Add("      Root疑似=$($sm.root_suspect) | BL解锁=$($sm.bootloader_unlocked) | 无障碍开启=$($sm.accessibility_on) | 用户抓包证书=$($sm.user_ca_cert_count) 个 | 全局代理=$(if($sm.http_proxy){$sm.http_proxy}else{'无'})")
        $r.Add("      第三方应用=$($sm.third_party_count) | 非商店安装=$($sm.sideloaded_count) | 无图标=$($sm.hidden_icon_count) | 可疑关键词=$(@($sm.spy_keyword_hits).Count) | 后台敏感权限记录=$($sm.bg_sensitive_ops) | 公开C2连接=$(@($sm.c2_hits).Count)")
        $r.Add("      【A. 感染 / 入侵迹象】")
        $inf = 0
        foreach ($c in @($sm.c2_hits)) { if ($c) { $r.Add("        [红灯] 手机正在连接公开报告披露的 MgBot C2 IP: $c"); $inf++ } }
        if ($sm.root_suspect) { $r.Add("        [黄灯] 疑似已 Root：若不是你自己 Root 的，说明系统可能被人动过"); $inf++ }
        if ($sm.user_ca_cert_count -gt 0) { $r.Add("        [黄灯] 装有 $($sm.user_ca_cert_count) 个用户抓包证书：可被用来解密 HTTPS 流量，不认识就到「设置-安全-加密与凭据」删除"); $inf++ }
        if ($sm.http_proxy) { $r.Add("        [黄灯] 设置了全局代理 $($sm.http_proxy)：流量可能被转发到别处"); $inf++ }
        if ($sm.accessibility_services) { $r.Add("        [留意] 已开启的无障碍服务: $($sm.accessibility_services) （无障碍可读屏、代点击，不认识的请关闭）"); $inf++ }
        foreach ($k in @($sm.spy_keyword_hits)) { if ($k) { $r.Add("        [黄灯] 可疑关键词应用: $k （仅凭包名匹配，请人工核对是不是你自己装的）"); $inf++ } }
        foreach ($k in @($sm.power_tool_hits)) { if ($k) { $r.Add("        [黄灯] 高权限工具: $k （能给其它应用开系统级权限；你自己装的可忽略，不认识则高危）"); $inf++ } }
        if ($inf -eq 0) { $r.Add("        未发现公开 C2 外联、Root、抓包证书、全局代理或可疑关键词应用") }

        $tel = $aud.telemetry
        $r.Add("      【B. 预装运营商 / 厂商遥测与终端管理组件】（隐私上报，不是病毒）")
        if (-not $tel) {
            $r.Add("        本次未能完成预装遥测组件检测（见下方出错信息）")
        } else {
            if ($tel.sim) { $r.Add("        SIM 卡运营商: $($tel.sim)") }
            if (@($tel.items).Count -eq 0) { $r.Add("        未发现清单内的预装运营商/厂商遥测组件") }
            foreach ($it in @($tel.items)) {
                $tag = $it.state_cn
                if ($it.running_pid) { $tag += "·正在运行" }
                $kind = if ($it.cat -eq "carrier") { "运营商" } else { "厂商" }
                $r.Add("        [$tag] ($kind) $($it.pkg) - $($it.vendor)：$($it.what)")
                $ext = @()
                if (@($it.other_users | Where-Object { $_ -ne $null }).Count -gt 0) { $ext += "其它用户空间($(@($it.other_users) -join ','))里也有" }
                if ($it.alarm_lines -gt 0 -or $it.job_lines -gt 0) { $ext += "定时唤醒记录 $($it.alarm_lines) 条/后台任务 $($it.job_lines) 条" }
                if (@($it.granted_key_perms | Where-Object { $_ }).Count -gt 0) { $ext += "关键权限: $(@($it.granted_key_perms) -join ',')" }
                if ($ext.Count -gt 0) { $r.Add("            $($ext -join ' | ')") }
                if ($it.offer) { $r.Add("            -> 可在 2 号脚本中选择停用（默认不动，可用 5 号脚本恢复）") } elseif ($it.state -eq "enabled") { $r.Add("            -> 本工具不提供处理") }
                if ($it.state -eq "enabled" -and $it.note) { $r.Add("            说明: $($it.note)") }
            }
            if (@($tel.heuristic_other).Count -gt 0) { $r.Add("        名称疑似但不在已知清单内(仅提示): $(@($tel.heuristic_other) -join ', ')") }
        }
    }
    foreach ($e in @($deep.android.errors)) { if ($e) { $r.Add("  * 手机检查出错: $e") } }
}
$r.Add("")
$r.Add("=== 六、需要进一步研判？把本文件夹 3 个文件直接发给你的 AI ===")
$r.Add("  同目录已附带【02_技术证据详情.json】和【AI_接手深度排查指南_发给你的AI看.txt】，")
$r.Add("  若遇到红/黄灯拿不准，把这 3 个文件发给你信任的 AI，即可按专业流程无缝接手复核。")
$r.Add("========================================================================")

$deep | Add-Member -NotePropertyName "windows_extended" -NotePropertyValue ([ordered]@{
    computer_name        = $env:COMPUTERNAME
    drives               = $drivesInfo
    local_users          = $localUsers
    susp_sys_path        = $suspSysPath
    susp_root_certs      = $suspRootCerts
    av_products          = $avList
    defender_status      = $defStatus
    defender_query_ok    = $defQueryOk
    defender_exclusions  = [ordered]@{ paths = $exclPaths; processes = $exclProcs; extensions = $exclExts; danger_paths = $dangerExclPaths; danger_procs = $dangerExclProcs }
    defender_threats     = $mpThreats
    defender_events_1116 = $defEvents
    susp_loaded_dlls     = $suspLoadedDlls
    windhawk_mod_dlls    = $windhawkModList
    renamed_sideload_exes = $renamedSideloadExes
    susp_services        = $suspServices
    susp_tasks           = $suspTasks
    wmi_consumers        = $wmiConsumers
    ifeo_hijacks         = $ifeoHijacks
    cor_profiler         = $corProf
    installed_sdbs       = $installedSdbs
    run_entries          = $runEntries
    fw_susp_allow        = $fwSuspAllow
    remote_services      = $remoteSvcs
    risky_apps           = $riskyApps
    exposure             = [ordered]@{ guest_enabled = $guestEnabled; open_445_public = ($open445Pub.Count -gt 0); open_3389 = ($open3389.Count -gt 0) }
}) -Force

[IO.File]::WriteAllText($ReportTxt, ($r -join "`r`n"), $Utf8Bom)
[IO.File]::WriteAllText($FullJson, ($deep | ConvertTo-Json -Depth 12), $Utf8Bom)
if (Test-Path -LiteralPath $AiGuide) { Copy-Item -LiteralPath $AiGuide -Destination (Join-Path $OutDir "AI_接手深度排查指南_发给你的AI看.txt") -Force }
Remove-Item $DeepJson -Force -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "体检完成！报告已打开：$ReportTxt" -ForegroundColor Green
Write-Host "结论：$verdict" -ForegroundColor Yellow
& "$env:SystemRoot\System32\notepad.exe" $ReportTxt
