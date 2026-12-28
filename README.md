# Endpoint Audit & Remediation Kit (v4.3)

一款面向个人 Windows 电脑与安卓手机的**纯本地、无远控、防篡改、按清单卸载清理**的安全自查与应急排毒工具包。

> **重要更新（v4.3 · 2026-12-28 新增 Windhawk 系统修改器识别分流 + 用户自决机制）**：感谢社区网友实测反馈！针对系统美化/增强工具 **Windhawk** 的 Mod 机制（本机编译无签名 DLL 注入目标进程）在 1 号只读体检中刷屏报「白加黑侧载红灯」的问题，**`v4.3` 已升级为精准分流 + 用户自决**：① 仅当核实本机存在合法 Windhawk 安装标识（`C:\Program Files\Windhawk\windhawk.exe` 或 `C:\ProgramData\Windhawk\windhawk.ini`）时，才将 `C:\ProgramData\Windhawk\Engine\` 模块从红灯刷屏分流去重；② 不静默隐藏，而在体检报告「已知系统修改器提醒」与 JSON 中去重明示，由用户自行核对是否本人安装与 Mod 来源可信；③ **YARA-Lite 静态代码指纹扫描仍照常覆盖该目录防伪装**。请直接下载 **`v4.3`**（新 12 位防伪指纹：**`D156-C555-132F`**）！
>
> *(上一版 `v4.2` 已完成 2 号清毒脚本 4 项防误删/防假绿加固 + 新增 `lsjkl` 活体互斥体探测。)*

本工具的检测规则依据公开权威网络安全研究报告与漏洞公告汇总编写，包括：
- **ESET Research / Symantec / Kaspersky GReAT** 公开披露的 `Evasive Panda (MgBot)` 特征（如软件更新 HTTP 劫持投毒线索、`ProgramData\Microsoft\MF` / `eHome` / `ODBC` 路径与公开 C2 指标）；
- **主流安全厂商公开威胁分析**披露的 `银狐 / ValleyRAT` 常见手法（假安装包、超大填充 DLL 侧载、小体积高熵载荷、向 Windows Defender 添加高危系统排除项致盲防护）；
- **NVD / MITRE `CVE-2020-14979`** 公开披露的 `WinRing0x64.sys` 内核提权漏洞驱动特征；
- **公开 Android 终端管理(DM)文档与开源社区实测资料**整理的运营商/厂商预装遥测组件清单。

> **重要声明**：作者并非专业网络安全从业者，本工具为作者在真实排障经历基础上借助 AI 共同打磨的纯防御性个人终端安全自检脚本，全明文开源，欢迎专业安全研究人员审阅指正与提 PR；并非商业杀毒软件替代品，所涉威胁家族与技术特征均转述自公开安全研究报告与 CVE 公告。「绿灯」仅代表未命中本工具覆盖的已知特征与行为规则，不等于绝对安全。遇到红灯或拿不准的条目，请将桌面生成的报告与 `02_技术证据详情.json` 交由你信任的 AI 或专业安全人员复核，并配合 3 号脚本使用大厂官方扫描器复扫。

---

## 常见问题（FAQ · 首次使用必看）

1. **国内打不开 GitHub 或下载压缩包超时怎么办？**
   - 如果网络受限，可开启代理或通过合规渠道手动下载 Release 压缩包；**但无论通过何种渠道下载，运行前必须校验整包 SHA-256 与启动顶部 12 位防伪指纹（v4.3：`D156-C555-132F`）**，严禁运行任何搜索引擎或第三方网盘搬运的“打包版”。
2. **双击 `.bat` 弹出 Windows SmartScreen 蓝色提示或杀软拦截怎么办？**
   - 纯开源个人脚本不含商业代码签名证书，触发 Windows SmartScreen 属于正常现象。可先直接用记事本或让你的 AI 逐行审阅全部明文脚本，确认无异常后再点击「更多信息 → 仍要运行」。内置 `python.exe` 与 `adb.exe` 均强制校验官方数字签名，绝不运行未签名二进制。
3. **扫出黄灯 / 红灯是不是一定中木马了？**
   - **不一定！** 游戏反作弊、磁盘监测软件、部分硬件驱动与厂商助手也可能触发高熵载荷、超大 DLL 等通用启发式规则。请**千万不要自行盲删系统文件**，直接把桌面生成的 3 个报告文件发给你信任的 AI（参考 [PROMPTS_FOR_FRIENDS.md](./PROMPTS_FOR_FRIENDS.md)）逐项核验数字签名后再决定；确认是正常软件误报时，欢迎使用脱敏反馈模板提交 [GitHub Issue](./.github/ISSUE_TEMPLATE/01_false_positive.yml) 帮助下一版加入白名单。
4. **为什么让 AI（如 Codex / ChatGPT）验签时提示 `python.exe` 返回 `NotSigned`？**
   - 这是 **PowerShell 7 内存流验签的已知局限**，不是工具包被篡改！部分 AI 为了“不解压直接验签”，会调用 `Get-AuthenticodeSignature -SourcePathOrExtension $name -Content <byte[]>` 对 ZIP 内存流验签；但 PowerShell 的 `-Content` 参数仅支持 `.ps1` 等脚本类签名，不支持二进制 PE 文件（`.exe`/`.dll`），会误报 `NotSigned`。
   - **正确验签方式**：先核对整包 SHA-256 完全一致，再用 `Expand-Archive` 解压到磁盘独立目录（不运行任何程序），然后对**落盘后的真实文件路径**调用 `Get-AuthenticodeSignature -LiteralPath` 核验 `python\python.exe`（`CN=Python Software Foundation`）与 `bin\adb.exe`（`CN=Google LLC`），两项均为 `Valid`。
5. **公开仓库安全与防泄密提醒**：
   - 本仓库对所有人（包括潜在攻击者）公开可见，提 Issue 反馈前请务必阅读 [SECURITY.md](./SECURITY.md)，**严禁粘贴真实用户名、主机名、IP、个人文件名或原始样本**。

---

## 核心特性

- **纯本地离线、零远控组件**：不含任何内网穿透或远程控制服务端，全程离线运行，不向外上传任何个人数据。
- **双门禁防篡改自检**：`1 / 2 / 5` 号脚本启动前均强制校验内置 `python.exe`（Python Software Foundation 官方数字签名）与 `adb.exe`（Google 官方数字签名），再按 `MANIFEST.sha256` 校验全包 54 个文件；程序目录出现清单外文件同样会被阻断。顶部展示 **12 位聚合防伪指纹**，便于通过另一信道核对。
- **三模只读体检（1 号脚本，不改系统、不删文件）**：
  - **【v4.0 核心升级】四层立体防绕过检测（绝不仅靠哈希/文件名！）**：
    1. **内建零依赖 YARA-Lite 静态代码指纹引擎**：直接扫描高危落盘目录 PE 二进制内部代码结构特征（实测覆盖 15/16 MgBot 模块、0 误报），**即使木马改文件名、换路径或重编译改动字节换掉 SHA-256 哈希，依然能够命中**；
    2. **内核活体互斥体只读探测（`OpenMutexW`）**：纯只读探测 `Global\VMM1002` 等 MgBot 活体内存互斥体，哪怕硬盘文件已自删也能抓现行；
    3. **伪装改名白加黑 EXE 启发式检测**：自动比对高危目录运行中进程的 `OriginalFilename` 与实际文件名，抓出把官方签名程序改名搞侧载的宿主；
    4. **公开路径、12 组 C2 与 `PStatus` 心跳目录排查**：覆盖 `MF` / `eHome` / `ODBC` / `PStatus` / `Common Files\ODBC\ODBC0`、12 组公开 C2（含 2025 动态节点 `38.181.175.41`）、火绒隔离库历史记录、联想 OEM 安全组件状态与 `WinRing0x64.sys`（`CVE-2020-14979`）。
  - **通用侧载与防银狐行为扫描**：Windows Defender 路径/进程/后缀排除项检测、运行中进程加载的无签名高危路径 DLL、`>=80MB` 超大填充 DLL、`>=64KB` 超高熵载荷、`ProgramData`/`Public` 白加黑候选目录、WMI / IFEO / AppPatch SDB / `COR_PROFILER` 持久化、非常规服务/计划任务/防火墙入站放行、**用户级与疑似抓包 Root CA 根证书、本机账户清单、系统 `PATH` 提权隐患**、常见输入法/远程/下载/管理软件清单与 C 盘余量预警。
  - **安卓手机只读排查（可选）**：仅在确认电脑无活跃疑似恶意程序且检测到已插手机时才启动 ADB（支持 `ADB_LIBUSB=0` 自动回退兼容 Win10/OPPO 驱动）；严格区分「**A. 感染/入侵迹象**」（公开 C2 外联、Root、用户抓包证书、全局代理、无障碍、陌生无图标应用）与「**B. 预装运营商/厂商遥测与终端管理组件**」（归为隐私提醒，不影响红黄绿结论）。
- **零白名单认证加密留证 + 抗复活清理 + 12 条 ASR 加固（2 号脚本，逐项询问）**：
  - 绝不向杀软添加路径排除项；样本封入 `PBKDF2-HMAC-SHA256 + SHA256-CTR + HMAC-SHA256` 认证加密容器（`.evpack`，1MB 分块高速加解密并防 Zip-Slip 路径穿越），恢复口令仅屏幕显示不写剪贴板，附独立离线解密脚本；
  - 防 NTFS Junction/符号链接误删、10 秒抗复活复核、逐条移除高危系统 Defender 排除项（不动用户自加白名单）、双向封堵 12 个公开 C2 IP、可选关闭 Guest / 445 / 3389 / 多余远程服务、启用 **12 条 Defender ASR 核心防护规则**与可选 **LSA 凭据保护（RunAsPPL）**；
  - 手机预装遥测/DM 组件逐项说明作用并默认选 `N`（只用主用户 `pm disable-user` / `pm uninstall -k --user 0`，不 root、不删系统包、跳过系统 UID、电信卡额外提示兼容性注意），支持 5 号脚本一键恢复。
- **任意 AI 无缝接手排查**：1 号体检自动把人话报告、全量 JSON 与 `AI_接手深度排查指南_发给你的AI看.txt` 输出到桌面结果目录；配套 [PROMPTS_FOR_FRIENDS.md](./PROMPTS_FOR_FRIENDS.md) 提供 4 套即复制即用的外部朋友提示词。
- **按清单安全卸载清理（4 号脚本）**：只删除 `MANIFEST.sha256` 列出的包内文件与 3 号脚本下载的扫描器，空目录才移除，绝不误删清单外的个人文件。

---

## 快速使用（四步走）

1. **下载并校验**：从本仓库 **Releases** 页面下载 **`Endpoint-Audit-Kit-v4.3.zip`** 与 `CHECKSUMS.sha256`，核对整包 SHA-256：
   - **v4.3 整包 SHA-256**：`409B3DB19C4175D09FD55BBBAEF8113400F87756E5FE67243CDB35F497B6CFB3`
   - **v4.3 12 位防伪指纹**：**`D156-C555-132F`**
2. **先断网再解压**：拔掉网线或关闭 Wi-Fi，再将压缩包解压到一个独立的新文件夹。
3. **按编号运行**：
   - 双击 `1_一键只读体检_先断网再点我.bat` → 核对顶部指纹 `D156-C555-132F` → 30~60 秒生成桌面体检报告（首次先别插手机；确认电脑安全后再插手机重跑第 1 步）。
   - 如报红/黄灯或需要加固/管理手机预装遥测组件，双击 `2_一键加密留证并清毒加固.bat`（逐项确认）。
   - 若拿不准报告里的可疑条目，参考 [PROMPTS_FOR_FRIENDS.md](./PROMPTS_FOR_FRIENDS.md)，把桌面结果文件夹里的 3 个文件直接发给你信任的 AI 复核。
   - 重新联网后，可选双击 `3_启动大厂官版杀软复扫.bat`（支持 msert / ESET / KVRT / 原生 Defender / Defender 脱机扫描）。
4. **收尾卸载清理**：全部完成后双击 `4_排查完毕_一键卸载清理本工具包.bat` 删除工具包本体（若刚处理过手机组件，建议先留几天确认通话短信正常后再删；出问题随时双击 `5_手机遥测组件恢复_出问题点我.bat` 恢复）。

---

## 仓库结构与可复现构建

本 Git 仓库仅存放 **100% 明文可审计源码**；官方数字签名的嵌入式 Python 3.11（`python/`）与 Google platform-tools ADB（`bin/`）不进入 Git 历史，仅打包在 GitHub Releases 发布的 `.zip` 中。

| 路径 | 说明 |
|---|---|
| `kit/0_先看我_离线体检清理与卸载说明书.txt` | 离线使用与卸载说明 |
| `kit/1_*.bat` ~ `5_*.bat` | 一键启动入口（兼容带空格/中文/括号/单引号的路径与 UAC 自动提权） |
| `kit/scripts/step1_audit.ps1` | 只读体检主脚本，输出桌面报告、全量 JSON 与 AI 接手指南 |
| `kit/scripts/step2_clean_harden.ps1` | 加密留证、抗复活清理、高危排除项移除、12 条 ASR 加固、手机组件管理 |
| `kit/scripts/step3_mature_av.ps1` | 下载并校验官方签名后启动 msert / ESET / KVRT / Defender 扫描与脱机扫描 |
| `kit/scripts/step4_self_destruct.ps1` | 按清单安全卸载清理工具包本体 |
| `kit/scripts/step5_phone_restore.ps1` | 手机预装遥测组件一键恢复 |
| `kit/scripts/v3_deep_engine.py` | 防篡改自检、特征与行为扫描、ADB 兼容封装、`.evpack` 加解密引擎 |
| `kit/scripts/evpack_decryptor.py` | 独立离线 `.evpack` 解密脚本 |
| `kit/ir/android_readonly_ext.py` | 安卓只读深度体检模块 |
| `kit/ir/android_telemetry.py` | 预装运营商/厂商遥测与终端管理组件检测及可恢复管理模块 |
| `PROMPTS_FOR_FRIENDS.md` | 给外部朋友直接复制使用的 4 套 AI 排查与转发提示词 |
| `threat-intel/MGBOT_2025_PUBLIC_IOCS.md` | **公开脱敏威胁情报（IOC）**：16 个 MgBot 2024–2025 样本 SHA-256、12 组 C2（含 2025 动态推送新 C2）与编译器聚类指纹 |
| `threat-intel/mgbot_evasive_panda_2025.yar` | **开源防御 YARA 规则**：面向安全团队/蓝队的 MgBot 加载器、主控与 2024–2025 插件检出规则集 |
| `threat-intel/mgbot_udt_c2.rules` | **开源网络 IDS 规则（Suricata/Snort）**：经离线真机抓包实测验证的 MgBot 64 字节定制 UDT v4 握手特征与第 12 号 C2 检测规则 |
| `threat-intel/mgbot_evasive_panda_sigma.yml` | **开源主机日志规则（Sigma）**：覆盖 `AvastBrowserUpdate` 侧载、`VTS` 服务持久化、`PStatus` 暂存目录与 C2 外联的 Sysmon/Windows 事件检测规则 |
| `threat-intel/DISCLOSURE_STATUS.md` | **样本披露与厂商检出跟进表**：客观记录脱敏样本提交后的公开沙箱与杀软检出状态变化（区分已实证与待复核项） |
| `build_release.py` | 可复现 Release 打包脚本（可自行用官方原版 Python + ADB 复现一致的发布包） |

### 自行复现构建 Release 压缩包

```bash
python build_release.py \
  --python-dir /path/to/official-python-3.11-embed-amd64 \
  --adb-dir /path/to/official-google-platform-tools
```

---

## 开源许可与免责声明

本项目基于 [MIT License](./LICENSE) 开源，全部脚本以明文提供，欢迎自由审阅与二次校验。工具按「现状」提供，2 号与 5 号脚本会按用户逐项确认修改本机配置或安卓主用户组件状态，请在理解每一项提示后自行决定并承担操作风险。
