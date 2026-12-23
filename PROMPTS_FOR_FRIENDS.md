# 给外部朋友使用的开场文案与 AI 接手提示词（v4.0）

- **开源仓库（全明文可审计）**：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit
- **v4.0 发布页**：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/tag/v4.0
- **v4.0 压缩包直链**：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/download/v4.0/Endpoint-Audit-Kit-v4.0.zip
- **整包 SHA-256**：`B0CB0184966E7F4029B903F426397CCA044633761214BDBA9D7F8B6B5A775CE8`
- **12 位防伪指纹**：`502B-736A-48D2`

> 使用原则：有本机 AI 助手（Claude Code / Antigravity / Cursor / Codex / Trae / OpenClaw 等）的朋友**无需手动上 GitHub 下载**，直接把【场景一】或【测试版】提示词粘给自己的 AI 即可全自动拉包、验签、体检、复核。

---

## 场景一（最省事 · 推荐）：发给【本机 AI Agent】的一键全自动提示词（自带 GitHub 直链）

**适用对象**：朋友电脑装了能执行本地命令的 AI（Claude Code / Antigravity / Cursor / Codex / Trae 等）。  
**朋友的操作**：不用手动下载任何东西，直接复制下面这段粘贴给自己的 AI 即可：

```text
请帮我使用开源离线安全自查工具包 Endpoint Audit Kit v4.0 给我的 Windows 电脑（以及可选的安卓手机）做一次全面只读安全体检与深度复核。

【官方开源地址与防伪基准（必须逐项校验）】
- GitHub 仓库（纯明文源码，可先审阅）：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit
- Release 发布页：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/tag/v4.0
- 压缩包直链：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/download/v4.0/Endpoint-Audit-Kit-v4.0.zip
- 整包 SHA-256：B0CB0184966E7F4029B903F426397CCA044633761214BDBA9D7F8B6B5A775CE8
- 启动 12 位防伪指纹：502B-736A-48D2

【执行流程与安全铁律（严格分两阶段）】

一、第一阶段：自动下载、验签与只读深度复核（本阶段严禁修改系统、严禁删文件、严禁停服务）
1. 下载与防篡改校验：
   - 从上方直链下载 Endpoint-Audit-Kit-v4.0.zip（若网络受限可提示我开代理或手动下载）到一个独立临时目录（如桌面或非系统盘新建文件夹）；
   - 计算压缩包 SHA-256，必须严格等于 B0CB0184966E7F4029B903F426397CCA044633761214BDBA9D7F8B6B5A775CE8；不一致立刻删除并停止！
   - 先用 Expand-Archive 解压到磁盘独立目录（仅解压不运行），再对【磁盘落盘后的真实路径】调用 Get-AuthenticodeSignature -LiteralPath 校验内置 python\python.exe（Python Software Foundation 官签）和 bin\adb.exe（Google LLC 官签）——严禁在压缩包内存流里用 Get-AuthenticodeSignature -Content 验 PE 签名（PowerShell 的 -Content 参数不支持二进制 .exe/.dll 的 PE 签名校验，会误报 NotSigned）；随后运行 python\python.exe scripts\v3_deep_engine.py verify，确认 ok=true 且 short_fp == 502B-736A-48D2。
2. 运行只读体检（会在桌面自动生成体检报告文件夹）：
   - 先提醒我「如需最高断网隔离，可先断网再运行；或授权在联网状态下仅执行只读体检」；
   - 经我同意后以管理员权限运行 scripts\step1_audit.ps1（首次体检先不插手机）；如果你当前环境没有管理员权限或卡在 UAC 提权，直接暂停并给出解压目录路径，让我手动双击「1_一键只读体检_先断网再点我.bat」，等我跑完告诉你再继续。
3. 接手深度复核：
   - 上一步 1 号脚本运行结束后，会自动在我的桌面（按 [Environment]::GetFolderPath('Desktop') 定位，兼容 OneDrive 桌面）新建一个名为《安全体检结果_*》的文件夹；请完整读取里面刚生成的 3 个文件：
     * 01_安全体检报告_人话版.txt
     * 02_技术证据详情.json
     * AI_接手深度排查指南_发给你的AI看.txt
   - 严格遵守《AI_接手深度排查指南》：对任何红灯/黄灯项、异常服务/任务/启动项、Defender 高危排除项、填充 DLL、高熵载荷、陌生本地账户、不明 Root CA、系统 PATH 隐患，只用只读命令核验数字签名（Get-AuthenticodeSignature）、SHA-256、时间线与进程归属。
   - 严禁为了「保留样本」而向 Windows Defender 或任何杀软添加路径排除项（白名单）。
4. 用中文大白话汇报并停下来等我选择：
   - 【一句话定心丸结论】（红/黄/绿灯 + 是否需要立刻断网/在另一台干净设备改密）
   - 【逐项核实清单】（严格区分：真恶意木马 / 系统隐患配置 / 历史已拦截旧记录 / 正常软件误报 / 手机预装遥测非病毒）
   - 【A / B / C 三个方案】（A=全面留证清理加固；B=仅清理核心高危项；C=暂不动系统继续观察），说明每步改动与回滚方式，**必须等我明确回复选择后再进入第二阶段**。

二、第二阶段：经我明确同意后才执行清理、加固与卸载工具包
5. 命中公开 MgBot 特征优先使用工具包 2 号脚本完成 .evpack 认证加密留证与清理；命中银狐/其他非 MgBot 远控，先核对 C 盘空间防爆盘 -> 记录 SHA-256 -> 清理恶意项并仅移除木马添加的高危系统 Defender 排除项（绝不动我自己加的合法白名单）-> 可选调用 3 号脚本大厂官版复扫。
6. 全部完成后提示我是否运行 4_排查完毕_一键卸载清理本工具包.bat 按清单清理工具本体（桌面报告与加密证据包自动保留）。
```

---

## 场景二（内测专用 · 强烈推荐）：「测试版」全自动体检 + 脱敏改进日志回传提示词

**适用对象**：发给愿意帮忙试用并反馈体验的朋友（本机 AI Agent 或带文件分析能力的 AI 均可）。  
**核心目的**：在完整帮朋友做完安全体检的同时，让对方的 AI 助手**全程记录提示词执行与工具包运行中的每处卡点、报错、误报和改进建议**，并生成一份**严格去除个人隐私的脱敏反馈日志**，由朋友肉眼核对后手动发回给你，方便迭代下一版（如 `v4.1`）。

```text
请帮我参与开源离线安全自查工具包 Endpoint Audit Kit v4.0 的内测试用：既要帮我认真完成本机（及可选安卓手机）的只读安全体检与深度复核，又要在全程记录一份【严格去隐私的测试与改进日志】，方便工具作者后续优化工具包和提示词。

【官方开源地址与防伪基准（必须逐项校验）】
- GitHub 仓库：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit
- Release 发布页：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/tag/v4.0
- 压缩包直链：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/download/v4.0/Endpoint-Audit-Kit-v4.0.zip
- 整包 SHA-256：B0CB0184966E7F4029B903F426397CCA044633761214BDBA9D7F8B6B5A775CE8
- 启动 12 位防伪指纹：502B-736A-48D2

========================================================================
第一部分：安全体检执行协议（与正式版一致，零缩水）
========================================================================
1. 下载与防篡改校验：
   - 从上方直链下载 Endpoint-Audit-Kit-v4.0.zip 到独立目录，校验 SHA-256 必须严格匹配；
   - 必须先用 Expand-Archive 解压到磁盘后再对真实路径调用 Get-AuthenticodeSignature -LiteralPath 校验 python\python.exe（PSF 官签）和 bin\adb.exe（Google 官签，严禁用 -Content 对 ZIP 内存流验 PE 签名，否则会误报 NotSigned），最后运行 verify 确认 ok=true 且指纹为 502B-736A-48D2。
2. 只读体检（本阶段严禁改系统、严禁删文件、严禁加杀软白名单）：
   - 提醒我离线/联网说明，经我同意后以管理员权限运行 1 号只读体检（scripts\step1_audit.ps1，首次不插手机；若我想顺便测安卓手机，确认电脑安全后再插线重跑）；
   - 如果你当前没有管理员权限或无法自动通过 UAC 提权，请直接暂停并把解压目录路径发给我，让我手动双击「1_一键只读体检_先断网再点我.bat」，等我跑完回复你后再继续。
3. AI 深度复核：
   - 上一步 1 号脚本运行完后，会自动在我的桌面（可通过 [Environment]::GetFolderPath('Desktop') 定位，兼容 OneDrive 桌面）新建《安全体检结果_*》文件夹；请读取里面刚生成的 3 个文件（01_安全体检报告_人话版.txt、02_技术证据详情.json、AI_接手深度排查指南_发给你的AI看.txt），按指南只读复核所有红/黄灯与系统基线项；
   - 先用中文大白话给我本人的【体检结论 + 逐项核实 + A/B/C 方案】（如我要清理加固再等我确认后执行）。

========================================================================
第二部分：内测改进日志采集与「硬性隐私脱敏」规范（重点！）
========================================================================
在完成体检复核后，请在桌面生成一份独立文件：《脱敏试用日志_EndpointAuditKit_v4.0.md》，并把全文直接展示在对话里让我检查。

【日志必须包含的 6 个板块（面向优化工具包与提示词）】
1. 脱敏环境画像：
   - 操作系统版本（如 Win11 24H2 / Win10 22H2）、本机主要杀软名称、是否默认管理员身份、解压目录特征（仅写「含空格/含中文/纯英文/在桌面」等属性，不写具体路径）；
   - 若测了手机：仅写手机品牌+大概系统版本（如 OPPO ColorOS 14 / 华为 HarmonyOS 4）与 SIM 卡运营商大类（移动/联通/电信），不写型号细分序列号。
   - 使用的 AI 工具/模型名称（如 Claude Code / Cursor / Antigravity / 豆包等）。
2. 全流程分步执行日志与卡点记录：
   - 逐阶段记录「下载 -> 哈希校验 -> 解压 -> 验签与 verify -> 1 号体检 ->（可选 2/3/4/5 号脚本）-> AI 复核」的【是否成功、耗时、退出码、是否触发 UAC/杀软拦截/编码乱码/命令卡死】；
   - 任何报错都保留脱敏后的原始报错摘要与你定位到的根因。
3. 检出效果与误报清单（最宝贵！）：
   - 总体灯色（绿/黄/红）及触发了哪些规则类别（只写规则名与脱敏模式，如「高熵载荷命中 C:\ProgramData\<某游戏/软件厂商>\*.dat」）；
   - 明确列出核实后的【良性误报项】（软件名 + 泛化路径模式，方便作者下一版加入白名单减少误报）；
   - 列出你在人工只读补查中发现、但 1 号脚本【漏查或打印不清】的盲区。
4. 安卓 ADB 与预装遥测体验（如未测写「未测试」）：
   - 是否顺利识别手机、走了 libusb 还是 ADB_LIBUSB=0 回退、是否出现 offline/未授权及最终如何解决；
   - 是否有清单外值得补充的系统级运营商/厂商遥测包名（仅限系统预装包名，严禁列个人第三方 App）。
5. 提示词与指南自评（请站在接手 AI 视角客观吐槽）：
   - 本段提示词和包内《AI_接手深度排查指南》哪里写得不清楚、歧义、步骤繁琐、或者缺少上下文导致你多走了弯路？给出具体的改写建议。
6. 工具包下一步（v4.1）优先级改进建议（按 P0 必修 / P1 体验 / P2 增强排序）。

【绝对不可突破的隐私脱敏红线（生成前必须自查一遍）】
- 严禁出现：电脑主机名、Windows 用户名、真实姓名、个人目录路径（全部替换为 C:\Users\<USER>\...）、个人文件名/文档名/项目名、微信 wxid_*、QQ 号、邮箱、手机号、家庭/公司地址；
- 严禁出现：真实公网/内网 IP、Wi-Fi 名称(SSID)/MAC、代理节点/订阅链接、任何 Token/Cookie/密码、.evpack 恢复口令；
- 严禁出现：手机序列号、IMEI/IMSI、个人安装的第三方 App 清单、短信/通话/剪贴板/聊天记录内容；
- 严禁自动上传或自动发送这份日志！必须先展示给我本人肉眼复查，由我确认无隐私后再手动复制发给工具作者。
```

---

## 场景三：发给朋友的简洁转发通知文案（微信 / 聊天软件直接转发）

```text
最近公开安全研究（ESET、卡巴斯基及国内主流安全厂商报告）披露了不少隐蔽木马手法（比如更新链路劫持投毒的 MgBot，以及借假安装包、超大填充 DLL 和杀软白名单绕过检测的银狐远控）。我做了个开源、纯本地离线的自查工具包（Endpoint Audit Kit v4.0），代码全公开：

- GitHub 仓库：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit
- v4.0 下载页：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/tag/v4.0
- 压缩包直链：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/download/v4.0/Endpoint-Audit-Kit-v4.0.zip
- 整包 SHA-256：B0CB0184966E7F4029B903F426397CCA044633761214BDBA9D7F8B6B5A775CE8
- 12 位防伪指纹：502B-736A-48D2

【两种最省事用法】
- 如果你电脑装了 AI 编程助手（Claude Code / Cursor / Antigravity / Codex 等）：不用手动下载，直接把我紧接着发你的「AI 全自动提示词」粘给它，它会自动从 GitHub 下载、验哈希、跑只读体检并给你大白话结论！
- 如果你平时只用网页版 AI（豆包 / DeepSeek / ChatGPT 等）：从上面下载页下完 zip -> 先拔网线/关 Wi-Fi 解压 -> 双击「1_一键只读体检_先断网再点我.bat」核对指纹 502B-736A-48D2 -> 把桌面生成的 3 个文件拖给你的 AI + 粘贴「网页版 AI 提示词」即可。
```

---

## 场景四：给朋友粘贴给【网页版 AI】（豆包 / DeepSeek / ChatGPT / Claude / Gemini）的提示词

```text
我想用开源离线安全工具包 Endpoint Audit Kit v4.0 给自己的 Windows 电脑（和/或安卓手机）做一次安全体检与复核：
- 项目仓库：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit
- v4.0 发布页：https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/tag/v4.0
- 压缩包 SHA-256：B0CB0184966E7F4029B903F426397CCA044633761214BDBA9D7F8B6B5A775CE8
- 12 位防伪指纹：502B-736A-48D2

（如果我还没跑完体检，请先用 3 句话教我断网解压并运行 1 号只读体检脚本；如果我已经上传了桌面《安全体检结果_*》里的 3 个文件：01_安全体检报告_人话版.txt、02_技术证据详情.json、AI_接手深度排查指南_发给你的AI看.txt，请立刻按下面要求帮我复核）：

1. 全程用中文大白话解释，不要堆砌术语吓唬我；
2. 先给出【一句话定心丸结论】（红/黄/绿灯 + 我现在该不该断网或用干净设备改密码）；
3. 把报告和 JSON 里的异常项逐条归类，明确区分：
   - 【实锤/高度疑似木马】（对照公开威胁情报报告中的 MgBot 和银狐/ValleyRAT 特征：Defender 系统目录排除项、超大填充 DLL、高熵载荷、白加黑侧载、防火墙异常放行、WMI/IFEO/SDB 持久化）
   - 【系统配置/暴露面隐患】（陌生本地账户、不明 Root CA 根证书、系统 PATH 隐患、WinRing0 漏洞驱动 CVE-2020-14979、Guest/445/3389）
   - 【历史已被杀软拦截的旧记录】（IsActive=False）
   - 【正常软件良性误报】（如游戏反作弊、磁盘健康、正版驱动等）
   - 【手机预装隐私遥测组件】（运营商/厂商终端管理组件，明确说明不是病毒；电信卡特别提醒兼容性风险）
4. 有拿不准的条目，给我 1~3 条【纯只读】PowerShell 核验命令，等我贴回结果再下结论；
5. 最后提供 A / B / C 三个方案让我选（A=全面留证清理加固；B=只清核心风险；C=先不动系统），未经我确认不让我盲删任何文件，也绝不让我给杀软加路径白名单。
```

---

## 场景五：安卓手机专项提示词（ADB 连线排障 + 区分病毒与预装运营商遥测）

```text
我想用开源工具包 Endpoint Audit Kit v4.0（https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/releases/tag/v4.0）检查我的安卓手机，请你全程用大白话分步引导我：

1. 手机型号：<填写你的手机品牌和型号，如 OPPO Reno / 华为 / 小米 / vivo>
2. 手机卡运营商：<移动 / 联通 / 电信 / 广电>
3. 当前情况：<例如：插线提示 offline 或未检测到手机 / 已经跑出报告想核对哪些能停用>

请你帮我：
- 若还没连上 ADB：针对我这个手机品牌给出「开发者选项 -> 撤销 USB 调试授权 -> 开关 USB 调试 -> 切换传输文件/仅充电」的准确路径；数据线卡 offline 时教我改用 Android 11+ 自带的「无线调试（配对码）」。
- 若已跑出体检报告：严格区分【A. 真正的感染/安全风险】（公开 C2 外联、Root、用户抓包证书、全局代理、未知无障碍、陌生无图标应用）与【B. 预装运营商/厂商遥测与终端管理组件】（设备诊断/自注册上报，非病毒）。
- 针对【B. 预装遥测组件】：结合我用的手机卡运营商，逐个说明哪些可放心在 2 号脚本中停用、哪些电信卡用户建议保留（依据社区反馈避免 3 天后不识卡）、哪些受系统保护建议改用私人 DNS 屏蔽，并提醒出问题随时可用 5 号脚本一键恢复。
```
