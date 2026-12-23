# 脱敏样本披露与安全厂商跟进记录（Disclosure & Detection Status）

> **说明**：本页仅客观记录 16 份脱敏 PE DLL 样本（0 个人隐私、0 主机环境信息）向公开多引擎平台、全球主流安全厂商及开源社区规则库提交后的可验证状态变化。严格区分**「已实证变更」**与**「待复核 / 审阅项」**；私密工单编号与个人联系信息均已脱敏隐藏。

---

## 一、安全平台与研究机构跟进总览（截至 2026-12-22）

| 平台 / 机构 | 提交基线（2026-12-21） | 最新可验证进展（2026-12-22） | 当前状态 |
|---|---|---|---|
| **VirusTotal（多引擎）** | 16/16 服务端解包入库；其中 **13 个为全网首次入库新样本**，初始检出率低至 `4/66`（`wcdbcrk.dll`）、`4/68`（`agentpwd.dll`）、`4/69`（`BlackBoneModule.dll`）、`7/68`（`UDP.dll`） | 样本关系页持续公开可查；各引擎云端同步周期通常为 24–72 小时，拟于二轮复盘更新全量前后对比 | 同步观察中 |
| **Hybrid Analysis（CrowdStrike Falcon 沙箱）** | 初始动态扫描评分 `44 / 100` | 终审定性升至 **`100 / 100 (MALICIOUS)`** 并完成全网公开索引 | **已实证** |
| **Kaspersky OpenTIP & 研究团队** | 16/16 逐个直投；核心 `UDP.dll` 此前返回 `No data found`（未收录），`BlackBoneModule.dll` 仅老标签 | 24 小时内实测已新增 **`Trojan.Win32.Inject.arvvo`**（`BlackBoneModule.dll`）与 **`HEUR:Trojan.Win32.MgBot.gen`**（`goopdate.dll`）；完整技术情报包已直投研究团队 | **已实证** |
| **Filescan.io（多模块解包沙箱）** | — | 2026-12-22 匿名提交并完成服务端解包扫描：`kstrcs.dll` 定性 **`MALICIOUS (1.0)`**，`goopdate.dll` / `UDP.dll` / `BlackBoneModule.dll` / `ClientDllUdp.dll` / `ClientUserModel.dll` / `cbmrpa.dll` / `qmsdp.dll` 等 7 个模块定性 **`LIKELY_MALICIOUS (0.75)`**；`prsm.dll`（2025-04）仍呈低分漏报特征 | **已实证** |
| **Microsoft Defender（WDSI）** | 病毒库 `1.467.103.0` 提交时，`BlackBoneModule.dll` / `agentpwd.dll` / `sebasek.dll` 等模块返回 `No malware detected` | 2026-12-22 病毒库升级至 **`1.467.118.0`** 后，16 合 1 加密样本包在本地已触发 **`Trojan:Win32/Malgent!MSR`** 高危拦截；*注：各漏报单模块独立补签情况仍待 WDSI 终审复核* | **部分生效 · 待复核** |
| **ESET Research** | — | 脱敏技术包已送达并获官方自动追踪工单（已入分析师队列，编号略） | **已立案** |
| **火绒安全实验室** | — | **2026-12-23 10:18 正式回信确认**：已获取其中 **5 个样本并排期近期病毒库更新后可查杀**；因其余 11 个全新变种无法直接拉取，已应实验室请求将全部 16 份脱敏加密样本包（`infected`）直接补发完成全量补库 | **已确认补库 · 全量补发** |
| **SophosLabs** | — | 2026-12-22 已正式签发追踪工单立案（编号略） | **已立案** |
| **Proofpoint Emerging Threats（ET Open）** | — | 已向 ET 规则团队正式提交实测验证的 2 条 MgBot 64 字节定制 UDTv4 握手包与第 12 号活跃 C2 Suricata/Snort 规则 | **已投递** |
| **Volexity / Fortinet FortiGuard / Cisco Talos** | — | 16 份样本哈希、12 组 C2、公开下载索引与开源检测规则集均已送达对应威胁研究入口 | **已送达** |
| **Jotti's Malware Scan** | 16/16 全量完成扫描 | 已进入参与厂商样本共享池（覆盖多款主流引擎） | **已分发** |

---

## 二、全球开源社区上游 PR 投递（此前 0 条 MgBot 规则）

| 上游开源仓库 | 规则类型 | Pull Request | 当前状态 |
|---|---|---|---|
| **SigmaHQ / sigma**（全球主流 SIEM 规则库） | Windows Image Load + File Event（2 条） | [`SigmaHQ/sigma#6831`](https://github.com/SigmaHQ/sigma/pull/6831) | **Open · 7 套真实 Windows 误报基线全绿，已按 2026 ATT&CK 规范修复提交** |
| **Neo23x0 / signature-base**（Nextron THOR / LOKI 规则库） | YARA 规则（DRL 1.1，3 条） | [`Neo23x0/signature-base#454`](https://github.com/Neo23x0/signature-base/pull/454) | **Open · Mergeable** |
| **Yara-Rules / rules**（社区 YARA 规则库） | YARA 规则（7 条） | [`Yara-Rules/rules#465`](https://github.com/Yara-Rules/rules/pull/465) | **Open · Mergeable** |

---

## 三、本仓库开源防御规则矩阵（Detection Triad）

| 防御层级 | 文件路径 | 核心检测维度 |
|---|---|---|
| **静态文件 / 内存（YARA）** | [`mgbot_evasive_panda_2025.yar`](./mgbot_evasive_panda_2025.yar) | 7 条高精度规则，覆盖 `goopdate.dll` 加载器、4 个脱壳核心模块及 2024–2025 窃密插件 |
| **网络流量（Suricata / Snort）** | [`mgbot_udt_c2.rules`](./mgbot_udt_c2.rules) | 2 条实测规则，覆盖 MgBot 64 字节定制 UDT v4 握手包特征（`MSS=1400`, `Window=8192`）与第 12 号活跃 C2 |
| **主机行为日志（Sigma）** | [`mgbot_evasive_panda_sigma.yml`](./mgbot_evasive_panda_sigma.yml) | 4 条 Sysmon / Windows 事件日志规则，覆盖 `AvastBrowserUpdate.exe` 侧载、`VTS` 服务持久化、`PStatus` 心跳目录与 C2 外联 |

---

## 四、公开样本索引（可独立复验）

- **VirusTotal 16 合 1 归档关系页**：https://www.virustotal.com/gui/file/18de31d53a9c59b97a2a0ef1c4548ee89d82d582f2c644746d760934178f777b/relations
- **Hybrid Analysis 公开沙箱报告**：https://hybrid-analysis.com/sample/a2dd3f4547fbe3cec7b8d5800cf20cad88848480e75d7a0c6a4a6650e8f9ce5f
- **Filescan.io 多文件扫描流**：https://www.filescan.io/uploads/6b2a38cb98a25fa4763a156e

> *本记录仅随客观、可复验的检出与审阅状态变更定期更新，不涉及任何未证实归因或个体隐私信息。*
