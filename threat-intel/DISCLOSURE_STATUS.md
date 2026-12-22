# 脱敏样本披露与安全厂商跟进记录（Disclosure & Detection Status）

> **说明**：本页仅客观记录 16 份脱敏 PE DLL 样本（0 个人隐私、0 主机环境信息）向公开多引擎平台与主流安全研究机构提交后的可验证状态变化。为避免过度归因，严格区分**「已实证变更」**与**「待 24–72h 复核项」**；私密工单编号已按防关联原则作脱敏处理。

---

## 一、阶段进度总览（2026-12-21 基线 → 2026-12-22 首轮复盘）

| 平台 / 机构 | 提交基线（2026-12-21） | 最新可验证进展（2026-12-22） | 当前状态 |
|---|---|---|---|
| **VirusTotal（多引擎）** | 16/16 服务端解包入库；其中 **13 个为全网首次入库新样本**，初始检出率低至 `4/66`（`wcdbcrk.dll`）、`4/68`（`agentpwd.dll`）、`4/69`（`BlackBoneModule.dll`）、`7/68`（`UDP.dll`） | 样本关系页持续公开可查；各引擎云端同步周期通常为 24–72 小时，拟于后续批次更新 Before/After 全量对比表 | 同步观察中 |
| **Hybrid Analysis（CrowdStrike Falcon 沙箱）** | 初始动态扫描评分 `44 / 100` | 终审定性升至 **`100 / 100 (MALICIOUS)`** 并完成全网公开索引 | **已实证** |
| **Kaspersky OpenTIP & 研究团队** | 16/16 逐个直投；核心 `UDP.dll` 此前返回 `No data found`（未收录），`BlackBoneModule.dll` 仅老标签 | 24 小时内实测已新增 **`Trojan.Win32.Inject.arvvo`**（`BlackBoneModule.dll`）与 **`HEUR:Trojan.Win32.MgBot.gen`**（`goopdate.dll`）；完整技术情报包已同步投递研究团队 | **已实证** |
| **Microsoft Defender（WDSI）** | 病毒库 `1.467.103.0` 提交时，`BlackBoneModule.dll` / `agentpwd.dll` / `sebasek.dll` 等模块返回 `No malware detected` | 2026-12-22 病毒库升级至 **`1.467.118.0`** 后，16 合 1 加密样本包在本地已触发 **`Trojan:Win32/Malgent!MSR`** 高危拦截；*注：各漏报单模块是否已独立入库仍待 WDSI 终审与单测复核* | **部分生效 · 待复核** |
| **ESET Research** | — | 脱敏技术包已送达并获官方自动追踪工单（已入分析师队列，编号略） | **已立案** |
| **Volexity / 火绒安全实验室** | — | 脱敏技术分析与样本索引已送达对应研究入口，等待人工评估回复 | **已送达** |
| **Jotti's Malware Scan** | 16/16 全量完成扫描 | 已进入参与厂商样本共享池（覆盖多款主流引擎） | **已分发** |

---

## 二、开源防御规则覆盖矩阵（Detection Triad）

本仓库已补齐面向蓝队与企业 SOC 的**文件 + 网络 + 主机日志**三层开源检测规则（均不含任何个人隐私信息）：

| 防御层级 | 文件路径 | 核心检测维度 |
|---|---|---|
| **静态文件 / 内存（YARA）** | [`mgbot_evasive_panda_2025.yar`](./mgbot_evasive_panda_2025.yar) | 7 条高精度规则，覆盖 `goopdate.dll` 加载器、4 个脱壳核心模块及 2024–2025 窃密插件 |
| **网络流量（Suricata / Snort）** | [`mgbot_udt_c2.rules`](./mgbot_udt_c2.rules) | 2 条实测规则，覆盖 MgBot 64 字节定制 UDT v4 握手包特征（`MSS=1400`, `Window=8192`）与第 12 号活跃 C2 |
| **主机行为日志（Sigma）** | [`mgbot_evasive_panda_sigma.yml`](./mgbot_evasive_panda_sigma.yml) | 4 条 Sysmon / Windows 事件日志规则，覆盖 `AvastBrowserUpdate.exe` 侧载、`VTS` 服务持久化、`PStatus` 心跳目录与 C2 外联 |

---

## 三、公开样本索引（可独立复验）

- **VirusTotal 16 合 1 归档关系页**：https://www.virustotal.com/gui/file/18de31d53a9c59b97a2a0ef1c4548ee89d82d582f2c644746d760934178f777b/relations
- **Hybrid Analysis 公开沙箱报告**：https://hybrid-analysis.com/sample/a2dd3f4547fbe3cec7b8d5800cf20cad88848480e75d7a0c6a4a6650e8f9ce5f

> *本记录仅随客观、可复验的检出状态变更定期更新，不涉及任何未证实归因或个体隐私信息。*
