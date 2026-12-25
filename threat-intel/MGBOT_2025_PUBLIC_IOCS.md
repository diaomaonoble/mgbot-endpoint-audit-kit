# Evasive Panda / StormBamboo (MgBot) 2024–2025 公开脱敏威胁情报（IOC & 开发指纹）

> **声明**：本文档仅包含**100% 脱敏的纯恶意代码技术指标（IOC）与离线静态逆向特征**，不包含任何受害者个人隐私、主机标识、本地路径或聊天内容。所有 16 个纯恶意 DLL 样本均已匿名提交至 VirusTotal、Kaspersky OpenTIP、Hybrid Analysis、Microsoft WDSI 与 Jotti 供全球安全社区验证与防御研究。
> 配套高精度 YARA 规则见：[mgbot_evasive_panda_2025.yar](./mgbot_evasive_panda_2025.yar)。

---

## 一、核心技术突破摘要

1. **跨战役 SHA-256 直连实锤（AlienVault OTX 16/16 全量核验）**：
   - `kstrcs.dll`（`54198678B98C2094...`）精确命中 **Volexity（2026 年 12 月）StormBamboo 战役** 与 **Symantec Daggerfly 非洲电信入侵战役** 公开脉冲；
   - `maillfpassword.dll`（`CB7D9FEDA7D8EBFB...`）精确命中 **Evasive Panda 云服务窃密** 与 **Symantec Daggerfly** 公开脉冲；
   - 其余 **14 / 16 个 DLL**（含 13 个 2026-12-21 VirusTotal 全球首见新样本）在 OTX 为 0 脉冲，将已知全球 APT 战役直接衔接至 2024–2025 新一代武器插件。
2. **新发现 2025 年动态推送的第 12 号历史 C2（`38.181.175.41:9999`，UDP/UDT，已易主）**：
   - 逆向 `UDP.dll`（`VA 0x1001f190` / `0x1002a4cc`）发现运行期配置 `Default.def`（15,256 字节，于 `2025-09-03` 动态重写）采用 **DES-ECB** 加密，8 字节密钥直接附着在文件末尾 8 字节；
   - 解密后在偏移 `0x830` 处的 13,140 字节动态配置表中，发现原本在 2018 年 `UDP.dll` 静态表里为空的第 12 号槽位被远程写入了 **`38.181.175.41:9999`**（2025-10-21 起曾命中 OTX `IOC Blocking`）。**重要澄清（2026-12-24 核实）**：当前该 IP 段持有人 `Octopus Web Services Limited`（`AS984`）证实其于 **2026 年 11 月**才收购该 IP 段、现存实例系 **2026-12-08** 新建，2025 年活跃期并非其分配与运营，故该 IP 严格标注为 **2025 历史 C2 / 已重新分配（Historical / Reassigned）**，请勿与 2026-11 后的新租户混淆。
3. **抓获 PE 伪造编译时间戳（Timestomping）铁证**：
   - 解包核心模块 `BlackBoneModule.dll` 的 PE 头时间戳为 `2019-02-22`，但其 MSVC Rich Header 同时包含 **`30154`**（VS 2019 v16.11，2021-08-10 发布）与 **`30795`**（VS 2022 v17.0，2021-11-08 发布）——与 2025 年 4 月新鲜编译的 `qmsdp.dll`、`prsm.dll` 共享完全相同的 `[30034, 30154, 30795]` 构建机特征。
4. **开发者编译机聚类与作息画像（12/12 样本 100% 周一至周五 UTC+8 白班编译）**：
   - 泄露双开发主机路径：`C:\Users\yy\Desktop\Mycj\GetpwdAndScanlog\bin\Win32\Debug\agentpwd.pdb`（`Mycj` = 拼音「My插件」，`age=1`）与 `C:\Users\pc_jin\Desktop\boringssl-master\crypto\...`；
   - 共有代码指纹：`wcdbcrk.dll` 导出拼写错误 `MangerPath`、`wcdbcrk.dll`/`qmsdp.dll` 共用 `wow64ext` 32→64 位跨架构内存读取、`jsontl.dll` 嵌入国产开源库 `neb::CJsonObject`、`UDP.dll` 虚拟机检测拼写错误 `Type:Vitual Machine(VMware)/(VPC)/(VBox)`。

---

## 二、12 组硬编码与动态推送 C2 配置表（Tag: `kazafei`，UDP/UDT）

> **注**：槽位 01–11 来自 `UDP.dll`（2018 静态表，`.data` 偏移 `0xbcdb0` XOR `0x58`）；槽位 12 来自 `Default.def`（2025-09-03 动态重写）。下列公网 IP 归属网段均直接引自 APNIC/ARIN RDAP 公开注册库，大厂/运营商网段可能为历史租户 IP 轮转、云主机滥用或上游旁路劫持/诱饵目标，**绝不代表相关云厂商或运营商本身涉案**。

| 槽位 | IPv4 | 端口 (UDP) | 来源 | 公开 RDAP / ASN 归属 | Shodan InternetDB |
|---:|---|---:|---|---|---|
| 01 | `123.139.57.103` | `42602` | `UDP.dll` (2018) | China Unicom Shaanxi (`AS4837`) | 404 (0 TCP ports) |
| 02 | `60.29.226.181` | `48010` | `UDP.dll` (2018) | 21ViaNet Tianjin (`AS4837`) | 404 |
| 03 | `61.135.185.29` | `33636` | `UDP.dll` (2018) | China Unicom Beijing / `baidu` block (`AS4808`) | 404 |
| 04 | `103.27.110.232` | `12086` | `UDP.dll` (2018) | **Hong Kong** `TOPWAY-HK` (`AS132883`) | 404 |
| 05 | `140.205.220.98` | `32849` | `UDP.dll` (2018) | Alibaba / `Taobao` block (`AS37963`) | 404 |
| 06 | `60.28.124.21` | `24459` | `UDP.dll` (2018) | China Unicom Tianjin (`AS4837`) | 404 |
| 07 | `112.80.248.27` | `22723` | `UDP.dll` (2018) | China Unicom Jiangsu (`AS4837`) | 404 |
| 08 | `58.68.255.45` | `49709` | `UDP.dll` (2018) | `PEOPLENET` Beijing | 404 |
| 09 | `117.121.133.33` | `41255` | `UDP.dll` (2018) | `CNLINKNET` Beijing (`AS4837`) | 404 |
| 10 | `116.213.178.11` | `53221` | `UDP.dll` (2018) | `CNLINKNET` / `VOLCANO-ENGINE` Beijing | 404 |
| 11 | `103.96.128.11` | `9999` | `UDP.dll` (2018) | **Hong Kong** `WUZHOUHULIAN-HK` (`AS136798`) | 404 |
| **12** | **`38.181.175.41`** | **`9999`** | **`Default.def` (2025-09-03 动态推送 · Historical)** | **2025 历史分配（2026-11 已易主至 OWS `AS984`，现租户无关）** | **Historical / Reassigned** |

---

## 三、16 个纯恶意 PE DLL 完整 SHA-256 与编译器聚类表

| # | 模块名 | 内部导出名 | 编译时间 (UTC+8) | Rich Header 构建机簇 | SHA-256 | OTX 脉冲 |
|---:|---|---|---|---|---|---|
| 1 | `goopdate.dll` | `ClientUdpHead.dll` | `2018-05-08 15:39` | VS2010 (`30319/30729`) | `D3EBE7FB46F48025955FF9D5F11B53696C8C1120229292276EB401AFBD91F5F8` | 0 |
| 2 | `UDP.dll` | `UDP.dll` | `2018-04-15 06:41` | VS2017 (`24237/24245/24247`) | `FB1156071D348AE3C58F63E5772089D8792D54D486E105CC17B77A287C6ACE2C` | 0 |
| 3 | `ClientUserModel.dll` | `ClientUserModel.dll` | `2017-10-21 06:12` | VS2017 (`24237/24247`) | `8F2174E4091A46D0A006415820493B7DBF5C74A9501D1F66595D0EF919BEC3F0` | 0 |
| 4 | `BlackBoneModule.dll` | `BlackBoneModule.dll` | **`2019-02-22` (伪造!)** | **VS2019 16.11+VS2022 (`30034/30154/30795`)** | `22644970BF5DAF8E876E4689BBB751B655399C228262044A0A1DE1320BEE88BF` | 0 |
| 5 | `ClientDllUdp.dll` | `ClientDllUdp.dll` | `2018-10-03 08:00` | VS2017 (`24237/24245/24247`) | `97A47F060CCE300B7F1274A95B21AC105BB30A4FA3660B2247B7E8F05EB9CBD9` | 0 |
| 6 | `agentpwd.dll` | `agentpwd.dll` | `2024-11-07 19:49` | **VS2019 16.3 (`26715/27905/28105`, `yy`)** | `14A76E9734AA74C11CBE18D035DCB1D584319F9C9BB3725F59A1A28BB4614CF7` | 0 |
| 7 | `cbmrpa.dll` | `Cbmrpa.dll` | `2024-11-15 09:47` | **VS2019 16.3 (`26715/27905/28105`, `yy`)** | `ED5CC4DFE5ED4097720B3E5DFE914B997410BDB5ADED9985CDD935BEA585F859` | 0 |
| 8 | `jsontl.dll` | `jsontl.dll` | `2020-08-27 09:48` | VS2019 (`27038`) | `39FCD0FE9D0207308D90913F3E137AF809788FE6D6BC25B9004E2DF596A23401` | 0 |
| 9 | `kstrcs.dll` | `Kstrcs.dll` | `2020-03-17 14:58` | VS2019 (`26715/27905`) | `54198678B98C2094E74159D7456DD74D12AB4244E1D9376D8F4D864F6237CD79` | **2 (Volexity Dec 2026 / Symantec)** |
| 10 | `magoo.dll` | `MaGoo.dll` | `2021-09-16 12:03` | VS2017 (`24210`) | `332529C976DDC02BBEC9BA324813703B6506294F31E54326EBC5AA98CBC36461` | 0 |
| 11 | `maillfpassword.dll` | `mailLFPassword.dll` | `2020-11-04 15:59` | VS2019 (`26715/29112`) | `CB7D9FEDA7D8EBFBA93EC428D5A8A4382BF58E5A70E4B51EB1938D2691D5D4A5` | **3 (Evasive Panda / Symantec)** |
| 12 | `prsm.dll` | `pRsm.dll` | `2025-04-10 10:22` | **VS2019 16.11+VS2022 (`30034/30154/30795`)** | `DEB1E4CA88EC85F55508A06E0D4997D87679DAF53D8D4D2CB608A11A6DAAB19D` | 0 |
| 13 | `qmsdp.dll` | `qmsdp.dll` | `2025-04-07 14:19` | **VS2019 16.11+VS2022 (`30034/30154/30795`)** | `E4DFDFEE9EF1B0AC9555876A45949CA4731D2DF7C4D23330305F47F3BC419788` | 0 |
| 14 | `sebasek.dll` | `UsbMovePl.dll` | `2024-11-15 14:05` | VS2017 (`24237/24245`) | `0746D65531C221E56E17B5DAC50B6A37571BBE280A1AE0E437867544A792DD9D` | 0 |
| 15 | `wcdbcrk.dll` | `wcdbcrk.dll` | `2024-11-07 13:33` | **VS2019 16.3 (`26715/27905/28105`, `yy`)** | `A48B69BAB4C85A1AAE4D7D86109760D427EE72D1E0CEFE9182E4D3BC3D08F019` | 0 |
| 16 | `zydgzww.dll` | `zydgzww.dll` | `2022-02-28 15:56` | VS2010 (`30319/30729`) | `4A0A18FA96C6B988307C1A8632BBB6B498733C0499C06E6A5EA1F2B53925E8B9` | 0 |

---

## 四、新增主机侧活体防御指标（Host IOCs：互斥体 / 状态目录 / 白加黑原体）

- **被滥用的白加黑官方签名程序**：`AvastBrowserUpdate.exe v1.8.1697.6`（`Avast Software s.r.o.` / Gen Digital Inc. 有效 DigiCert 签名，`SHA-256: 7BDC9F96CD4C9C8F91B10A2A2507C0A964EFFEB00A8B792C5F0BD309F17035D4`），被重命名用于侧载 `goopdate.dll`。
- **活体内核互斥体 / 事件对象（Live Mutexes）**：
  - `Global\VMM1002` / `Global\VMM1002Start` / `Global\VMM1002TempFile`（`ClientUserModel.dll`）
  - `a7b72436-0f14-41da-883a-dbf3455e6971`（`kstrcs.dll`）
  - `Global\{27C84183-F92E-414a-BA27-FE0AF64E950E}`（`magoo.dll`）
  - `\BaseNamedObjects\_MMapEvent_0x%x_0x%x`（`BlackBoneModule.dll`）
- **通用插件运行状态与暂存目录**：
  - `C:\Users\Public\AppData\Local\Windows\ODBC\PStatus\`（`*.stp` / `*.nom` / `*.cfg`）
  - `C:\Users\Public\AppData\Local\Microsoft\ODBC\PStatus\`（`qmsdp.dll`）
  - `C:\Program Files\Common Files\ODBC\ODBC0\Plugin\`
  - 插件临时打包目录：`\temp\pRsm\tmp`（WASAPI 录音 `*.msr` → CAB `*.xm`）、`\temp\qmsdp\data`（QQ NT `nt_msg.db`）、`\temp\wcdbcrk\data`、`\temp\Sebasek\tmp`（`*.udk`）。
- **代码文化与混淆特征**：`magoo.dll` 含中文拼音状态日志 `%s Hey,BoDa!` / `%s Hey,JieTong!` / `%s Hey,JieSu!`；`cbmrpa.dll` 以 `+1` 凯撒移位隐藏 `USBSTOR` 注册表键名（如 `GsjfoemzObnf` = `FriendlyName`）；`kstrcs.dll` 检测 `KLhk.SYS`（卡巴斯基）与 `360fsFLT.SYS`（360）；`UDP.dll` 通信栈为 `UDT v4 + CryptoPP::RawDES + MD5 + zlib 1.2.11`。

---

## 五、公开样本校验链接（VirusTotal / Hybrid Analysis / Kaspersky OpenTIP）
- **VirusTotal 16 合 1 样本关系页（密码 `infected` 服务端已解包）**：
  https://www.virustotal.com/gui/file/18de31d53a9c59b97a2a0ef1c4548ee89d82d582f2c644746d760934178f777b/relations
- **Hybrid Analysis (CrowdStrike Falcon Sandbox)**：
  https://hybrid-analysis.com/sample/a2dd3f4547fbe3cec7b8d5800cf20cad88848480e75d7a0c6a4a6650e8f9ce5f
- **各平台披露与检出跟进记录**：见 [DISCLOSURE_STATUS.md](./DISCLOSURE_STATUS.md)（私密工单号已按防关联原则脱敏）

> 欢迎安全研究员与遭遇类似明文更新劫持的同行通过 GitHub Issue（务必严格脱敏，切勿上传个人隐私文件）共同补充同源变种与检出规则。
