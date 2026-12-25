# Deep Technical Report: Evasive Panda / StormBamboo (MgBot 2024–2025) — Broken 32-Bit RC5 Key Schedule, Hidden DES Tables, 17th Embedded x64 Payload, Dual-Channel UDTv4 Protocol & Shared Infrastructure Cluster

- **Date**: 2026-12-24
- **Tracked Cluster**: Evasive Panda / StormBamboo / Daggerfly / Bronze Highland / Digging Taurus / TAG-102
- **Methodology**: 100% offline static reverse engineering + air-gapped Hyper-V dynamic C2 interrogation (3 rounds, zero outbound packets) + passive public RDAP / threat-intelligence correlation (ESET, Volexity, Zscaler, Kaspersky, Virus Bulletin 2014).
- **Privacy & Ethics**: **Zero victim PII.** Every finding below is strictly tied to reproducible binary offsets, virtual addresses (VAs), cryptographic outputs, or public authoritative RDAP records.
- **Open-Source Artifacts**:
  - Static Config & Payload Extractor: [`mgbot_config_extractor.py`](./mgbot_config_extractor.py)
  - YARA Rules v2.0 (10 rules): [`mgbot_evasive_panda_2025.yar`](./mgbot_evasive_panda_2025.yar)
  - Suricata / Snort IDS Rules v2.0 (dual-channel UDTv4): [`mgbot_udt_c2.rules`](./mgbot_udt_c2.rules)
  - Sigma Host Rules v2.0: [`mgbot_evasive_panda_sigma.yml`](./mgbot_evasive_panda_sigma.yml)

---

## Executive Summary of New High-Impact Defensive Findings

1. **17th Unpacked Payload (Only x64 Module)**: Extracted RC4-encrypted `FirefoxLoginsStealer_x64dll.dll` (`SHA-256: B94C827C3F23BA22B1B08AE4DE79F69B7CEBD355A1924E21BAA7B0AC03C9A6B1`, compiled `2023-06-05`, PE32+ x64) embedded at offset `0x328250` (`0x4F400` bytes) inside 32-bit `agentpwd.dll` (RC4 key: `a156934fffbcd3ef`).
2. **Exact Source-Code Bug Causing 128-bit → 32-bit RC5 Key Collapse**: Both the stage-1 sideloaded loader `goopdate.dll` (`ClientUdpHead.dll`, VS2010, `VA 0x1006eea1`) and core module `ClientDllUdp.dll` (VS2015, `VA 0x100022b0`) share an identical RC5-32/12/16 key-schedule bug where omitting `% 4` in `key[(i & ~3) + (15 - i)]` collapses all four key words `L[0..3]` to `key[12..15]`, reducing 128-bit RC5 to **32-bit effective strength**.
3. **Hidden Encrypted String Tables & 3 New Live Kernel Mutexes**:
   - Decrypted 3 hidden DES-ECB tables (493 entries) inside `UDP.dll` (`0x100c2b38`, `0x100c1e18`, `0x100c8808`) and 1 hidden 152-entry RC5 table inside `ClientDllUdp.dll` (`0x10020a20`).
   - Uncovered **3 previously undocumented live kernel mutexes**:
     - **`lsjkl`** (created by `UDP.dll` at `VA 0x10004af1` and immediately zeroed out in user-mode memory via `memset`, yet persistently observable in the Windows Kernel Object Manager!)
     - **`Global\SOFT`** (`ClientDllUdp.dll` RC5 table `[101]`)
     - **`Global\OneDrive`** (`ClientDllUdp.dll` RC5 table `[102]`)
   - Combined with previously confirmed mutexes (`Global\VMM1002`, `Global\VMM1002Start`, `Global\VMM1002TempFile`, `Global\{6E887F43-0C37-43b8-92B1-A31C3A3D2ABA}`, `Global\{27C84183-F92E-414a-BA27-FE0AF64E950E}`, `a7b72436-0f14-41da-883a-dbf3455e6971`), defenders now have **9 high-signal kernel mutex indicators**.
4. **Sandbox-Stall Mechanism & Wire-Verified Dual-Channel UDTv4 Protocol**:
   - Disassembly of `UDP.dll` (`VA 0x10027ca0..0x10027eb0`) proves why automated sandboxes routinely miss real MgBot C2 connections: Slots `0..9` contain 10 domestic Chinese ISP/major-portal IPs (Baidu, Taobao, PeopleNet, etc.) on high UDP ports; the loop executes `Sleep((rand() % 10) * 1000)` before each slot, burning **60–180 seconds** before reaching the true Hong Kong C2 slots on **UDP/9999** (`103.96.128.11:9999` and dynamically pushed 2025 Slot 11 `38.181.175.41:9999`).
   - Air-gapped live C2 interrogation (`FakeMgBotC2` in Hyper-V) verified **two distinct 64-byte UDTv4 handshake signatures**:
     - Control channel: **`MSS=1400 (0x0578), FlightFlag/Window=8192 (0x2000)`**
     - Parallel data channel (spawned ~3ms after file-search opcode `100006`): **`MSS=1500 (0x05DC), FlightFlag/Window=8192 (0x2000)`**
   - Live interrogation also mapped **26 C2 opcodes (`100004`–`100097`)**, confirmed `UDP.dll` reuses the C2's incoming DES key for replies, and discovered a null-payload boundary bug on opcode `100082` that crashes the host service within 19ms.
5. **Single 3-Year GoDaddy + Cloudflare Operator Account Cluster & 8-Year HK C2 Pool**:
   - Authoritative RDAP correlation across Volexity's public `StormBamboo` IOCs revealed **4 attacker domains spanning 3 years (`2023-08` → `2026-08`) managed under the exact same GoDaddy registrar + identical Cloudflare nameserver pair (`lindsey.ns.cloudflare.com` + `memphis.ns.cloudflare.com`)**, with `prosperousera.com` and `dorje-shugden.com` registered on the same workday (`2025-10-16` 09:45 / 16:16 UTC+8) and renewed to the exact same second (`2026-08-29T12:52:51Z`).
   - Cross-referencing ESET (`2022`), Volexity (`2024`, `2026-12`), and this sample (`2018` Slot 10) proves continuous **8-year C2 rental inside `103.96.128.0/22` (`AS136798`, Wuzhouhulian International Co., Limited, Hong Kong)** across at least 5 IPs (`.128.11`, `.128.44`, `.130.107`, `.130.2`, `.131.150`), alongside the dynamically pushed **2025 historical C2 `38.181.175.41:9999`** (observed `2025-09`–`2025-11`; **note: IP block was subsequently acquired/reassigned by `Octopus Web Services Limited` `AS984` in Nov 2026 — historical indicator only, do not attribute post-Nov-2026 hosts without UDTv4 protocol correlation**).

---

## 1. Complete 17-Sample Pure PE DLL Inventory (Zero Victim PII)

All 16 x86 DLLs are already publicly indexed on VirusTotal (`18de31d53a9c59b97a2a0ef1c4548ee89d82d582f2c644746d760934178f777b`), Hybrid Analysis (100/100 Malicious), and Filescan.io (`6b2a38cb98a25fa4763a156e`). Sample #17 is the newly extracted x64 module from `agentpwd.dll`:

| # | Module | Arch | Compile Time (UTC+8) | Size (B) | SHA-256 | Role / Key Artifacts |
|---:|---|---|---|---:|---|---|
| 1 | `goopdate.dll` (`ClientUdpHead.dll`) | x86 | `2018-05-08` | 646,656 | `D3EBE7FB46F48025955FF9D5F11B53696C8C1120229292276EB401AFBD91F5F8` | Stage-1 sideloaded loader (Abuses signed `AvastBrowserUpdate.exe v1.8.1697.6`); broken 32-bit RC5 + DPAPI unpacker |
| 2 | `UDP.dll` | x86 | `2018-04-15` | 860,672 | `FB1156071D348AE3C58F63E5772089D8792D54D486E105CC17B77A287C6ACE2C` | Main UDTv4 C2 controller (`kazafei`, 3 hidden DES tables, `lsjkl` mutex, 26 opcodes) |
| 3 | `ClientUserModel.dll` | x86 | `2017-10-21` | 122,880 | `39F0A1B6CD16F469889B2D96BF8E72A2B7296F8B1E2A705DC7513D44A2D11F96` | Explorer injection + `BitBlt`/JPEG screen capture (`Global\VMM1002`) |
| 4 | `BlackBoneModule.dll` | x86 | **Timestomped** (`2019-02-22`, real `2025-04`, MSVC `14.29.30154`) | 391,680 | `282C4C4DC31B547F5565B4075A9B85EB1BD225A7B6D9A5A7B00F0C246C5F0B1A` | Reflective loader (`local` / `remote` / `preload`); Rich Header proves 2024-05+ VS2019 16.11 build |
| 5 | `ClientDllUdp.dll` | x86 | `2018-10-03` | 141,824 | `46AE296D2923A1C97D6744BE4BB57F0252BA1EC9A8BDAA8688606500ED71CA05` | Core helper with 152-entry broken-RC5 table (`Global\SOFT`, `Global\OneDrive`, `DAEX`) |
| 6 | `agentpwd.dll` | x86 | `2024-11-07 19:49` | 4,207,104 | `14A76E9734AA74C11CBE18D035DCB1D584319F9C9BB3725F59A1A28BB4614CF7` | Debug build (`/RTC1` leaks 501+ local var names, `C:\Users\yy\Desktop\Mycj\GetpwdAndScanlog\`, `pc_jin` BoringSSL, embeds #17) |
| 7 | `wcdbcrk.dll` | x86 | `2024-11-07 13:33` | 498,176 | `A48B69BAB4C85A1AAE4D7D86109760D427EE72D1E0CEFE9182E4D3BC3D08F019` | WeChat WCDB key extractor (built directly inside ReWolf's `wow64ext.sln`, Polish `0x0415` version info, `MangerPath`) |
| 8 | `cbmrpa.dll` | x86 | `2024-11-15 09:47` | 118,784 | `C7F3F90866B1CF23CD5AF2C99A3B1E1051D9D5057C988A6B88D124F74E03A293` | Clipboard + `USBSTOR` (+1 Caesar obfuscated) stealer; RC4 key `bcdefghijklmno` - 1 = `abcdefghijklmn` |
| 9 | `sebasek.dll` (`UsbMovePl.dll`) | x86 | `2024-11-15 14:05` | 307,200 | `0746D65531C221E56E17B5DAC50B6A37571BBE280A1AE0E437867544A792DD9D` | Removable USB/HDD/CDROM exfiltrator (`aPLib v1.1.1`, `.tree.adfjoi`, `LinkStart` export) |
| 10 | `qmsdp.dll` | x86 | `2025-04-07 14:19` | 317,440 | `E4DFDFEE9EF1B0AC9555876A45949CA4731D2DF7C4D23330305F47F3BC419788` | April 2025 QQ9 NT (`wrapper.node` `.data` SQLCipher key -> `\k.t` + `nt_msg.db`, `zlib 1.3.1`, `wow64ext`) |
| 11 | `prsm.dll` | x86 | `2025-04-10 10:22` | 171,520 | `3A5BBF12650C9822974F1096444CD92F6D93B3F9E4E44432EC85605FB49C9E01` | April 2025 WASAPI Core Audio recorder (`teams.exe` / microphone -> `.msr` -> CAB `.xm`, `zh-CN 0x0804` resource) |
| 12 | `magoo.dll` | x86 | `2021-09-16` | 851,456 | `0312C29CC1B2B4B28110CF9C2D492798EC5757C3F6D22F52B9504F45FDE9D12D` | Legacy Skype call recorder (`Hey,BoDa!/JieTong!/JieSu!`, GBK ZIP password `中国北京q!w#e%`) |
| 13 | `kstrcs.dll` | x86 | `2020-03-17` | 120,832 | `54198678B98C2094E74159D7456DD74D12AB4244E1D9376D8F4D864F6237CD79` | Exact hash match to Volexity Dec 2026 `StormBamboo` & Symantec `Daggerfly`! Checks `KLhk.SYS` & `360fsFLT.SYS` |
| 14 | `maillfpassword.dll` | x86 | `2020-11-04` | 108,544 | `CB7D9FEDA7D8EBFBD3434DFB8A67780C7644E89B4C3802F350F126E5B23AA335` | Foxmail & Outlook credential stealer; RC4 key `abcdefghijklmn` |
| 15 | `jsontl.dll` | x86 | `2020-08-27` | 429,056 | `2D5E0D57C6B98349C8CD784A985DF61DB6980F44A106E77B8AD65079434F9762` | QQ memory dump (`MiniDumpWriteDump`) + `neb::CJsonObject` |
| 16 | `zydgzww.dll` | x86 | `2022-02-28` | 102,912 | `B9862A138DC57B2769B0F39AD0BD664F341D3AD44577A28B0B24F5A2910E3A25` | LINE Desktop stealer (`*.edb` + stack-obfuscated `Line.exe`/`LineCall.exe` `ReadProcessMemory` + `RtlCompressBuffer` -> `%d.m`) |
| **17** | **`FirefoxLoginsStealer_x64dll.dll`** | **x64** | **`2023-06-05 16:33`** | **324,608** | **`B94C827C3F23BA22B1B08AE4DE79F69B7CEBD355A1924E21BAA7B0AC03C9A6B1`** | **Unpacked from `agentpwd.dll` (`0x328250`, RC4 `a156934fffbcd3ef`); x64 Firefox `nss3.dll` (`PK11SDR_Decrypt`) stealer** |

*(Note: Sideloading host `evtengt.exe` is legitimately signed `AvastBrowserUpdate.exe v1.8.1697.6`, `SHA-256: 7BDC9F96CD4C9C8F91B10A2A2507C0A964EFFEB00A8B792C5F0BD309F17035D4`, signed `2024-03-21` by `Avast Software s.r.o.` / Gen Digital Inc.)*

---

## 2. Cryptographic Implementation Weaknesses (Enables Automated Extraction)

### 2.1 Shared Broken RC5-32/12/16 Key Schedule (`goopdate.dll` & `ClientDllUdp.dll`)
Both `goopdate.dll` (`VA 0x1006eea1`, VS2010) and `ClientDllUdp.dll` (`VA 0x100022b0`, VS2015) implement the identical faulty loop when loading the 16-byte RC5 key into four 32-bit words `L[0..3]`:

```c
// Faulty MgBot implementation (missing '% 4' collapses all 4 words to key[12..15]):
for (int i = 15; i >= 0; i--) {
    L[i >> 2] = (L[i >> 2] << 8) + key[(i & ~3) + (15 - i)];
}
```

For every iteration `i = 15..0`, `(i & ~3) + (15 - i)` evaluates exclusively to `12..15`, collapsing 128-bit RC5 into a **32-bit effective key**. Reproducing this bug decrypts the entire 152-entry hidden string table in `ClientDllUdp.dll` (`0x10020a20`), revealing `Global\SOFT`, `Global\OneDrive`, `DAEX`, and target injection hosts (`EXPLORER.EXE`, `WmiPrvse.exe`, `logonui.exe`, `svchost.exe`).

### 2.2 Static & Runtime Config Decryption Summary
- **`UDP.dll` built-in config (`0x3354` bytes)**: `XOR 0x58`; `+0x00` campaign tag (`kazafei`), `+0x14` 49 × 260-byte IP slots, `+0x32dc` `uint16_t ports[49]`.
- **`Default.def` (`15,256` bytes)**: `DES-ECB` with 8-byte key appended to EOF (`raw[-8:]`); decrypted `+0x0830` contains the live `0x3354` config block (exposing dynamically pushed 2025 Slot 11 `38.181.175.41:9999`).
- **`UDP.dll` hidden string tables (493 entries)**: Three `DES-ECB` tables (`T0` 162×`0x90` key `5e97cc428ecd0000`, `T1` 50×`0x38` key `82c5d3592b380000`, `T2` 281×`0x38` key `5b5fcb8de5f50000`), preserving legacy 2012 strings documented in Virus Bulletin's 2014 *Needle in a haystack* (`kazafei`, `192.168.1.98`, `MagicMutex`, `Global\Lame`, `DBEngin.EXE`).
- **Plugin configs**: `maillfpassword.cfg` & `cbmrpa.cfg` use `RC4("abcdefghijklmn")` (`cbmrpa.dll` stores `"bcdefghijklmno"` and subtracts 1 at runtime); `sebasek.cfg` uses `rol(byte, 4) ^ 0xCC`.

---

## 3. Infrastructure & Operator Account Correlation (Public RDAP)

### 3.1 Single 3-Year GoDaddy + Cloudflare Account Cluster (`lindsey` + `memphis`)
Authoritative RDAP lookup across Volexity's public `StormBamboo` domain list identifies **4 domains managed over 3 years under the identical GoDaddy registrar and identical Cloudflare nameserver pair**:

| Domain | Registration (UTC+8) | Registrar | Cloudflare NS Pair | Operational Pattern |
|---|---|---|---|---|
| `my-privostore.xyz` | `2023-08-17 06:49:03` (Thu) | GoDaddy.com, LLC | `lindsey` + `memphis` `.ns.cloudflare.com` | Initial 2023 cluster use |
| `chromehearts.live` | `2024-03-19 17:50:18` (Tue) | GoDaddy.com, LLC | `lindsey` + `memphis` `.ns.cloudflare.com` | End-of-workday registration |
| `prosperousera.com` | `2025-10-16 09:45:29` (Thu) | GoDaddy.com, LLC | `lindsey` + `memphis` `.ns.cloudflare.com` | Same-day batch + renewed `2026-08-29T12:52:51Z` |
| `dorje-shugden.com` | `2025-10-16 16:16:13` (Thu) | GoDaddy.com, LLC | `lindsey` + `memphis` `.ns.cloudflare.com` | Same-day batch + identical-second renewal `2026-08-29T12:52:51Z` |

### 3.2 Persistent Hong Kong C2 Hosting Pool (2018–2026)
- **`AS136798` (`WUZHOUHULIAN INTERNATIONAL CO., LIMITED`, `103.96.128.0/22`, Hong Kong)**: Repeatedly observed across 8 years — `103.96.128.11:9999` (this sample, 2018), `103.96.128.44` (ESET 2022), `103.96.130.107` (Volexity 2024), `103.96.130.2` & `103.96.131.150` (Volexity 2026-12). *(Note: Public RDAP does not support conflating this Hong Kong registered entity with similarly named mainland companies; no unproven attribution is made.)*
- **`38.181.175.41:9999` [Historical / Reassigned]** (Dynamically pushed `2025-09-03` in `Default.def`; independently flagged on AlienVault OTX `2025-10-21`–`2025-11-20`): **Operator Clarification (2026-12-24)** — `Octopus Web Services Limited` (`AS984`, current holder of the prefix) confirmed that they acquired this IP block in **November 2026** and that the current ECS instance was newly created on **2026-12-08**. Consequently, `38.181.175.41` must be treated strictly as a **2025 historical C2 indicator (prior allocation)** and must **not** be attributed to OWS or its post-Nov-2026 tenants unless live MgBot UDTv4 traffic is independently observed.

---

## 4. Reproducible Verification

Run the included open-source extractor directly against any password-protected MgBot sample archive (in-memory only, zero disk extraction):

```bash
python threat-intel/mgbot_config_extractor.py --zip MgBot_17_Clean_Samples_pwd_infected.zip --pwd infected
```
