/*
  Evasive Panda / StormBamboo / Daggerfly / TAG-102 — MgBot (2024-2025 Campaign) YARA Rules v2.0
  License: MIT (Open-Source Defensive Threat Hunting)
  Source: Pure offline static analysis of 17 sanitized PE DLLs (16 x86 + 1 unpacked x64, 0 victim PII)
  Repository: https://github.com/diaomaonoble/mgbot-endpoint-audit-kit
*/

rule APT_EvasivePanda_MgBot_Loader_ClientUdpHead {
    meta:
        description = "Detects MgBot DLL-sideloaded loader (goopdate.dll / ClientUdpHead.dll) unpacking DPAPI+RC5 perf.dat"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
        apt_group = "Evasive Panda / StormBamboo / Daggerfly / TAG-102"
        reference_sha256 = "D3EBE7FB46F48025955FF9D5F11B53696C8C1120229292276EB401AFBD91F5F8"
    strings:
        $exp_dll = "ClientUdpHead.dll" ascii
        $exp1 = "GetBlacklistIndex" ascii
        $exp2 = "IsBlacklistInitialized" ascii
        $exp3 = "AddToStreamString" ascii
        $ehome1 = "Microsoft\\eHome\\perf.dat" wide
        $ehome2 = "Microsoft\\eHome\\status.dat" wide
        $rc5_p = { 63 51 E1 B7 }
        $rc5_q = { B9 79 37 9E }
    condition:
        uint16(0) == 0x5A4D and (
            ($exp_dll and 2 of ($exp1, $exp2, $exp3)) or
            ($ehome1 and $ehome2 and $rc5_p and $rc5_q)
        )
}

rule APT_EvasivePanda_MgBot_Core_UDP_Controller {
    meta:
        description = "Detects MgBot unpacked UDT/UDP C2 core module (UDP.dll) with decoy ODBC/LAME exports, XOR-0x58 kazafei tag, and Vitual Machine typo"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
        reference_sha256 = "FB1156071D348AE3C58F63E5772089D8792D54D486E105CC17B77A287C6ACE2C"
    strings:
        $vm1 = "Type:Vitual Machine(VMware)" wide
        $vm2 = "Type:Vitual Machine(VBox)" wide
        $typo = "Folder PATH listing form volume" wide
        $odbc = "Public\\AppData\\Local\\Microsoft\\ODBC\\Plugin" wide
        $decoy1 = "SQLGetCursorNameExW" ascii
        $decoy2 = "lame_set_out_sample" ascii
        $rtti1 = ".?AVCManagerObject@@" ascii
        $rtti2 = ".?AVCUDTCC@@" ascii
        $xor_tag = { 33 39 22 39 3E 3D 31 58 } // "kazafei\0" XOR 0x58
    condition:
        uint16(0) == 0x5A4D and
        (2 of ($vm1, $vm2, $typo, $odbc) or
        ($decoy1 and $decoy2 and ($rtti1 or $rtti2)) or
        ($xor_tag and ($rtti1 or $rtti2)))
}

rule APT_EvasivePanda_MgBot_Core_ClientDllUdp_BrokenRC5 {
    meta:
        description = "Detects MgBot ClientDllUdp.dll containing the 152-entry RC5-32/12/16 hidden string table (Global\\SOFT / Global\\OneDrive) with 32-bit key-schedule collapse bug"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
        reference_sha256 = "46AE296D2923A1C97D6744BE4BB57F0252BA1EC9A8BDAA8688606500ED71CA05"
    strings:
        $rc5_p = { 63 51 E1 B7 }
        $rc5_q = { B9 79 37 9E }
        $zero_blk = { C9 2A EE 24 29 5C 44 BF }
        $cimg = "CImg Library" ascii
        $exp = "ClientDllUdp.dll" ascii
    condition:
        uint16(0) == 0x5A4D and $rc5_p and $rc5_q and ($zero_blk or ($exp and $cimg))
}

rule APT_EvasivePanda_MgBot_Plugin_WeChat_wcdbcrk {
    meta:
        description = "Detects MgBot 2024 WeChat WCDB decryptor plugin (wcdbcrk.dll) with ReWolf wow64ext exports and misspelled MangerPath"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
        reference_sha256 = "A48B69BAB4C85A1AAE4D7D86109760D427EE72D1E0CEFE9182E4D3BC3D08F019"
    strings:
        $dll = "wcdbcrk.dll" ascii
        $typo_exp = "MangerPath" ascii
        $junk = "sdjndkla.txt" ascii
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $w64_1 = "ReadProcessMemory64" ascii
        $w64_2 = "SetLastErrorFromX64Call" ascii
    condition:
        uint16(0) == 0x5A4D and
        ($dll or $typo_exp or $junk) and $abi1 and $abi2 and ($w64_1 or $w64_2)
}

rule APT_EvasivePanda_MgBot_Plugin_AgentPwd_Mycj {
    meta:
        description = "Detects MgBot 2024 credential stealer (agentpwd.dll) with Mycj/GetpwdAndScanlog PDB, pc_jin BoringSSL, or hardcoded ZIP password"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
        reference_sha256 = "14A76E9734AA74C11CBE18D035DCB1D584319F9C9BB3725F59A1A28BB4614CF7"
    strings:
        $pdb1 = "Mycj\\GetpwdAndScanlog" ascii nocase
        $pdb2 = "agentpwd.pdb" ascii nocase
        $pwd  = "45aaAbcee89E_54ddfE" ascii
        $bssl = "pc_jin\\Desktop\\boringssl" ascii nocase
        $rtc1 = "szLoginsJosn" ascii
        $rtc2 = "szPK11_freeSlog" ascii
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $lnk  = "LinkStart" ascii
    condition:
        uint16(0) == 0x5A4D and
        ($pwd or $pdb1 or ($pdb2 and $abi1) or ($rtc1 and $rtc2) or ($bssl and $abi1 and $abi2 and $lnk))
}

rule APT_EvasivePanda_MgBot_Embedded_FirefoxStealer_x64 {
    meta:
        description = "Detects the 17th MgBot payload: unpacked 64-bit FirefoxLoginsStealer_x64dll.dll embedded inside agentpwd.dll"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
        reference_sha256 = "B94C827C3F23BA22B1B08AE4DE79F69B7CEBD355A1924E21BAA7B0AC03C9A6B1"
    strings:
        $dll = "FirefoxLoginsStealer_x64dll.dll" ascii
        $nss = "nss3.dll" ascii
        $pk1 = "PK11_GetInternalKeySlot" ascii
        $pk2 = "PK11SDR_Decrypt" ascii
        $json = "logins.json" ascii
    condition:
        uint16(0) == 0x5A4D and ($dll or (all of ($nss, $pk1, $pk2, $json)))
}

rule APT_EvasivePanda_MgBot_Plugin_QQ_qmsdp_2025 {
    meta:
        description = "Detects MgBot April 2025 QQ NT (nt_qq) stealer plugin (qmsdp.dll) combining ModuleStart64, wow64ext, and PEAnalysisFromMemory"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
        reference_sha256 = "E4DFDFEE9EF1B0AC9555876A45949CA4731D2DF7C4D23330305F47F3BC419788"
    strings:
        $dll = "qmsdp.dll" ascii
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $rtti1 = ".?AVPEAnalysisBase@@" ascii
        $rtti2 = ".?AVPEAnalysisFromMemory@@" ascii
        $w64 = "ReadProcessMemory64" ascii
        $slash = "//*.zip" ascii
    condition:
        uint16(0) == 0x5A4D and
        $abi1 and $abi2 and ($dll or ($rtti1 and $rtti2 and ($w64 or $slash)))
}

rule APT_EvasivePanda_MgBot_Plugin_USB_sebasek {
    meta:
        description = "Detects MgBot USB/removable-media stealer plugin (sebasek.dll / UsbMovePl.dll) with aPLib and LinkStart export"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
        reference_sha256 = "0746D65531C221E56E17B5DAC50B6A37571BBE280A1AE0E437867544A792DD9D"
    strings:
        $dll = "UsbMovePl.dll" ascii
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $lnk = "LinkStart" ascii
        $ap = "aPLib v1.1.1" ascii
        $tree = ".tree.adfjoi" ascii
    condition:
        uint16(0) == 0x5A4D and
        (($dll and $abi1 and $abi2) or ($tree and $lnk) or ($ap and $abi1 and $abi2 and $lnk))
}

rule APT_EvasivePanda_MgBot_Plugin_MaGoo_and_ConfigKeys {
    meta:
        description = "Detects MgBot MaGoo audio stealer (GBK ZIP password + Hey,JieSu!) and mail/clipboard plugins using abcdefghijklmn RC4 key"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
    strings:
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $gbk_pwd = { D6 D0 B9 FA B1 B1 BE A9 71 21 77 23 65 25 } // "中国北京q!w#e%" GBK
        $jiesu = "Hey,JieSu!" ascii
        $rc4_1 = "abcdefghijklmn" ascii
        $rc4_2 = "bcdefghijklmno" ascii
        $scroll = "ScrollkLook" wide
    condition:
        uint16(0) == 0x5A4D and $abi1 and $abi2 and
        ($gbk_pwd or $jiesu or $scroll or $rc4_1 or $rc4_2)
}

rule APT_EvasivePanda_MgBot_Plugin_Generic_ABI {
    meta:
        description = "Broad hunter for MgBot plugins sharing ModuleStart/ModuleStart64 exports and known internal DLL names or custom RTTI"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-24"
        version = "2.0"
        malware_family = "MgBot"
    strings:
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $n1 = "pRsm.dll" ascii
        $n2 = "Cbmrpa.dll" ascii
        $n3 = "Kstrcs.dll" ascii
        $n4 = "MaGoo.dll" ascii
        $n5 = "jsontl.dll" ascii
        $n6 = "mailLFPassword.dll" ascii
        $n7 = "zydgzww.dll" ascii
        $r_sky = ".?AVCSkyDbSql@@" ascii
        $r_neb = ".?AVCJsonObject@neb@@" ascii
        $r_cab = ".?AVCCabinet@@" ascii
    condition:
        uint16(0) == 0x5A4D and
        $abi1 and $abi2 and (any of ($n*) or any of ($r_*))
}
