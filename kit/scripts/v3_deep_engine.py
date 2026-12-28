import os, sys, json, math, hmac, struct, secrets, hashlib, sqlite3, datetime, re, subprocess, zipfile, io
from pathlib import Path

sys.dont_write_bytecode = True  # 不在包内生成 __pycache__，保证按清单卸载后不留缓存目录
PACK_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK_ROOT / "ir"))

# 程序目录里不应出现清单外的文件（防止目录内被写入同名模块/DLL）
STRICT_DIRS = ("python", "ir", "scripts", "bin")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def calc_entropy(p: Path, max_bytes=262144) -> float:
    with open(p, "rb") as f:
        data = f.read(max_bytes)
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            pr = c / n
            ent -= pr * math.log2(pr)
    return round(ent, 4)


def verify_self_manifest():
    mpath = PACK_ROOT / "MANIFEST.sha256"
    if not mpath.exists():
        return {"ok": False, "error": "MANIFEST.sha256 missing!", "short_fp": "MISSING"}
    raw_text = mpath.read_text(encoding="utf-8")
    norm = raw_text.replace("\r\n", "\n")
    agg = hashlib.sha256(norm.encode("utf-8")).hexdigest().upper()[:12]
    short_fp = f"{agg[0:4]}-{agg[4:8]}-{agg[8:12]}"
    mismatches = []
    checked = 0
    for line in norm.splitlines():
        line = line.strip()
        if not line:
            continue
        expected_h, rel = line.split("  ", 1)
        fp = PACK_ROOT / Path(rel)
        if not fp.exists():
            mismatches.append(f"MISSING: {rel}")
            continue
        actual_h = sha256_file(fp)
        if actual_h != expected_h:
            mismatches.append(f"TAMPERED: {rel}")
        checked += 1
    listed = {Path(l.strip().split("  ", 1)[1]).as_posix().lower() for l in norm.splitlines() if l.strip()}
    for sd in STRICT_DIRS:
        root = PACK_ROOT / sd
        if not root.exists():
            continue
        for fp in root.rglob("*"):
            if fp.is_file() and "__pycache__" not in fp.parts:
                rel = fp.relative_to(PACK_ROOT).as_posix()
                if rel.lower() not in listed:
                    mismatches.append(f"UNEXPECTED: {rel}")
    return {"ok": len(mismatches) == 0, "checked": checked, "mismatches": mismatches, "short_fp": short_fp}


def scan_mgbot():
    """依据 ESET Research、Symantec、Kaspersky 等公开威胁情报报告披露的 Evasive Panda (MgBot) 常见落盘路径特征进行只读排查。"""
    res = {
        "mf_hits": [],
        "ehome_hits": [],
        "odbc_public_exists": False,
        "odbc_plugin_files": [],
        "odbc_no_loot_files": [],
        "odbc_windows_exists": False,
        "games_tmp_files": [],
        "status_dat_text": "",
    }
    mf_root = Path(r"C:\ProgramData\Microsoft\MF")
    if mf_root.exists():
        for p in mf_root.rglob("*"):
            if p.is_file() and not p.is_symlink():
                nm = p.name.lower()
                if nm in ("goopdate.dll", "evtengt.exe") or nm.endswith((".dll", ".exe", ".dat")):
                    sh = sha256_file(p)
                    res["mf_hits"].append({
                        "path": str(p),
                        "size": p.stat().st_size,
                        "ctime": datetime.datetime.fromtimestamp(p.stat().st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
                        "mtime": datetime.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                        "sha256": sh,
                        "known_loader_name": nm in ("goopdate.dll", "evtengt.exe"),
                    })
    ehome = Path(r"C:\ProgramData\Microsoft\eHome")
    if ehome.exists():
        for name in ("perf.dat", "status.dat", "Default.def", "DBTrans.db"):
            p = ehome / name
            if p.exists() and not p.is_symlink():
                item = {
                    "path": str(p),
                    "size": p.stat().st_size,
                    "ctime": datetime.datetime.fromtimestamp(p.stat().st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
                    "mtime": datetime.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    "sha256": sha256_file(p),
                    "entropy": calc_entropy(p),
                }
                res["ehome_hits"].append(item)
                if name == "status.dat":
                    try:
                        res["status_dat_text"] = p.read_bytes().decode("utf-16le", errors="ignore").replace("\x00", "").strip()
                    except Exception:
                        pass
    pub_odbc = Path(r"C:\Users\Public\AppData\Local\Microsoft\ODBC")
    if pub_odbc.exists():
        res["odbc_public_exists"] = True
        plg = pub_odbc / "Plugin"
        if plg.exists():
            res["odbc_plugin_files"] = [{"name": x.name, "size": x.stat().st_size} for x in plg.rglob("*") if x.is_file() and not x.is_symlink()]
        no_dir = pub_odbc / "No"
        if no_dir.exists():
            res["odbc_no_loot_files"] = [{"name": x.name, "size": x.stat().st_size} for x in no_dir.rglob("*") if x.is_file() and not x.is_symlink()]
    if Path(r"C:\Windows\ODBC").exists():
        res["odbc_windows_exists"] = True
    # v4.0: 新增 2024-2025 插件心跳/暂存目录与 Common Files\ODBC\ODBC0 排查
    pstatus_hits = []
    for pdir in (
        Path(r"C:\Users\Public\AppData\Local\Windows\ODBC\PStatus"),
        Path(r"C:\Users\Public\AppData\Local\Microsoft\ODBC\PStatus"),
        Path(r"C:\Program Files\Common Files\ODBC\ODBC0\Plugin"),
    ):
        if pdir.exists() and not pdir.is_symlink():
            for x in pdir.rglob("*"):
                if x.is_file() and not x.is_symlink():
                    pstatus_hits.append({"path": str(x), "size": x.stat().st_size})
                    if len(pstatus_hits) >= 40:
                        break
    for tmp_base in (Path(r"C:\Windows\Temp"), Path(os.environ.get("TEMP", ""))):
        if tmp_base and tmp_base.exists():
            for sub in ("pRsm", "qmsdp", "wcdbcrk", "Sebasek"):
                sd = tmp_base / sub
                if sd.exists() and not sd.is_symlink():
                    pstatus_hits.append({"path": str(sd), "size": 0})
    res["pstatus_and_staging_hits"] = pstatus_hits
    games = Path(r"C:\Users\Public\AppData\Local\Microsoft\Games")
    if games.exists():
        res["games_tmp_files"] = [{"name": x.name, "size": x.stat().st_size} for x in games.glob("tmp*.tmp") if x.is_file() and not x.is_symlink()]
    return res


def _match_yara_lite(data: bytes) -> list:
    """纯 Python 零依赖静态代码特征引擎（YARA-Lite）：不依赖文件名、路径或 SHA-256，
    即使木马改名、挪位置或重编译改几个字节导致哈希变化，只要核心代码结构仍在即可命中。
    """
    if len(data) < 512 or data[:2] != b"MZ":
        return []
    hits = []
    # Rule 1: MgBot Loader (goopdate.dll / ClientUdpHead.dll)
    exp_cnt = sum(1 for s in (b"GetBlacklistIndex", b"IsBlacklistInitialized", b"AddToStreamString") if s in data)
    ehome1 = "Microsoft\\eHome\\perf.dat".encode("utf-16le")
    ehome2 = "Microsoft\\eHome\\status.dat".encode("utf-16le")
    if (b"ClientUdpHead.dll" in data and exp_cnt >= 2) or (ehome1 in data and ehome2 in data and b"\x63\x51\xe1\xb7" in data):
        hits.append("MgBot_Loader_ClientUdpHead")

    # Rule 2: MgBot Core Modules (UDP.dll / ClientUserModel.dll / BlackBoneModule.dll / ClientDllUdp.dll)
    vm_hits = sum(
        1 for s in (
            "Type:Vitual Machine(VMware)".encode("utf-16le"),
            "Type:Vitual Machine(VBox)".encode("utf-16le"),
            "Folder PATH listing form volume".encode("utf-16le"),
            "Public\\AppData\\Local\\Microsoft\\ODBC\\Plugin".encode("utf-16le"),
        ) if s in data
    )
    has_rtti = (b".?AVCManagerObject@@" in data) or (b".?AVCUDTCC@@" in data)
    if (
        vm_hits >= 2
        or (b"SQLGetCursorNameExW" in data and b"lame_set_out_sample" in data and has_rtti)
        or (b"\x33\x39\x22\x39\x3e\x3d\x31\x58" in data and has_rtti)
        or (b"ClientUserModel.dll" in data and ("VMM1002".encode("utf-16le") in data or b"VMM1002" in data))
        or (b"BlackBoneModule.dll" in data and ("_MMapEvent_".encode("utf-16le") in data or b"_MMapEvent_" in data))
        or (b"ClientDllUdp.dll" in data and (b".?AVCUDT" in data or b"UDT" in data))
    ):
        hits.append("MgBot_Core_Module")

    # Rule 3: MgBot 2024-2025 Stealer Plugins (ModuleStart/ModuleStart64 ABI + known markers)
    has_abi = (b"ModuleStart" in data) and (b"ModuleStart64" in data)
    low = data.lower()
    if (
        b"45aaAbcee89E_54ddfE" in data
        or b"mycj\\getpwdandscanlog" in low
        or (
            has_abi
            and (
                any(
                    m in data for m in (
                        b"MangerPath",
                        b"UsbMovePl.dll",
                        b"wcdbcrk.dll",
                        b"qmsdp.dll",
                        b"pRsm.dll",
                        b"Cbmrpa.dll",
                        b"Kstrcs.dll",
                        b"MaGoo.dll",
                        b"mailLFPassword.dll",
                        b"jsontl.dll",
                        b"zydgzww.dll",
                        b".?AVPEAnalysisFromMemory@@",
                        b".?AVCSkyDbSql@@",
                        b".?AVCJsonObject@neb@@",
                    )
                )
                or (b"pc_jin\\desktop\\boringssl" in low)
                or (b"ReadProcessMemory64" in data and b"SetLastErrorFromX64Call" in data)
            )
        )
    ):
        hits.append("MgBot_2024_2025_Stealer_Plugin")
    return hits


def _should_skip_dir(dp: str, root: Path, skip_segments: set[str], skip_rel_prefixes: tuple[str, ...]) -> bool:
    """按路径段精确判断是否跳过良性目录（禁止对完整路径做子串匹配，避免 'amd' 误命中 'progr[amd]ata'）。"""
    rel_parts = Path(dp).relative_to(root).parts
    if not rel_parts:
        return False
    parts_low = [p.lower() for p in rel_parts]
    if any(seg in skip_segments for seg in parts_low):
        return True
    rel_low = "\\".join(parts_low)
    return any(rel_low == pfx or rel_low.startswith(pfx + "\\") for pfx in skip_rel_prefixes)


def scan_code_signatures_and_mutexes():
    """v4.1 防改名/防变哈希检测：
    1) 只读探测 Windows 内核活体互斥体（OpenMutexW，绝不创建/修改）；
    2) 在高危落盘目录按 PE 代码结构指纹（YARA-Lite）扫描，不依赖文件名与 SHA-256。
    """
    out = {"live_mutex_hits": [], "yara_lite_hits": [], "scanned_pe_count": 0}
    # 1) Read-only kernel mutex probe via ctypes OpenMutexW (SYNCHRONIZE = 0x00100000)
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.OpenMutexW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
        k32.OpenMutexW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        known_mutexes = [
            ("Global\\VMM1002", "MgBot ClientUserModel 主控互斥体"),
            ("Global\\VMM1002Start", "MgBot 启动同步事件"),
            ("Global\\VMM1002TempFile", "MgBot 临时文件互斥体"),
            ("lsjkl", "MgBot UDP.dll 隐藏 DES 表活体互斥体（内存抹零但内核持久可见）"),
            ("Global\\{6E887F43-0C37-43b8-92B1-A31C3A3D2ABA}", "MgBot agentpwd.dll 凭据窃取插件互斥体"),
            ("Global\\{27C84183-F92E-414a-BA27-FE0AF64E950E}", "MgBot magoo.dll 插件互斥体"),
            ("a7b72436-0f14-41da-883a-dbf3455e6971", "MgBot kstrcs.dll 插件互斥体"),
        ]
        for mname, desc in known_mutexes:
            h = k32.OpenMutexW(0x00100000, 0, mname)
            if h:
                k32.CloseHandle(h)
                out["live_mutex_hits"].append({"mutex": mname, "desc": desc})
    except Exception as e:
        out["mutex_probe_error"] = str(e)

    # 2) YARA-Lite PE code fingerprint scan across high-risk drop roots (<=10MB, depth <=5)
    skip_segments = {
        "package cache",
        "nvidia corporation",
        "intel",
        "amd",
        "huorong",
        "chocolatey",
        "docker",
        "vmware",
        "anticheatexpert",
        "riot games",
        "anaconda3",
        "miniconda3",
    }
    skip_rel_prefixes = (
        "microsoft\\windows defender",
        "microsoft\\windows",
        "microsoft\\search",
        "microsoft\\storage health",
        "microsoft\\diagnosis",
        "microsoft\\crypto",
        "microsoft\\visualstudio",
    )
    roots = [
        Path(r"C:\ProgramData"),
        Path(r"C:\Users\Public"),
        Path(r"C:\Program Files\Common Files\ODBC"),
        Path(r"C:\Windows\Temp"),
    ]
    scanned = 0
    for root in roots:
        if not root.exists():
            continue
        for dp, dnames, fnames in os.walk(root, followlinks=False):
            rel_depth = len(Path(dp).relative_to(root).parts)
            if rel_depth > 5 or _should_skip_dir(dp, root, skip_segments, skip_rel_prefixes):
                dnames[:] = []
                continue
            dnames[:] = [
                d for d in dnames
                if not _should_skip_dir(str(Path(dp) / d), root, skip_segments, skip_rel_prefixes)
            ]
            for fn in fnames:
                low = fn.lower()
                if not low.endswith((".dll", ".exe", ".bin", ".dat", ".tmp")):
                    continue
                fp = Path(dp) / fn
                if fp.is_symlink():
                    continue
                try:
                    st = fp.stat()
                    if st.st_size < 512 or st.st_size > 10_000_000:
                        continue
                    with open(fp, "rb") as f:
                        hdr = f.read(2)
                        if hdr != b"MZ":
                            continue
                        data = hdr + f.read(10_000_000)
                    scanned += 1
                    matched = _match_yara_lite(data)
                    if matched:
                        out["yara_lite_hits"].append({
                            "path": str(fp),
                            "size": st.st_size,
                            "sha256": hashlib.sha256(data).hexdigest().upper(),
                            "rules": matched,
                        })
                        if len(out["yara_lite_hits"]) >= 30:
                            break
                except Exception:
                    continue
            if len(out["yara_lite_hits"]) >= 30 or scanned >= 2500:
                break
    out["scanned_pe_count"] = scanned
    return out


def scan_behavioral_evasion():
    """v4.1 通用行为扫描（参考主流安全厂商关于 DLL 侧载与银狐/ValleyRAT 公开技术分析）：
    1) 按路径段精确过滤常见良性目录（修复 v4.0 子串匹配误跳 C:\\ProgramData 缺陷）；
    2) 高熵加密载荷下限 64KB（覆盖公开报告中常见的数十 KB 加密载荷）；
    3) 检测 >=80MB 超大填充 DLL（参考公开报告中银狐/ValleyRAT 常用的大体积绕扫描手法）；
    4) 全程跳过符号链接，防死循环与目录穿越。
    """
    out = {
        "sideload_candidate_dirs": [],
        "high_entropy_blobs": [],
        "bloated_binaries": [],
        "known_modding_tools": [],
    }
    windhawk_installed = (
        Path(r"C:\Program Files\Windhawk\windhawk.exe").is_file()
        or Path(r"C:\ProgramData\Windhawk\windhawk.ini").is_file()
    )
    windhawk_recorded = False
    skip_segments = {
        "package cache",
        "nvidia corporation",
        "intel",
        "amd",
        "huorong",
        "chocolatey",
        "docker",
        "vmware",
        "anticheatexpert",
        "sakurafrpservice",
        "riot games",
        "anaconda3",
        "miniconda3",
    }
    skip_rel_prefixes = (
        "microsoft\\windows defender",
        "microsoft\\windows",
        "microsoft\\search",
        "microsoft\\storage health",
        "microsoft\\diagnosis",
        "microsoft\\crypto",
        "microsoft\\visualstudio",
        "uu\\gameviewer",
        "netease\\gameviewer",
        "tencent\\wechat",
    )
    roots = [Path(r"C:\ProgramData"), Path(r"C:\Users\Public")]
    for root in roots:
        if not root.exists():
            continue
        for dp, dnames, fnames in os.walk(root, followlinks=False):
            rel_parts_low = [p.lower() for p in Path(dp).relative_to(root).parts]
            if windhawk_installed and root == Path(r"C:\ProgramData") and rel_parts_low and rel_parts_low[0] == "windhawk":
                if not windhawk_recorded:
                    windhawk_recorded = True
                    out["known_modding_tools"].append({
                        "tool": "Windhawk",
                        "dir": r"C:\ProgramData\Windhawk",
                        "note": "已知系统修改器（其 Mod 为本机编译侧载，已从通用行为误报中分流由用户自行决策；YARA-Lite 代码指纹扫描仍照常覆盖该目录防伪装）",
                    })
                dnames[:] = []
                continue
            rel_depth = len(rel_parts_low)
            if rel_depth > 4 or _should_skip_dir(dp, root, skip_segments, skip_rel_prefixes):
                dnames[:] = []
                continue
            dnames[:] = [
                d for d in dnames
                if not _should_skip_dir(str(Path(dp) / d), root, skip_segments, skip_rel_prefixes)
            ]
            exes = [f for f in fnames if f.lower().endswith(".exe")]
            dlls = [f for f in fnames if f.lower().endswith(".dll")]
            # 1) DLL 侧载候选目录：ProgramData / Users\Public 下同时存在 exe 与 dll（<=15 文件）
            if exes and dlls and len(fnames) <= 15 and len(out["sideload_candidate_dirs"]) < 25:
                out["sideload_candidate_dirs"].append({
                    "dir": dp,
                    "exes": exes[:5],
                    "dlls": dlls[:5],
                })
            # 2) 超高熵加密载荷（64KB ~ 30MB, Shannon 熵 >= 7.95）+ 超大填充 DLL（>= 80MB）
            for fn in fnames:
                low = fn.lower()
                fp = Path(dp) / fn
                if fp.is_symlink():
                    continue
                if low.endswith(".dll") and len(out["bloated_binaries"]) < 15:
                    try:
                        st = fp.stat()
                        if st.st_size >= 80_000_000:
                            out["bloated_binaries"].append({
                                "path": str(fp),
                                "size_mb": round(st.st_size / (1024 * 1024), 1),
                                "mtime": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                            })
                    except Exception:
                        pass
                elif low.endswith((".dat", ".bin", ".def", ".enc", ".tmp")) and len(out["high_entropy_blobs"]) < 25:
                    try:
                        st = fp.stat()
                        if 64_000 <= st.st_size <= 30_000_000:
                            ent = calc_entropy(fp)
                            if ent >= 7.95:
                                out["high_entropy_blobs"].append({
                                    "path": str(fp),
                                    "size": st.st_size,
                                    "entropy": ent,
                                    "mtime": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                                })
                    except Exception:
                        pass
            if (
                len(out["sideload_candidate_dirs"]) >= 25
                and len(out["high_entropy_blobs"]) >= 25
                and len(out["bloated_binaries"]) >= 15
            ):
                break
    return out


def scan_huorong_and_lenovo():
    """只读检索火绒隔离库中与公开威胁报告（如 ESET 披露的更新通道劫持/MgBot 及常见木马家族）相关的历史拦截记录，
    并检查联想电脑管家/联想 OEM 安全组件及存在公开漏洞 CVE-2020-14979 的 WinRing0 驱动。
    """
    out = {
        "huorong_installed": False,
        "huorong_apt_or_hijack_hits": [],
        "lenovo_oem_huorong_detected": False,
        "lenovo_winring0_paths": [],
    }
    qdb = Path(r"C:\ProgramData\Huorong\Sysdiag\QuarantineEx.db")
    if qdb.exists():
        out["huorong_installed"] = True
        try:
            conn = sqlite3.connect(f"file:{qdb}?mode=ro", uri=True)
            cur = conn.cursor()
            tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            apt_kw = re.compile(
                r"(evtengt|goopdate|ime\.gtimg\.com|YoudaoDictUpt|GenInjector|WannaMine|Banker\.gd|Emotet|Cerberus|OMacro|MgBot|ValleyRAT|Backdoor|TrojanDownloader)",
                re.I,
            )
            for tbl in ("FilesV3_60", "FilesV3"):
                if tbl not in tables:
                    continue
                for row in cur.execute(f"SELECT id, fn, sha1, vn, ts FROM [{tbl}] ORDER BY ts DESC LIMIT 120").fetchall():
                    rid, fn, sha1, vn, ts_val = row
                    ts_str = datetime.datetime.fromtimestamp(ts_val).strftime("%Y-%m-%d %H:%M:%S") if ts_val else ""
                    safe_fn = re.sub(r"wxid_[^\\]+", "wxid_<已脱敏>", str(fn or ""))
                    if apt_kw.search(safe_fn) or apt_kw.search(str(vn or "")):
                        out["huorong_apt_or_hijack_hits"].append({
                            "table": tbl, "id": rid, "ts": ts_str, "vn": str(vn or ""), "path": safe_fn, "sha1": str(sha1 or "")
                        })
            conn.close()
        except Exception as e:
            out["huorong_error"] = str(e)

    if Path(r"C:\Program Files (x86)\Lenovo\PCManager").exists() or Path(r"C:\ProgramData\Lenovo\LenovoSafe").exists():
        out["lenovo_oem_huorong_detected"] = True
    for base in (Path(r"C:\Program Files (x86)\Lenovo"), Path(r"C:\Program Files\Lenovo")):
        if base.exists():
            for p in base.rglob("WinRing0*.sys"):
                out["lenovo_winring0_paths"].append(str(p))
    return out


ADB = PACK_ROOT / "bin" / "adb.exe"
NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_ADB_ENV_EXTRA = {}
_ADB_BACKEND_USED = "default"


def adb_server_up() -> bool:
    """本机 5037 端口上是否已有 adb 后台服务。"""
    import socket
    try:
        with socket.create_connection(("127.0.0.1", 5037), timeout=0.5):
            return True
    except OSError:
        return False


def _adb_env():
    env = os.environ.copy()
    env.update(_ADB_ENV_EXTRA)
    return env


def adb_stop():
    try:
        subprocess.run([str(ADB), "kill-server"], capture_output=True, timeout=15, creationflags=NOWIN, env=_adb_env())
    except Exception:
        pass


def parse_adb_devices_output(stdout: str):
    """兼容 '(no serial number)  offline transport_id:1'，不用简单 split 切乱字段。"""
    devs = []
    state_pat = re.compile(r"^(.*?)\s+(device|offline|unauthorized|recovery|sideload|bootloader|host|no permissions[^\s]*)\b(.*)$")
    for raw_ln in (stdout or "").splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("List of devices") or ln.startswith("*"):
            continue
        m = state_pat.match(ln)
        if m:
            ser = m.group(1).strip()
            st = m.group(2).strip()
            devs.append({"serial": ser, "state": st, "raw": ln})
        else:
            parts = ln.split()
            if len(parts) >= 2:
                devs.append({"serial": parts[0], "state": parts[1], "raw": ln})
    return devs


def _rank_adb_devices(devs):
    """按可用性打分：device > unauthorized > offline/其他 > 空列表。"""
    score = 0
    for d in devs or []:
        st = d.get("state", "")
        if st == "device" and not str(d.get("serial", "")).startswith("("):
            score += 100
        elif st == "unauthorized":
            score += 20
        elif st:
            score += 5
    return score


def has_usb_phone_connected() -> bool:
    """不插手机时不拉起 adb.exe，避免无故弹出 Windows 防火墙提示窗口。"""
    ps = (
        "$d=Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {"
        "($_.Class -eq 'AndroidUsbDeviceClass') -or ("
        "($_.Class -in @('WPD','USBDevice')) -and "
        "($_.FriendlyName -match 'ADB|Android|HUAWEI|Honor|Xiaomi|Redmi|POCO|OPPO|vivo|iQOO|OnePlus|Samsung|Pixel|Google|Realme|Meizu|Motorola|Nubia|RedMagic|Nothing|Sony|ZTE|Asus|ROG|Harmony|HiSuite|MTP')"
        ")}; if($d){'YES'}else{'NO'}"
    )
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    try:
        r = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, creationflags=NOWIN)
        return "YES" in (r.stdout or "")
    except Exception:
        return True


def adb_devices(allow_fallback_winusb=True):
    """Google adb 37.x 默认 libusb 后端在部分 Win10 + OPPO/国产机 WinUSB 驱动下可能漏扫或卡 offline，
    若默认未出现任何可用 device，则自动回退 ADB_LIBUSB=0 重试传统 AdbWinApi.dll 后端，并择优保留结果。
    """
    global _ADB_ENV_EXTRA, _ADB_BACKEND_USED
    r = subprocess.run([str(ADB), "devices", "-l"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=30, creationflags=NOWIN, env=_adb_env())
    devs = parse_adb_devices_output(r.stdout)
    _ADB_BACKEND_USED = "winusb" if _ADB_ENV_EXTRA.get("ADB_LIBUSB") == "0" else "libusb"
    has_ready = any(d["state"] == "device" and not d["serial"].startswith("(") for d in devs)
    if not has_ready and allow_fallback_winusb and _ADB_ENV_EXTRA.get("ADB_LIBUSB") != "0":
        prev_extra = dict(_ADB_ENV_EXTRA)
        _ADB_ENV_EXTRA["ADB_LIBUSB"] = "0"
        os.environ["ADB_LIBUSB"] = "0"
        adb_stop()
        r2 = subprocess.run([str(ADB), "devices", "-l"], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=30, creationflags=NOWIN, env=_adb_env())
        devs2 = parse_adb_devices_output(r2.stdout)
        if _rank_adb_devices(devs2) >= _rank_adb_devices(devs) and devs2:
            _ADB_BACKEND_USED = "winusb_fallback"
            return devs2
        _ADB_ENV_EXTRA = prev_extra
        os.environ.pop("ADB_LIBUSB", None)
    return devs


def scan_android():
    res = {"adb_available": False, "usb_phone_present": False, "adb_backend": "skipped", "devices": [], "audits": [], "errors": []}
    if not ADB.exists():
        return res
    res["adb_available"] = True
    was_up = adb_server_up()
    usb_present = has_usb_phone_connected()
    res["usb_phone_present"] = usb_present
    if not usb_present and not was_up:
        return res
    try:
        res["devices"] = adb_devices(allow_fallback_winusb=(not was_up))
        res["adb_backend"] = _ADB_BACKEND_USED
        authorized = [d["serial"] for d in res["devices"] if d["state"] == "device" and not d["serial"].startswith("(")]
        if authorized:
            import android_readonly_ext as are
            import android_telemetry as at
            for ser in authorized:
                try:
                    raw = are.tool_android_ultra_audit({"serial": ser})
                    raw["summary"] = are.summarize(raw)
                    try:
                        raw["telemetry"] = at.scan(ser)
                        raw["summary"]["telemetry"] = at.summarize(raw["telemetry"])
                    except Exception as e:
                        res["errors"].append(f"{ser} 预装遥测组件检测: {type(e).__name__}: {e}")
                    res["audits"].append(raw)
                except Exception as e:
                    res["errors"].append(f"{ser}: {type(e).__name__}: {e}")
    except Exception as e:
        res["errors"].append(f"adb: {type(e).__name__}: {e}")
    finally:
        if not was_up:
            adb_stop()
    return res


def phone_scan():
    """给 2/5 号脚本用的快速只读复查：列出已授权手机及其预装遥测/DM 组件当前状态。"""
    import android_telemetry as at
    out = {"devices": [], "scans": [], "errors": [], "adb_backend": "default"}
    was_up = adb_server_up()
    try:
        out["devices"] = adb_devices(allow_fallback_winusb=(not was_up))
        out["adb_backend"] = _ADB_BACKEND_USED
    except Exception as e:
        out["errors"].append(f"adb: {type(e).__name__}: {e}")
        return out
    for d in out["devices"]:
        if d["state"] != "device" or d["serial"].startswith("("):
            continue
        try:
            out["scans"].append(at.scan(d["serial"], light=True))
        except Exception as e:
            out["errors"].append(f"{d['serial']}: {type(e).__name__}: {e}")
    return out


def _append_record(path: Path, rec: dict):
    data = []
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except Exception:
            data = []
    data.append(rec)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


# ------------------------------------------------------------------------------
# Authenticated Evidence Vault (.evpack): PBKDF2-HMAC-SHA256 + SHA256-CTR + HMAC-SHA256
# 1MB 分块大整数 XOR，格式与 EVPACK01 100% 兼容，大样本提速 ~60 倍且省内存
# ------------------------------------------------------------------------------
MAGIC = b"EVPACK01"
_XOR_CHUNK = 1024 * 1024  # 1MB


def _xor_stream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """使用 SHA256-CTR 密钥流分块高速异或，逐字节等价于早期版本。"""
    out = bytearray(len(data))
    ctr = 0
    pos = 0
    total = len(data)
    while pos < total:
        end = min(pos + _XOR_CHUNK, total)
        clen = end - pos
        ks = bytearray()
        while len(ks) < clen:
            ks.extend(hashlib.sha256(enc_key + nonce + struct.pack(">Q", ctr)).digest())
            ctr += 1
        ks_bytes = bytes(ks[:clen])
        x = int.from_bytes(data[pos:end], "little") ^ int.from_bytes(ks_bytes, "little")
        out[pos:end] = x.to_bytes(clen, "little")
        pos = end
    return bytes(out)


def _safe_extract_zip(zf: zipfile.ZipFile, dst_dir: Path) -> int:
    """防 Zip-Slip 路径穿越的安全解压。"""
    base = dst_dir.resolve()
    count = 0
    for info in zf.infolist():
        target = (base / info.filename).resolve()
        try:
            target.relative_to(base)
        except ValueError:
            raise ValueError(f"Blocked unsafe archive path: {info.filename}")
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                dst.write(src.read())
            count += 1
    return count


def encrypt_dir_to_evpack(src_dir: Path, dst_evpack: Path, password: str) -> str:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(src_dir.rglob("*")):
            if p.is_file() and not p.is_symlink():
                zf.write(p, p.relative_to(src_dir))
    pt = buf.getvalue()
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    ct = _xor_stream(pt, enc_key, nonce)
    header = MAGIC + salt + nonce
    tag = hmac.new(mac_key, header + ct, hashlib.sha256).digest()
    dst_evpack.write_bytes(header + ct + tag)
    return sha256_file(dst_evpack)


def decrypt_evpack_to_dir(src_evpack: Path, dst_dir: Path, password: str) -> int:
    blob = src_evpack.read_bytes()
    if len(blob) < 72 or blob[:8] != MAGIC:
        raise ValueError("Invalid EVPACK header")
    header, ct, tag = blob[:40], blob[40:-32], blob[-32:]
    salt, nonce = header[8:24], header[24:40]
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    exp_tag = hmac.new(mac_key, header + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, exp_tag):
        raise ValueError("Authentication failed: wrong password or tampered file")
    pt = _xor_stream(ct, enc_key, nonce)
    dst_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(pt), "r") as zf:
        return _safe_extract_zip(zf, dst_dir)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    mode = sys.argv[1]
    if mode == "verify":
        print(json.dumps(verify_self_manifest(), ensure_ascii=False))
    elif mode == "audit":
        out_json = Path(sys.argv[2])
        skip_android = ("--skip-android" in sys.argv)
        data = {
            "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "kit_version": "4.3",
            "self_integrity": verify_self_manifest(),
            "mgbot": scan_mgbot(),
            "code_intel": scan_code_signatures_and_mutexes(),
            "behavioral": scan_behavioral_evasion(),
            "huorong_lenovo": scan_huorong_and_lenovo(),
            "android": {"skipped_for_safety": True, "devices": [], "audits": []} if skip_android else scan_android(),
        }
        out_json.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        print("V3_AUDIT_OK")
    elif mode == "adb-up":
        print(json.dumps({"up": adb_server_up()}))
    elif mode == "adb-stop":
        adb_stop()
        print(json.dumps({"ok": True}))
    elif mode == "phone-scan":
        out_json = Path(sys.argv[2])
        out_json.write_text(json.dumps(phone_scan(), ensure_ascii=False, indent=2), encoding="utf-8")
        print("PHONE_SCAN_OK")
    elif mode in ("phone-clean", "phone-restore"):
        import android_telemetry as at
        rec_path, ser, pkg = Path(sys.argv[2]), sys.argv[3], sys.argv[4]
        try:
            if mode == "phone-clean":
                rec = at.clean(ser, pkg, dry_run=("--dry-run" in sys.argv))
            else:
                rec = at.restore(ser, pkg)
        except Exception as e:
            rec = {"serial": ser, "pkg": pkg, "result": "error", "advice": f"{type(e).__name__}: {e}"}
        rec["op"] = mode
        _append_record(rec_path, rec)
        print(json.dumps(rec, ensure_ascii=False))
    elif mode == "encrypt":
        src_d = Path(sys.argv[2])
        dst_f = Path(sys.argv[3])
        pwd = sys.argv[4]
        h = encrypt_dir_to_evpack(src_d, dst_f, pwd)
        print(json.dumps({"ok": True, "sha256": h, "size": dst_f.stat().st_size}))
    elif mode == "decrypt":
        src_f = Path(sys.argv[2])
        dst_d = Path(sys.argv[3])
        pwd = sys.argv[4]
        n = decrypt_evpack_to_dir(src_f, dst_d, pwd)
        print(json.dumps({"ok": True, "files_extracted": n}))
