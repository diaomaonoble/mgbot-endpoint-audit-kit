#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
android_readonly_ext.py — 安卓/鸿蒙手机只读排查模块（Endpoint Audit Kit v3.4）
  1. android_devices          — 列出已授权 ADB 调试的手机，以及仅 MTP/充电连接的手机
  2. android_ultra_audit      — 历史 + 实时只读体检（完整性/Root、窃听面、可疑应用、后台敏感权限、流量、C2 连接、存储痕迹）
  3. android_inspect_package  — 指定包名的只读深度查看
  4. android_shell_readonly   — 严格白名单的只读 ADB 命令执行

本模块只调用 getprop / settings get / pm list / dumpsys / ls / find / cat /proc/net 等查询命令，
不含安装、卸载、删除、写设置、重启等写操作。
"""

import os
import re
import json
import socket
import subprocess

NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class _Base:
    """自带极简底座，不 import 包外同名模块，防止目录劫持。"""

    MGBOT_C2_IPS = frozenset({
        "123.139.57.103", "60.29.226.181", "61.135.185.29", "103.27.110.232",
        "140.205.220.98", "60.28.124.21", "112.80.248.27", "58.68.255.45",
        "117.121.133.33", "116.213.178.11", "103.96.128.11",
    })
    TOOLS = {}

    class ToolError(Exception):
        pass

    @staticmethod
    def S(desc):
        return {"type": "string", "description": desc}

    @staticmethod
    def I(desc, default=None):
        d = {"type": "integer", "description": desc}
        if default is not None:
            d["default"] = default
        return d

    @staticmethod
    def B(desc, default=None):
        d = {"type": "boolean", "description": desc}
        if default is not None:
            d["default"] = default
        return d

    @classmethod
    def tool(cls, name, desc, props, required=()):
        def deco(fn):
            cls.TOOLS[name] = {"fn": fn, "description": desc, "properties": props, "required": list(required)}
            return fn
        return deco

    @classmethod
    def is_c2(cls, ip):
        ip = (ip or "").strip()
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip in cls.MGBOT_C2_IPS

    @staticmethod
    def run_ps(script, timeout=20):
        exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        try:
            r = subprocess.run(
                [exe, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=timeout, creationflags=NOWIN,
            )
            out = r.stdout.strip()
            if not out:
                return []
            v = json.loads(out)
            return v if isinstance(v, list) else [v]
        except Exception:
            return []


base = _Base

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ADB = os.path.join(os.path.dirname(HERE), "bin", "adb.exe")

SPY_KW = re.compile(
    r"(spy|stalk|track|monitor|mspy|flexispy|cerberus|kidlog|mgbot|ahmyth|spynote|droidjack|"
    r"metasploit|cobalt|"
    r"anydesk|todesk|sunlogin|teamviewer|airdroid|scrcpy|rustdesk|quicksupport|remotedesktop|"
    r"keylog|recordcall|callrec|hidden|stealth|backdoor)",
    re.I,
)

# 高权限工具：可授予其它应用系统级/Root 权限，可能是机主自己装的，也可能被人利用
POWER_KW = re.compile(
    r"(frida|magisk|kernelsu|apatch|supersu|xposed|lsposed|edxposed|shizuku|dhizuku|riru|zygisk)",
    re.I,
)

# Strict allowlist for interactive read-only android_shell_readonly
READONLY_CMD_RE = re.compile(
    r"^(pm\s+list\b|dumpsys\s+[a-zA-Z0-9_.-]+|settings\s+(get|list)\s+(secure|global|system)\b|"
    r"getprop\b|getenforce$|uname\b|which\b|id$|ls\b|stat\b|sha256sum\b|head\b|tail\b|"
    r"ps\b|ip\s+(addr|route|rule)\b|cat\s+/proc/net/[a-z0-9_]+$|cat\s+/data/local/tmp/[a-zA-Z0-9_.-]+$|"
    r"find\s+(/storage/|/sdcard/|/data/local/tmp)|logcat\s+-d\b|cmd\s+package\s+query-activities\b)"
)
FORBIDDEN_META_RE = re.compile(
    r"[;&|><`$\r\n]|\b(rm|mv|cp|dd|chmod|chown|kill|pkill|reboot|install|uninstall|put|delete|erase|format|mkdir|touch|monkey|am\s+start|am\s+broadcast|input)\b",
    re.I,
)


def _adb_exe():
    if os.path.isfile(DEFAULT_ADB):
        return DEFAULT_ADB
    raise base.ToolError("内置 adb.exe 不存在：%s" % DEFAULT_ADB)


def _adb_run(args, timeout=35):
    exe = _adb_exe()
    r = subprocess.run(
        [exe] + args,
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, creationflags=NOWIN,
    )
    return r.stdout.strip(), r.stderr.strip(), r.returncode


def _adb_shell(serial, cmd, timeout=30):
    if not re.match(r"^[A-Za-z0-9._:-]{2,64}$", serial):
        raise base.ToolError("非法的设备序列号格式")
    out, err, _ = _adb_run(["-s", serial, "shell", cmd], timeout=timeout)
    return out


def _parse_hex_ip4(h):
    try:
        return socket.inet_ntoa(bytes.fromhex(h)[::-1])
    except Exception:
        return h


def _parse_hex_ip6(h):
    try:
        if len(h) != 32:
            return h
        raw = b"".join(bytes.fromhex(h[i:i + 8])[::-1] for i in range(0, 32, 8))
        if raw[:12] == b"\x00" * 10 + b"\xff\xff":
            return socket.inet_ntoa(raw[12:])
        return socket.inet_ntop(socket.AF_INET6, raw)
    except Exception:
        return h


def _parse_proc_net(text, v6=False):
    states = {"01": "ESTABLISHED", "02": "SYN_SENT", "0A": "LISTEN"}
    out = []
    for ln in text.splitlines()[1:]:
        p = ln.split()
        if len(p) < 8:
            continue
        lip_h, lp_h = p[1].split(":")
        rip_h, rp_h = p[2].split(":")
        lip = _parse_hex_ip6(lip_h) if v6 else _parse_hex_ip4(lip_h)
        rip = _parse_hex_ip6(rip_h) if v6 else _parse_hex_ip4(rip_h)
        st = states.get(p[3].upper(), p[3])
        c2 = base.is_c2(rip)
        out.append({
            "local": f"{lip}:{int(lp_h, 16)}",
            "remote": f"{rip}:{int(rp_h, 16)}",
            "remote_ip": rip,
            "state": st,
            "uid": p[7],
            "c2_hit": c2,
        })
    return out


@base.tool(
    "android_devices",
    "列出当前通过USB连接到电脑的所有安卓/鸿蒙手机：区分已开启ADB调试的在线设备与仅MTP/充电连接的手机。",
    {},
)
def t_android_devices(a):
    out, err, rc = _adb_run(["devices", "-l"], timeout=20)
    adb_devs = []
    state_pat = re.compile(r"^(.*?)\s+(device|offline|unauthorized|recovery|sideload|bootloader|host|no permissions[^\s]*)\b(.*)$")
    for ln in out.splitlines():
        s = ln.strip()
        if not s or s.startswith("List of devices") or s.startswith("*"):
            continue
        m = state_pat.match(s)
        if m:
            adb_devs.append({"serial": m.group(1).strip(), "state": m.group(2).strip(), "detail": m.group(3).strip()})
        else:
            parts = s.split()
            if len(parts) >= 2:
                adb_devs.append({"serial": parts[0], "state": parts[1], "detail": " ".join(parts[2:])})

    ps = r"""
$devs = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
    ($_.Class -eq 'AndroidUsbDeviceClass') -or (
        ($_.Class -in @('WPD','USBDevice')) -and
        ($_.FriendlyName -match 'HUAWEI|Honor|Android|ADB|MTP|Xiaomi|Redmi|POCO|OPPO|vivo|iQOO|OnePlus|Samsung|Pixel|Google|Realme|Meizu|Motorola|Nubia|RedMagic|Nothing|Sony|ZTE|Asus|ROG|Harmony|HiSuite|HDB')
    )
} | Select-Object Status, Class, FriendlyName, InstanceId
$devs | ConvertTo-Json -Depth 3 -Compress
"""
    usb_devs = base.run_ps(ps, timeout=20)
    return {
        "adb_devices": adb_devs,
        "usb_phone_pnp": usb_devs if isinstance(usb_devs, list) else [],
        "adb_stderr": err[:300],
    }


@base.tool(
    "android_ultra_audit",
    "安卓/鸿蒙手机历史+实时只读体检：系统完整性/Root/Bootloader、无障碍/通知监听/设备管理器/自定义抓包CA证书/代理VPN、隐藏无图标App、已卸载幽灵App、后台麦克风/摄像头/短信/剪贴板历史访问、UID历史上传流量异常、C2连接与存储隐蔽文件。",
    {
        "serial": base.S("目标手机 ADB 序列号（从 android_devices 获取）"),
    },
    required=("serial",),
)
def t_android_ultra(a):
    s = a["serial"]
    res = {"serial": s}

    props = (
        "ro.product.manufacturer", "ro.product.model", "ro.build.display.id",
        "ro.build.version.release", "ro.build.version.security_patch",
        "hw_sc.build.platform.version", "ro.boot.verifiedbootstate",
        "ro.boot.flash.locked", "ro.debuggable",
    )
    integ = {p: _adb_shell(s, f"getprop {p}") for p in props}
    integ["selinux"] = _adb_shell(s, "getenforce")
    integ["su_check"] = _adb_shell(s, "which su 2>/dev/null; ls -la /system/xbin/su /system/bin/su /sbin/su /data/adb 2>/dev/null")
    res["integrity"] = integ

    sec_cmds = {
        "accessibility_enabled": "settings get secure accessibility_enabled",
        "enabled_accessibility_services": "settings get secure enabled_accessibility_services",
        "enabled_notification_listeners": "settings get secure enabled_notification_listeners",
        "default_input_method": "settings get secure default_input_method",
        "enabled_input_methods": "settings get secure enabled_input_methods",
        "default_sms_app": "settings get secure sms_default_application",
        "always_on_vpn_app": "settings get secure always_on_vpn_app",
        "http_proxy": "settings get global http_proxy",
        "private_dns_mode": "settings get global private_dns_mode",
        "private_dns_specifier": "settings get global private_dns_specifier",
        "users": "pm list users",
        "user_ca_certs": "ls -la /data/misc/user/0/cacerts-added /data/misc/keychain/cacerts-added 2>/dev/null",
        "wifi_proxy_configured": "dumpsys wifi | grep -iE 'ProxySettings: STATIC|ProxySettings: PAC' | head -n 20",
    }
    sec = {k: _adb_shell(s, c) for k, c in sec_cmds.items()}
    dp = _adb_shell(s, "dumpsys device_policy", timeout=25)
    sec["device_admins"] = [
        ln.strip()[:200] for ln in dp.splitlines()
        if any(w in ln for w in ("Device Owner:", "Profile Owner", "AdminInfo{", "ComponentInfo{", "mActiveAdmins"))
    ][:40]
    res["security_surfaces"] = sec

    p3_raw = _adb_shell(s, "pm list packages -3 -f -i", timeout=35)
    p3_all, sideloaded, spy_hits, disguised, power_hits = [], [], [], [], []
    p3_set = set()
    for ln in p3_raw.splitlines():
        m = re.match(r"^package:(.+)=([^\s]+)\s+installer=(.*)$", ln.strip())
        if not m:
            continue
        apk, pkg, inst = m.group(1), m.group(2), m.group(3).strip()
        p3_set.add(pkg)
        it = {"package": pkg, "installer": inst, "apk": apk}
        p3_all.append(it)
        if inst in ("null", "", "com.android.shell", "com.android.packageinstaller", "com.google.android.packageinstaller"):
            sideloaded.append(it)
        if POWER_KW.search(pkg):
            power_hits.append(it)
        elif SPY_KW.search(pkg):
            spy_hits.append(it)
        if pkg.startswith(("com.android.", "android.", "com.huawei.", "com.google.android.system")):
            disguised.append(it)

    p3_u = {ln.split(":", 1)[1].strip() for ln in _adb_shell(s, "pm list packages -3 -u").splitlines() if ln.startswith("package:")}
    uninstalled_ghosts = sorted(p3_u - p3_set)

    launcher_raw = _adb_shell(s, "cmd package query-activities -a android.intent.action.MAIN -c android.intent.category.LAUNCHER 2>/dev/null || dumpsys package resolvers activity 2>/dev/null", timeout=30)
    launcherless = sorted(pkg for pkg in p3_set if pkg not in launcher_raw)

    us_raw = _adb_shell(s, "dumpsys usagestats | grep 'package=' | head -n 500", timeout=25)
    us_pkgs = set(re.findall(r"package=([a-zA-Z0-9_.-]+)", us_raw))
    all_inst = {ln.split(":", 1)[1].strip() for ln in _adb_shell(s, "pm list packages").splitlines() if ln.startswith("package:")}
    us_ghosts = sorted(p for p in (us_pkgs - all_inst) if "." in p)[:60]

    res["packages"] = {
        "third_party_count": len(p3_all),
        "third_party_names": sorted(f"{x['package']} [{x['installer']}]" for x in p3_all),
        "sideloaded_or_null_installer": sideloaded,
        "launcherless_hidden_icon_3p": launcherless,
        "disguised_sys_names": disguised,
        "spy_keyword_hits": spy_hits,
        "power_tool_hits": power_hits,
        "uninstalled_3p_ghosts_with_data": uninstalled_ghosts,
        "usagestats_uninstalled_ghosts": us_ghosts,
    }

    bg_alerts = []
    for op in ("RECORD_AUDIO", "CAMERA", "PROJECT_MEDIA", "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "READ_CLIPBOARD"):
        raw = _adb_shell(s, f"dumpsys appops --op {op}", timeout=20)
        cur = None
        for ln in raw.splitlines():
            m = re.match(r"^\s*Package\s+([^\s:]+):", ln)
            if m:
                cur = m.group(1)
            elif cur in p3_set and "Access:" in ln and any(t in ln for t in ("[bg", "[cch", "[fgsvc")):
                bg_alerts.append({"pkg": cur, "op": op, "detail": ln.strip()[:160]})
    res["background_3p_sensitive_appops"] = bg_alerts[:120]

    ns_raw = _adb_shell(s, "dumpsys netstats --uid 2>/dev/null | head -n 900", timeout=20)
    uid_tx = {}
    cur_u = None
    for ln in ns_raw.splitlines():
        mu = re.search(r"uid=(\d+)", ln)
        if mu:
            cur_u = mu.group(1)
        mt = re.search(r"tb=(\d+)", ln)
        if cur_u and mt:
            uid_tx[cur_u] = uid_tx.get(cur_u, 0) + int(mt.group(1))
    uid_map = {}
    for ln in _adb_shell(s, "pm list packages -U").splitlines():
        m = re.match(r"package:([^\s]+)\s+uid:(\S+)", ln.strip())
        if m:
            for u in m.group(2).split(","):
                uid_map.setdefault(u, []).append(m.group(1))
    res["top_uploaders_mb"] = [
        {"uid": u, "pkgs": uid_map.get(u, ["<unknown/uninstalled>"])[:5], "tx_mb": round(tb / (1024 * 1024), 2)}
        for u, tb in sorted(uid_tx.items(), key=lambda kv: -kv[1])[:20]
    ]

    tcp = _parse_proc_net(_adb_shell(s, "cat /proc/net/tcp 2>/dev/null"), False) + _parse_proc_net(_adb_shell(s, "cat /proc/net/tcp6 2>/dev/null"), True)
    res["network"] = {
        "total_tcp": len(tcp),
        "c2_hits": [c for c in tcp if c["c2_hit"]],
        "listening_ports": [c for c in tcp if c["state"] == "LISTEN"][:40],
        "established_ext": [c for c in tcp if c["state"] == "ESTABLISHED" and c["remote_ip"] not in ("0.0.0.0", "::", "127.0.0.1", "::1")][:40],
    }
    res["storage_and_traces"] = {
        "data_local_tmp": _adb_shell(s, "ls -la /data/local/tmp 2>/dev/null"),
        "sdcard_hidden_root": _adb_shell(s, "ls -la /storage/emulated/0/ 2>/dev/null | grep ' \\.' | head -n 45"),
        "sdcard_apks": _adb_shell(s, "find /storage/emulated/0/ -maxdepth 4 -iname '*.apk' 2>/dev/null | head -n 40", timeout=25),
        "sdcard_scripts_bins": _adb_shell(s, "find /storage/emulated/0/ -maxdepth 4 \\( -iname '*.sh' -o -iname '*.dex' -o -iname '*.so' -o -iname '*.elf' \\) 2>/dev/null | head -n 40", timeout=25),
        "selinux_avc_recent": _adb_shell(s, "logcat -d 2>/dev/null | grep -i 'avc: denied' | tail -n 15", timeout=15),
    }
    return res


@base.tool(
    "android_inspect_package",
    "实时深度钻取安卓手机上任意指定 App 包名（只读）：查看安装/更新时间、来源、APK路径与SHA256、全部敏感权限、自启动/短信/来电监听Receiver、服务与AppOps历史。",
    {
        "serial": base.S("手机 ADB 序列号"),
        "package": base.S("要深入检查的包名，如 com.example.foo"),
    },
    required=("serial", "package"),
)
def t_android_inspect_pkg(a):
    s, pkg = a["serial"], a["package"].strip()
    if not re.match(r"^[A-Za-z0-9_.-]{2,128}$", pkg):
        raise base.ToolError("非法的包名格式")
    path_raw = _adb_shell(s, f"pm path {pkg}")
    apk_path = path_raw.splitlines()[0].replace("package:", "").strip() if path_raw else ""
    apk_sha = _adb_shell(s, f"sha256sum {apk_path} 2>/dev/null") if apk_path else ""
    dump = _adb_shell(s, f"dumpsys package {pkg}", timeout=20)
    appops = _adb_shell(s, f"dumpsys appops --package {pkg}", timeout=20)
    return {
        "serial": s,
        "package": pkg,
        "apk_path": apk_path,
        "apk_sha256": apk_sha,
        "dumpsys_package": dump[:25000],
        "dumpsys_appops": appops[:15000],
    }


@base.tool(
    "android_shell_readonly",
    "受严格白名单约束的安卓只读实时排查命令：仅允许 pm list / dumpsys / settings get / getprop / ls / find / stat / sha256sum / cat /proc/net/* / ps / ip addr / logcat -d 等纯只读查询，拦截管道符、重定向与写删改命令。",
    {
        "serial": base.S("手机 ADB 序列号"),
        "command": base.S("单条只读命令（禁止分号/管道/重定向/写删改命令）"),
    },
    required=("serial", "command"),
)
def t_android_shell_ro(a):
    s = a["serial"]
    cmd = a["command"].strip()
    if FORBIDDEN_META_RE.search(cmd):
        raise base.ToolError("已拦截：命令包含禁止的元字符或非只读操作")
    if not READONLY_CMD_RE.match(cmd):
        raise base.ToolError("已拦截：命令不在纯只读白名单前缀内")
    out = _adb_shell(s, cmd, timeout=30)
    return {"serial": s, "command": cmd, "output": out[:30000]}


tool_android_ultra_audit = t_android_ultra


def summarize(res):
    """把 t_android_ultra 的原始结果压成报告一行需要的字段（只看结果，不再执行命令）。"""
    integ = res.get("integrity", {}) or {}
    sec = res.get("security_surfaces", {}) or {}
    pk = res.get("packages", {}) or {}
    net = res.get("network", {}) or {}
    su_out = (integ.get("su_check") or "").strip()
    root_suspect = bool(re.search(r"(^|/)su\b", su_out)) or integ.get("ro.debuggable", "").strip() == "1"
    boot_state = integ.get("ro.boot.verifiedbootstate", "").strip()
    ca_raw = sec.get("user_ca_certs") or ""
    ca_files = [ln for ln in ca_raw.splitlines() if re.search(r"\s[0-9a-f]{8}\.\d+\s*$", ln)]
    acc_on = (sec.get("accessibility_enabled") or "").strip() == "1"
    acc_svcs = (sec.get("enabled_accessibility_services") or "").strip()
    proxy = (sec.get("http_proxy") or "").strip()
    return {
        "brand": integ.get("ro.product.manufacturer", "").strip(),
        "model": integ.get("ro.product.model", "").strip(),
        "android": integ.get("ro.build.version.release", "").strip(),
        "security_patch": integ.get("ro.build.version.security_patch", "").strip(),
        "verified_boot": boot_state,
        "bootloader_unlocked": boot_state in ("orange", "yellow") or integ.get("ro.boot.flash.locked", "").strip() == "0",
        "root_suspect": root_suspect,
        "accessibility_on": acc_on,
        "accessibility_services": "" if acc_svcs in ("null", "") else acc_svcs,
        "user_ca_cert_count": len(ca_files),
        "http_proxy": "" if proxy in ("null", "", ":0") else proxy,
        "device_admin_lines": len(sec.get("device_admins") or []),
        "third_party_count": pk.get("third_party_count", 0),
        "spy_keyword_hits": [x.get("package") for x in (pk.get("spy_keyword_hits") or [])],
        "power_tool_hits": [x.get("package") for x in (pk.get("power_tool_hits") or [])],
        "sideloaded_count": len(pk.get("sideloaded_or_null_installer") or []),
        "hidden_icon_count": len(pk.get("launcherless_hidden_icon_3p") or []),
        "bg_sensitive_ops": len(res.get("background_3p_sensitive_appops") or []),
        "c2_hits": [c.get("remote") for c in (net.get("c2_hits") or [])],
    }
