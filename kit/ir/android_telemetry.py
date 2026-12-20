#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
android_telemetry.py — 预装运营商 / 厂商遥测与终端管理(DM)组件检测，以及「用户逐项同意后」的可恢复处理（Endpoint Audit Kit v3.4）

组件清单参考公开的 Android 终端管理(DM)规范文档与开源社区实测资料（如 Universal Android Debloater 等公开项目），
仅用于帮助机主知情查看本机预装组件状态并按需管理，不构成对任何厂商或运营商的主观定性。

检测（scan）只用 getprop / pm list / dumpsys / cmd appops get / pidof 等查询命令，不改手机任何状态。

处理（clean / restore）是整个工具包里唯一会改动手机状态的代码，限制如下：
  * 只接受下方 CATALOG 里写死、且 action 不为 "none" 的包名；运行时发现是系统核心 UID(1000) 的组件一律不处理；
  * 只执行固定模板命令，且只作用于主用户(user 0)：
        停用：pm disable-user --user 0 <包>          恢复：pm enable --user 0 <包>
        移除：pm uninstall -k --user 0 <包>           恢复：cmd package install-existing --user 0 <包>
    （-k 表示保留数据；系统分区里的 APK 本体不会被删，恢复出厂设置后也会自动回来）
  * 不 root、不删文件、不改系统设置、不安装任何东西。
"""

import re
import datetime

import android_readonly_ext as are

SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{2,64}$")
PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")

NOTE_TELECOM = ("电信卡注意：有用户反馈移除电信自注册组件约 3 天后手机无法识别 SIM 卡，恢复该组件后正常。"
                "用电信卡的建议先选 N；若已处理且出现无信号/不识卡，运行 5 号脚本一键恢复即可。")
NOTE_PROTECTED = ("vivo 对该组件做了系统级保护，普通 USB 调试停用/移除通常会被拒绝。替代办法："
                  "① 在路由器或手机「私人 DNS」里屏蔽 fxltsbl.com、zzhc.vnet.cn、dm.wo.com.cn 这几个上报域名；"
                  "② 退出 vivo 账号后借助 Dhizuku 一类工具处理（有门槛，拿不准就不要做）。")
NOTE_SYSUID = "系统核心组件（系统 UID），强行移除可能导致手机异常，本工具不提供移除，只建议用 DNS 屏蔽其上报域名。"
NOTE_VENDOR = "厂商自带的统计/日志上报组件，停用后一般不影响通话、上网和日常使用。"


def _e(pkg, vendor, cat, what, action="disable", note="", protected=False):
    return {"pkg": pkg, "vendor": vendor, "cat": cat, "what": what, "action": action,
            "note": note, "protected": protected}


# cat: carrier = 运营商自注册/终端管理(DM)；vendor = 手机厂商/芯片厂商遥测
CATALOG = [
    # ---- 运营商：跨厂商 ----
    _e("com.mobiletools.systemhelper", "跨厂商(联通)", "carrier",
       "联通「终端自注册」组件：开机或换卡后向联通上报机型、IMEI、SIM 卡信息等。"),
    # ---- vivo / iQOO ----
    _e("com.vivo.devicereg", "vivo/iQOO", "carrier",
       "移动终端管理(DM) + 电信自注册：向运营商上报 IMEI、IMSI、机型、系统版本等，内含第三方 DM SDK。",
       note=NOTE_PROTECTED + " " + NOTE_TELECOM, protected=True),
    # ---- 华为 / 荣耀 ----
    _e("com.huawei.regservice", "华为", "carrier", "移动终端管理(DM)：向中国移动上报设备与卡信息。"),
    _e("com.huawei.android.UEInfoCheck", "华为", "carrier", "电信/联通数据自注册：联网后上报设备与卡信息。", note=NOTE_TELECOM),
    _e("com.huawei.android.AutoRegSms", "华为", "carrier", "电信短信自注册：开机/换卡时自动发短信到 10659401 上报设备信息。", note=NOTE_TELECOM),
    _e("com.hihonor.regservice", "荣耀", "carrier", "移动终端管理(DM)：向中国移动上报设备与卡信息。"),
    _e("com.hihonor.android.UEInfoCheck", "荣耀", "carrier", "电信/联通数据自注册：联网后上报设备与卡信息。", note=NOTE_TELECOM),
    _e("com.hihonor.android.AutoRegSms", "荣耀", "carrier", "电信短信自注册：开机/换卡时自动发短信上报设备信息。", note=NOTE_TELECOM),
    # ---- OPPO / 一加 / realme ----
    _e("com.oppo.ctautoregist", "OPPO/一加", "carrier", "电信自注册：向中国电信上报设备与卡信息。", note=NOTE_TELECOM),
    _e("com.coloros.regservice", "OPPO/一加", "carrier", "移动终端管理(DM)：向中国移动上报设备与卡信息。"),
    # ---- 小米 / 红米 ----
    _e("com.xiaomi.registration", "小米/红米", "carrier", "电信自注册：向中国电信上报设备与卡信息。", note=NOTE_TELECOM),
    _e("com.miui.dmregservice", "小米/红米", "carrier", "移动终端管理(DM)：向中国移动上报设备与卡信息。"),
    # ---- 其它品牌 ----
    _e("com.meizu.regservice", "魅族", "carrier", "运营商自注册/终端管理：上报设备与卡信息。"),
    _e("com.motorola.regservice", "摩托罗拉", "carrier", "运营商自注册/终端管理：上报设备与卡信息。"),
    _e("cn.nubia.register", "努比亚/红魔", "carrier", "运营商自注册：上报设备与卡信息。"),

    # ---- 厂商 / 芯片遥测 ----
    _e("com.bbk.iqoo.logsystem", "vivo/iQOO", "vendor", "系统日志与应用使用时长上报。", note=NOTE_VENDOR),
    _e("com.vivo.networkimprove", "vivo/iQOO", "vendor", "网络优化采样：采集基站信息和前台应用。", note=NOTE_VENDOR),
    _e("com.vivo.nps", "vivo/iQOO", "vendor", "用户体验调查/满意度上报。", note=NOTE_VENDOR),
    _e("com.vivo.epm", "vivo/iQOO", "vendor", "异常与性能数据上报。", note=NOTE_VENDOR),
    _e("com.vivo.magazine", "vivo/iQOO", "vendor", "锁屏画报：推送内容并统计曝光。", note=NOTE_VENDOR),
    _e("com.vivo.aiengine", "vivo/iQOO", "vendor", "AI 引擎（系统 UID）。", action="none", note=NOTE_SYSUID),
    _e("com.vivo.abe", "vivo/iQOO", "vendor", "行为引擎（系统 UID）。", action="none", note=NOTE_SYSUID),
    _e("com.vivo.vms", "vivo/iQOO", "vendor", "设备标识/VCode 服务（系统 UID）。", action="none", note=NOTE_SYSUID),
    _e("com.oplus.olc", "OPPO/一加", "vendor", "系统日志收集与上报。", note=NOTE_VENDOR),
    _e("com.miui.analytics", "小米/红米", "vendor", "统计分析服务。", note=NOTE_VENDOR),
    _e("com.xiaomi.security.onetrack", "小米/红米", "vendor", "OneTrack 埋点统计上报。", note=NOTE_VENDOR),
    _e("com.miui.misightservice", "小米/红米", "vendor", "MiSight 故障与使用数据上报。", note=NOTE_VENDOR),
    _e("com.huawei.hiview", "华为", "vendor", "日志诊断与上报（停用可能影响「智能诊断」功能）。", note=NOTE_VENDOR),
    _e("com.huawei.hiviewtunnel", "华为", "vendor", "日志上报通道。", note=NOTE_VENDOR),
    _e("com.huawei.android.chr", "华为", "vendor", "网络故障上报(CHR)：记录基站、网络质量等。", note=NOTE_VENDOR),
    _e("com.huawei.hwdetectrepair", "华为", "vendor", "检测修复与诊断上报（停用可能影响「智能诊断」功能）。", note=NOTE_VENDOR),
    _e("com.qti.qcc", "高通芯片", "vendor", "高通 QCC 芯片遥测。", note=NOTE_VENDOR),
    _e("com.qualcomm.qti.devicestatisticsservice", "高通芯片", "vendor", "高通设备统计。", note=NOTE_VENDOR),
    _e("com.qualcomm.qti.qdma", "高通芯片", "vendor", "高通 QDMA 远程诊断/设备管理。", note=NOTE_VENDOR),
]
BY_PKG = {e["pkg"]: e for e in CATALOG}

HEUR = re.compile(r"regservice|autoreg|devicereg|systemhelper|dmyk|ueinfo|cmccdm|selfreg|zzhc|richinfo|"
                  r"ctautoreg|dmclient|\.dm$|registration", re.I)
KEYPERM = ("ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "QUERY_ALL_PACKAGES", "PACKAGE_USAGE_STATS",
           "READ_PRIVILEGED_PHONE_STATE", "READ_PHONE_STATE", "SEND_SMS", "READ_SMS", "READ_LOGS",
           "INSTALL_SELF_UPDATES", "WRITE_SECURE_SETTINGS")
STATE_CN = {"enabled": "启用中", "disabled": "已停用", "removed": "已从主空间移除", "absent": "未安装"}


def _sh(serial, cmd, t=40):
    return are._adb_shell(serial, cmd, timeout=t).replace("\r", "")


def _pkgset(serial, flags):
    out = _sh(serial, "pm list packages " + flags, 40)
    return {ln[8:].strip().split()[0] for ln in out.splitlines() if ln.startswith("package:") and ln[8:].strip()}


def pkg_state(serial, pkg):
    """返回主用户(user 0)下的状态：enabled / disabled / removed / absent（只读）。"""
    def has(flags):
        return pkg in _pkgset(serial, "--user 0 %s %s" % (flags, pkg))
    if not has("-u"):
        return "absent"
    if not has(""):
        return "removed"
    return "disabled" if has("-d") else "enabled"


def _detail(serial, pkg, alarms, jobs, light):
    d = _sh(serial, "dumpsys package " + pkg, 40)
    i = d.find("Package [" + pkg + "]")
    blk = d[i:] if i >= 0 else ""
    if blk:
        nxt = blk.find("\n  Package [", 5)
        blk = blk[:nxt] if nxt > 0 else blk

    def g(k):
        m = re.search(r"\b" + k + r"=([^\s]+)", blk)
        return m.group(1) if m else ""
    uid = g("userId") or g("appId")
    shared = (re.search(r"sharedUser=SharedUserSetting\{\w+ ([^/}\s]+)", blk) or [None, ""])[1]
    granted = {m.group(1).split(".")[-1] for m in re.finditer(r"([\w.]+): granted=true", blk)}
    info = {
        "version": g("versionName"),
        "uid": uid,
        "shared_user": shared,
        "system_uid": uid == "1000" or shared == "android.uid.system",
        "granted_key_perms": [k for k in KEYPERM if k in granted],
        "granted_total": len(granted),
        "running_pid": _sh(serial, "pidof " + pkg, 15).strip(),
    }
    if not light:
        info["alarm_lines"] = sum(1 for ln in alarms if pkg in ln)
        info["job_lines"] = sum(1 for ln in jobs if pkg in ln)
        ops = _sh(serial, "cmd appops get " + pkg, 20)
        info["appops_recent"] = [ln.strip()[:160] for ln in ops.splitlines() if "time=" in ln or " ago" in ln][:12]
    return info


def scan(serial, light=False):
    """只读：检测一台手机上的运营商/厂商遥测组件。light=True 时跳过闹钟/任务/权限使用记录（供 2 号脚本快速复查）。"""
    if not SERIAL_RE.match(serial or ""):
        raise ValueError("非法的设备序列号格式")
    props = {k: _sh(serial, "getprop " + k, 15).strip() for k in (
        "ro.product.brand", "ro.product.manufacturer", "ro.product.model", "ro.build.version.release",
        "gsm.sim.operator.alpha", "gsm.sim.operator.numeric", "gsm.operator.alpha",
        "ro.vivo.dm.config", "ro.config.hw_optb")}
    alarms, jobs = [], []
    if not light:
        alarms = _sh(serial, "dumpsys alarm", 60).splitlines()
        jobs = _sh(serial, "dumpsys jobscheduler", 60).splitlines()

    all_u = _pkgset(serial, "--user 0 -u")
    inst = _pkgset(serial, "--user 0")
    disabled = _pkgset(serial, "--user 0 -d")
    users = sorted({int(x) for x in re.findall(r"UserInfo\{(\d+):", _sh(serial, "pm list users", 15))} - {0})
    other_inst = {u: _pkgset(serial, "--user %d" % u) for u in users[:4]}

    items = []
    for e in CATALOG:
        p = e["pkg"]
        if p not in all_u:
            continue
        state = "removed" if p not in inst else ("disabled" if p in disabled else "enabled")
        it = dict(e)
        it.update({"state": state, "state_cn": STATE_CN[state],
                   "other_users": [u for u, s in other_inst.items() if p in s]})
        if state != "removed":
            it.update(_detail(serial, p, alarms, jobs, light))
        else:
            it.update({"system_uid": False, "running_pid": ""})
        it["offer"] = (state == "enabled" and e["action"] != "none" and not it.get("system_uid"))
        if state == "enabled" and e["action"] != "none" and it.get("system_uid"):
            it["note"] = NOTE_SYSUID
        items.append(it)

    heur = sorted(p for p in all_u if HEUR.search(p) and p not in BY_PKG)
    sim = " / ".join(x for x in ((props.get("gsm.sim.operator.alpha") or "").strip(", "),
                                 (props.get("gsm.sim.operator.numeric") or "").strip(", ")) if x)
    return {"serial": serial, "props": props, "sim": sim,
            "telecom_sim": bool(re.search(r"4600[35]|46011|46012|电信|CTCC|China Telecom", sim, re.I)),
            "other_users": users, "items": items, "heuristic_other": heur}


def summarize(tel):
    items = (tel or {}).get("items") or []
    return {
        "sim": (tel or {}).get("sim", ""),
        "telecom_sim": bool((tel or {}).get("telecom_sim")),
        "active": [i["pkg"] for i in items if i["state"] == "enabled"],
        "active_carrier": [i["pkg"] for i in items if i["state"] == "enabled" and i["cat"] == "carrier"],
        "running": [i["pkg"] for i in items if i.get("running_pid")],
        "already_off": [i["pkg"] for i in items if i["state"] in ("disabled", "removed")],
        "offerable": [i["pkg"] for i in items if i.get("offer")],
        "heuristic_other": (tel or {}).get("heuristic_other") or [],
    }


def _check(serial, pkg, for_restore=False):
    if not SERIAL_RE.match(serial or ""):
        raise ValueError("非法的设备序列号格式")
    if not PKG_RE.match(pkg or "") or pkg not in BY_PKG:
        raise ValueError("包名不在本工具允许处理的清单内：%s" % pkg)
    if not for_restore and BY_PKG[pkg]["action"] == "none":
        raise ValueError("该组件属于系统核心组件，本工具不提供移除：%s" % pkg)
    return BY_PKG[pkg]


def _now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def clean(serial, pkg, dry_run=False):
    e = _check(serial, pkg)
    rec = {"time": _now(), "serial": serial, "pkg": pkg, "vendor": e["vendor"], "what": e["what"],
           "dry_run": bool(dry_run), "steps": [], "result": "", "method": "", "advice": ""}
    rec["model"] = _sh(serial, "getprop ro.product.model", 15).strip()
    before = pkg_state(serial, pkg)
    rec["before"] = before
    if before != "enabled":
        rec.update(result="skipped", after=before, advice="当前状态为「%s」，无需处理。" % STATE_CN[before])
        return rec
    d = _sh(serial, "dumpsys package " + pkg, 40)
    if re.search(r"\buserId=1000\b|sharedUser=SharedUserSetting\{\w+ android\.uid\.system", d):
        rec.update(result="refused", after=before, advice=NOTE_SYSUID)
        return rec
    plan = ["pm disable-user --user 0 " + pkg, "pm uninstall -k --user 0 " + pkg]
    if dry_run:
        rec.update(result="dry-run", after=before, planned=plan,
                   advice="演练模式：未执行。正式执行时先尝试停用，停用被拒再尝试从主空间移除（保留数据、可恢复）。")
        return rec
    out = _sh(serial, plan[0], 30)
    rec["steps"].append({"cmd": plan[0], "out": out[:400]})
    after = pkg_state(serial, pkg)
    if after == "disabled":
        rec.update(result="ok", method="disable-user", after=after)
        return rec
    out2 = _sh(serial, plan[1], 40)
    rec["steps"].append({"cmd": plan[1], "out": out2[:400]})
    after = pkg_state(serial, pkg)
    rec["after"] = after
    if after == "removed":
        rec.update(result="ok", method="uninstall-k-user0")
        return rec
    rec["result"] = "failed"
    blob = out + "\n" + out2
    if e.get("protected") or re.search(r"USER_RESTRICTED|SecurityException|not allowed|Permission Denial", blob, re.I):
        rec["protected"] = True
        rec["advice"] = NOTE_PROTECTED if e.get("protected") else "手机系统拒绝了停用/移除（受系统保护），可改用路由器或私人 DNS 屏蔽其上报域名。"
    else:
        rec["advice"] = "停用和移除都没有成功，手机状态未改变。"
    return rec


def restore(serial, pkg):
    _check(serial, pkg, for_restore=True)
    rec = {"time": _now(), "serial": serial, "pkg": pkg, "steps": [], "result": ""}
    before = pkg_state(serial, pkg)
    rec["before"] = before
    if before == "enabled":
        rec.update(result="skipped", after=before)
        return rec
    if before == "absent":
        rec.update(result="failed", after=before, advice="手机上没有这个组件，无法恢复。")
        return rec
    cmds = (["cmd package install-existing --user 0 " + pkg, "pm install-existing --user 0 " + pkg]
            if before == "removed" else [])
    for c in cmds:
        rec["steps"].append({"cmd": c, "out": _sh(serial, c, 40)[:400]})
        if pkg_state(serial, pkg) != "removed":
            break
    if pkg_state(serial, pkg) == "disabled":
        c = "pm enable --user 0 " + pkg
        rec["steps"].append({"cmd": c, "out": _sh(serial, c, 30)[:400]})
    after = pkg_state(serial, pkg)
    rec["after"] = after
    rec["result"] = "ok" if after == "enabled" else "failed"
    if rec["result"] == "failed":
        rec["advice"] = "自动恢复未成功：可在手机「设置-应用-显示系统程序」里找到它点「启用」，或恢复出厂设置。"
    return rec
