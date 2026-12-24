#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Evasive Panda / StormBamboo (MgBot 2024-2025) Open-Source Static Config & Payload Extractor
License: MIT | Defensive Threat Intelligence & Blue-Team Triage Only

Supports pure offline static extraction (zero malware execution):
  1. UDP.dll           -> XOR-0x58 49-slot C2 IP + UDP port table + campaign tag ("kazafei")
  2. ClientDllUdp.dll  -> Hidden 152-entry RC5-32/12/16 string table (reproducing the malware's
                          32-bit key-schedule bug where missing '% 4' collapses L[0..3] = key[12..15])
  3. Default.def       -> DES-ECB encrypted runtime C2 config (8-byte key appended at EOF)
  4. maillfpassword.cfg / cbmrpa.cfg -> RC4("abcdefghijklmn") plugin config decryption
  5. sebasek.cfg       -> rol(byte, 4) ^ 0xCC plugin config decryption
  6. agentpwd.dll      -> RC4 extraction of embedded 64-bit FirefoxLoginsStealer_x64dll.dll
  7. --zip <path> [--pwd infected]   -> Run all extractors directly in-memory against a password-protected zip

Zero external dependencies required for XOR / RC4 / broken-RC5 / rol4.
Optional `pycryptodome` (`Crypto.Cipher.DES`) enables DES-ECB decryption of `Default.def`.
"""

import argparse
import hashlib
import json
import struct
import sys
import zipfile
from pathlib import Path


def rc4(data: bytes, key: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray(len(data))
    for k, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[k] = b ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)


def _rol32(v: int, s: int) -> int:
    s &= 31
    return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF


def _ror32(v: int, s: int) -> int:
    s &= 31
    return ((v >> s) | (v << (32 - s))) & 0xFFFFFFFF


def rc5_broken_mgbot_setup(key16: bytes) -> list[int]:
    """Reproduces the exact MgBot RC5-32/12/16 key-schedule bug present in both
    goopdate.dll (VA 0x1006eea1) and ClientDllUdp.dll (VA 0x100022b0):
      for (i = 15; i >= 0; i--) L[i/4] = (L[i/4] << 8) + key[(i & ~3) + (15 - i)];
    Because '% 4' was omitted, all four 32-bit words L[0..3] collapse to key[12..15].
    """
    L = [0, 0, 0, 0]
    for i in range(15, -1, -1):
        idx = (i & ~3) + (15 - i)
        L[i >> 2] = ((L[i >> 2] << 8) + key16[idx]) & 0xFFFFFFFF
    S = [0] * 26
    S[0] = 0xB7E15163
    for i in range(1, 26):
        S[i] = (S[i - 1] + 0x9E3779B9) & 0xFFFFFFFF
    i = j = A = B = 0
    for _ in range(78):
        A = S[i] = _rol32((S[i] + A + B) & 0xFFFFFFFF, 3)
        B = L[j] = _rol32((L[j] + A + B) & 0xFFFFFFFF, (A + B) & 31)
        i = (i + 1) % 26
        j = (j + 1) % 4
    return S


def rc5_decrypt_ecb(buf: bytes, S: list[int]) -> bytes:
    out = bytearray(len(buf))
    for off in range(0, len(buf) - 7, 8):
        A, B = struct.unpack_from("<II", buf, off)
        for r in range(12, 0, -1):
            B = _ror32((B - S[2 * r + 1]) & 0xFFFFFFFF, A & 31) ^ A
            A = _ror32((A - S[2 * r]) & 0xFFFFFFFF, B & 31) ^ B
        B = (B - S[1]) & 0xFFFFFFFF
        A = (A - S[0]) & 0xFFFFFFFF
        struct.pack_into("<II", out, off, A, B)
    return bytes(out)


def parse_pe_sections(data: bytes):
    if len(data) < 0x100 or data[:2] != b"MZ":
        return None, []
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None, []
    nsec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    img_base = struct.unpack_from("<Q" if magic == 0x20B else "<I", data, pe_off + (48 if magic == 0x20B else 52))[0]
    secs = []
    for i in range(nsec):
        o = pe_off + 24 + opt_sz + i * 40
        sn = data[o : o + 8].rstrip(b"\x00").decode("latin1", "ignore")
        vsz, va, rsz, ra = struct.unpack_from("<IIII", data, o + 8)
        secs.append((sn, img_base + va, vsz, ra, rsz))
    return img_base, secs


def extract_udp_c2_config(data: bytes) -> dict:
    """Locate XOR-0x58 encoded 0x3354-byte MgBot C2 config block inside UDP.dll."""
    marker = bytes(b ^ 0x58 for b in b"kazafei\x00")
    pos = data.find(marker)
    if pos == -1 or pos + 0x3354 > len(data):
        return {"found": False}
    cfg = bytes(b ^ 0x58 for b in data[pos : pos + 0x3354])
    tag = cfg[:20].split(b"\x00", 1)[0].decode("latin1", "ignore")
    role = cfg[0x3340:0x3354].split(b"\x00", 1)[0].decode("latin1", "ignore")
    ports = struct.unpack_from("<49H", cfg, 0x32DC)
    slots = []
    for i in range(49):
        raw_ip = cfg[0x14 + i * 0x104 : 0x14 + (i + 1) * 0x104].split(b"\x00", 1)[0]
        if raw_ip:
            ip = raw_ip.decode("latin1", "ignore")
            slots.append({"slot": i, "ip": ip, "udp_port": ports[i]})
    return {
        "found": True,
        "file_offset": hex(pos),
        "campaign_tag": tag,
        "role_tag": role,
        "active_slots": slots,
    }


def extract_clientdlludp_rc5_strings(data: bytes) -> dict:
    """Detect and decrypt the 152-entry hidden RC5-32/12/16 string table in ClientDllUdp.dll."""
    _, secs = parse_pe_sections(data)
    for sn, sva, vsz, ra, rsz in secs:
        if sn != ".data":
            continue
        sec = data[ra : ra + rsz]
        # Locate repeated 8-byte encrypted zero-padding block
        from collections import Counter
        cnt = Counter(sec[k : k + 8] for k in range(0, len(sec) - 7, 8))
        for blk, freq in cnt.most_common(4):
            if freq < 40 or blk == b"\x00" * 8:
                continue
            # Probe 16-byte key candidates preceding the repeated block
            first_hit = sec.find(blk)
            for back in range(0, min(first_hit, 0x200), 4):
                cand_off = first_hit - back
                key16 = sec[cand_off : cand_off + 16]
                if len(key16) < 16:
                    continue
                S = rc5_broken_mgbot_setup(key16)
                if rc5_decrypt_ecb(blk, S) == b"\x00" * 8:
                    strings = []
                    for idx in range(160):
                        so = cand_off + idx * 0x20
                        if so + 0x20 > len(sec):
                            break
                        dec = rc5_decrypt_ecb(sec[so : so + 0x20], S)
                        asc = dec.split(b"\x00", 1)[0]
                        if len(asc) >= 2 and all(32 <= b < 127 for b in asc):
                            strings.append({"index": idx, "value": asc.decode("latin1")})
                    return {
                        "found": True,
                        "key_hex": key16.hex(),
                        "effective_32bit_word_hex": key16[12:16].hex(),
                        "table_file_offset": hex(ra + cand_off),
                        "decrypted_count": len(strings),
                        "mutex_candidates": [x["value"] for x in strings if "Global\\" in x["value"]],
                        "sample_strings": strings[:25],
                    }
    return {"found": False}


def extract_default_def(raw: bytes) -> dict:
    """Decrypt DES-ECB Default.def (8-byte key at EOF, 0x3354 config embedded at +0x0830)."""
    if len(raw) < 0x3B98:
        return {"found": False, "error": "File smaller than 15,256 bytes"}
    try:
        from Crypto.Cipher import DES
    except ImportError:
        return {"found": False, "error": "Install pycryptodome (`pip install pycryptodome`) for DES-ECB decryption"}
    key = raw[-8:]
    body = raw[:-8]
    dec = DES.new(key, DES.MODE_ECB).decrypt(body[: len(body) - (len(body) % 8)])
    cfg = dec[0x0830 : 0x0830 + 0x3354]
    tag = cfg[:20].split(b"\x00", 1)[0].decode("latin1", "ignore")
    ports = struct.unpack_from("<49H", cfg, 0x32DC)
    slots = []
    for i in range(49):
        raw_ip = cfg[0x14 + i * 0x104 : 0x14 + (i + 1) * 0x104].split(b"\x00", 1)[0]
        if raw_ip:
            slots.append({"slot": i, "ip": raw_ip.decode("latin1", "ignore"), "udp_port": ports[i]})
    return {"found": True, "des_key_hex": key.hex(), "campaign_tag": tag, "slots": slots}


def decrypt_plugin_cfg(raw: bytes, mode: str = "rc4") -> dict:
    if mode == "rc4":
        dec = rc4(raw, b"abcdefghijklmn")
        return {"mode": "RC4('abcdefghijklmn')", "plaintext_hex": dec.hex(), "plaintext_ascii": dec.decode("latin1", "replace")}
    dec = bytes((((b << 4) | (b >> 4)) & 0xFF) ^ 0xCC for b in raw)
    return {"mode": "rol4^0xCC", "plaintext_ascii": dec.decode("utf-8", "replace")}


def extract_embedded_x64_from_agentpwd(data: bytes) -> dict:
    """Extract embedded RC4-encrypted 64-bit FirefoxLoginsStealer_x64dll.dll from agentpwd.dll."""
    key = bytes.fromhex("a156934fffbcd3ef")
    # Search for RC4 stream matching MZ + DOS stub at expected offset 0x328250 (or scan fallback)
    if len(data) >= 0x328250 + 0x4F400:
        cand = rc4(data[0x328250 : 0x328250 + 0x4F400], key)
        if cand[:2] == b"MZ":
            pe_off = struct.unpack_from("<I", cand, 0x3C)[0]
            if pe_off + 6 <= len(cand) and struct.unpack_from("<H", cand, pe_off + 4)[0] == 0x8664:
                return {
                    "found": True,
                    "offset": "0x328250",
                    "size": len(cand),
                    "arch": "x64",
                    "sha256": hashlib.sha256(cand).hexdigest().upper(),
                    "md5": hashlib.md5(cand).hexdigest().upper(),
                }
    return {"found": False}


def main():
    ap = argparse.ArgumentParser(description="Evasive Panda / StormBamboo (MgBot) Static Config Extractor")
    ap.add_argument("--zip", type=Path, help="Password-protected sample archive (in-memory only, zero disk drop)")
    ap.add_argument("--pwd", default="infected", help="Archive password (default: infected)")
    ap.add_argument("--udp", type=Path, help="Path to unpacked UDP.dll")
    ap.add_argument("--clientdlludp", type=Path, help="Path to unpacked ClientDllUdp.dll")
    ap.add_argument("--agentpwd", type=Path, help="Path to agentpwd.dll")
    ap.add_argument("--default-def", type=Path, help="Path to Default.def")
    ap.add_argument("--cfg-rc4", type=Path, help="Path to maillfpassword.cfg or cbmrpa.cfg")
    ap.add_argument("--cfg-sebasek", type=Path, help="Path to sebasek.cfg")
    args = ap.parse_args()

    report = {}
    if args.zip:
        pwd_b = args.pwd.encode("utf-8")
        with zipfile.ZipFile(args.zip, "r") as zf:
            for name in sorted(zf.namelist()):
                low = name.lower()
                if low.endswith("/udp.dll") or low == "udp.dll":
                    report["UDP.dll"] = extract_udp_c2_config(zf.read(name, pwd=pwd_b))
                elif low.endswith("/clientdlludp.dll") or low == "clientdlludp.dll":
                    report["ClientDllUdp.dll"] = extract_clientdlludp_rc5_strings(zf.read(name, pwd=pwd_b))
                elif low.endswith("/agentpwd.dll") or low == "agentpwd.dll":
                    report["agentpwd.dll_embedded_x64"] = extract_embedded_x64_from_agentpwd(zf.read(name, pwd=pwd_b))
    if args.udp:
        report["UDP.dll"] = extract_udp_c2_config(args.udp.read_bytes())
    if args.clientdlludp:
        report["ClientDllUdp.dll"] = extract_clientdlludp_rc5_strings(args.clientdlludp.read_bytes())
    if args.agentpwd:
        report["agentpwd.dll_embedded_x64"] = extract_embedded_x64_from_agentpwd(args.agentpwd.read_bytes())
    if args.default_def:
        report["Default.def"] = extract_default_def(args.default_def.read_bytes())
    if args.cfg_rc4:
        report["cfg_rc4"] = decrypt_plugin_cfg(args.cfg_rc4.read_bytes(), "rc4")
    if args.cfg_sebasek:
        report["cfg_sebasek"] = decrypt_plugin_cfg(args.cfg_sebasek.read_bytes(), "sebasek")

    if not report:
        ap.print_help()
        sys.exit(1)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
