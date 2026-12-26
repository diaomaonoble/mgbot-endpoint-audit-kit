#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Reproducible release builder for Endpoint Audit & Remediation Kit.

Builds a standalone, tamper-evident offline zip package from:
  1. Plain-text source files in ./kit/
  2. Official Microsoft/PSF-signed Windows embeddable Python 3.11 (--python-dir)
  3. Official Google-signed Android platform-tools adb (--adb-dir)

Generates:
  - MANIFEST.sha256 (all runtime files, excluding itself & __pycache__)
  - 12-char aggregate anti-tamper fingerprint (XXXX-XXXX-XXXX)
  - Endpoint-Audit-Kit-v<VERSION>.zip
  - CHECKSUMS.sha256
  - RELEASE_FINGERPRINTS.json
"""

import argparse
import hashlib
import json
import shutil
import zipfile
from pathlib import Path

VERSION = "4.2"
ZIP_TOP_DIR = f"Endpoint-Audit-Kit-v{VERSION}"
ZIP_NAME = f"Endpoint-Audit-Kit-v{VERSION}.zip"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def normalize_kit_encodings(kit_dir: Path):
    """Ensure Windows-safe encodings:
      - .ps1 / .txt -> UTF-8 with BOM + CRLF (required for Windows PowerShell 5.1 & Win10 Notepad)
      - .bat        -> pure ASCII + CRLF + NO BOM (cmd.exe chokes on UTF-8 BOM)
      - .py         -> UTF-8 without BOM + LF
    """
    for p in sorted(kit_dir.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        suf = p.suffix.lower()
        if suf in (".ps1", ".txt"):
            txt = p.read_text(encoding="utf-8-sig")
            txt = txt.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
            p.write_bytes(b"\xef\xbb\xbf" + txt.encode("utf-8"))
        elif suf == ".bat":
            txt = p.read_text(encoding="utf-8-sig")
            # Enforce pure ASCII so cmd.exe codepage never mangles elevation commands
            try:
                raw_ascii = txt.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n").encode("ascii")
            except UnicodeEncodeError as e:
                raise RuntimeError(f".bat file contains non-ASCII characters ({p}): {e}")
            p.write_bytes(raw_ascii)
        elif suf == ".py":
            txt = p.read_text(encoding="utf-8-sig")
            txt = txt.replace("\r\n", "\n").replace("\r", "\n")
            p.write_bytes(txt.encode("utf-8"))


def build_release(repo_dir: Path, python_dir: Path, adb_dir: Path, out_dir: Path, stage_dir: Path):
    kit_src = repo_dir / "kit"
    if not kit_src.is_dir():
        raise FileNotFoundError(f"Source kit dir not found: {kit_src}")
    if not (python_dir / "python.exe").is_file():
        raise FileNotFoundError(f"python.exe not found in: {python_dir}")
    if not (adb_dir / "adb.exe").is_file():
        raise FileNotFoundError(f"adb.exe not found in: {adb_dir}")

    # Normalize source encodings in place first so git repo itself is Windows-ready
    normalize_kit_encodings(kit_src)

    # Prepare clean staging directory
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Copy plain-text kit sources
    shutil.copytree(kit_src, stage_dir, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

    # 2. Copy official signed Python runtime
    py_dst = stage_dir / "python"
    shutil.copytree(python_dir, py_dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

    # 3. Copy official signed Google ADB binaries
    bin_dst = stage_dir / "bin"
    bin_dst.mkdir(parents=True, exist_ok=True)
    for fn in ("adb.exe", "AdbWinApi.dll", "AdbWinUsbApi.dll"):
        src_bin = adb_dir / fn
        if not src_bin.is_file():
            raise FileNotFoundError(f"Missing ADB binary: {src_bin}")
        shutil.copy2(src_bin, bin_dst / fn)

    # 4. Generate MANIFEST.sha256 (sorted posix relative paths)
    entries = []
    for p in sorted(stage_dir.rglob("*"), key=lambda x: x.relative_to(stage_dir).as_posix().lower()):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(stage_dir).as_posix()
        if rel == "MANIFEST.sha256":
            continue
        entries.append((sha256_file(p), rel))

    manifest_text = "\n".join(f"{h}  {rel}" for h, rel in entries) + "\n"
    (stage_dir / "MANIFEST.sha256").write_bytes(manifest_text.encode("utf-8"))

    agg = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest().upper()[:12]
    short_fp = f"{agg[0:4]}-{agg[4:8]}-{agg[8:12]}"

    # 5. Create deterministic zip archive
    zip_path = out_dir / ZIP_NAME
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(stage_dir.rglob("*"), key=lambda x: x.relative_to(stage_dir).as_posix().lower()):
            if p.is_file() and "__pycache__" not in p.parts:
                arcname = f"{ZIP_TOP_DIR}/{p.relative_to(stage_dir).as_posix()}"
                zf.write(p, arcname)

    zip_sha = sha256_file(zip_path)
    zip_size = zip_path.stat().st_size

    (out_dir / "CHECKSUMS.sha256").write_text(f"{zip_sha}  {ZIP_NAME}\n", encoding="utf-8")
    meta = {
        "version": VERSION,
        "files_in_manifest": len(entries),
        "fingerprint": short_fp,
        "zip": ZIP_NAME,
        "zip_sha256": zip_sha,
        "zip_size": zip_size,
        "zip_top_dir": ZIP_TOP_DIR,
    }
    (out_dir / "RELEASE_FINGERPRINTS.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, ensure_ascii=False, indent=2))
    return meta


def main():
    ap = argparse.ArgumentParser(description="Build Endpoint Audit & Remediation Kit release zip")
    ap.add_argument("--repo-dir", type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument("--python-dir", type=Path, required=True, help="Directory containing official embeddable Python 3.11")
    ap.add_argument("--adb-dir", type=Path, required=True, help="Directory containing official adb.exe + AdbWinApi.dll + AdbWinUsbApi.dll")
    ap.add_argument("--out-dir", type=Path, default=Path(__file__).resolve().parent.parent / "dist")
    ap.add_argument("--stage-dir", type=Path, default=Path(__file__).resolve().parent.parent / ZIP_TOP_DIR)
    args = ap.parse_args()
    build_release(args.repo_dir, args.python_dir, args.adb_dir, args.out_dir, args.stage_dir)


if __name__ == "__main__":
    main()
