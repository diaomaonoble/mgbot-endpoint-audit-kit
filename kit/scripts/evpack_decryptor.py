"""离线解密工具：用于将 .evpack 认证加密证据包还原为原始文件（需输入当时抄下的 16 位口令）"""
import sys, io, hmac, struct, hashlib, zipfile
from pathlib import Path

MAGIC = b"EVPACK01"
_CHUNK = 1024 * 1024


def xor_stream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    ctr = 0
    pos = 0
    total = len(data)
    while pos < total:
        end = min(pos + _CHUNK, total)
        clen = end - pos
        ks = bytearray()
        while len(ks) < clen:
            ks.extend(hashlib.sha256(enc_key + nonce + struct.pack(">Q", ctr)).digest())
            ctr += 1
        x = int.from_bytes(data[pos:end], "little") ^ int.from_bytes(bytes(ks[:clen]), "little")
        out[pos:end] = x.to_bytes(clen, "little")
        pos = end
    return bytes(out)


def safe_extract(zf: zipfile.ZipFile, out_dir: Path) -> int:
    base = out_dir.resolve()
    n = 0
    for info in zf.infolist():
        target = (base / info.filename).resolve()
        try:
            target.relative_to(base)
        except ValueError:
            raise ValueError(f"已拦截异常路径（防路径穿越）：{info.filename}")
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                dst.write(src.read())
            n += 1
    return n


def main():
    p = Path(sys.argv[1]) if len(sys.argv) > 1 else next(Path(".").glob("*.evpack"), None)
    if not p or not p.exists():
        print("未找到 .evpack 文件，请把 .evpack 拖到本脚本上或传入路径。")
        return
    pwd = input("请输入当时纸笔抄下的恢复口令（格式 XXXX-XXXX-XXXX-XXXX）: ")
    pwd = "".join(pwd.replace("\ufeff", "").split()).upper()  # 容忍空格、小写与 BOM
    blob = p.read_bytes()
    if len(blob) < 72 or blob[:8] != MAGIC:
        print("文件头无效：这不是 .evpack 证据包。")
        sys.exit(2)
    header, ct, tag = blob[:40], blob[40:-32], blob[-32:]
    dk = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), header[8:24], 200_000, dklen=64)
    if not hmac.compare_digest(tag, hmac.new(dk[32:], header + ct, hashlib.sha256).digest()):
        print("口令错误或文件已被篡改，未解密任何内容。")
        sys.exit(1)
    pt = xor_stream(ct, dk[:32], header[24:40])
    out = p.parent / (p.stem + "_已解密还原")
    out.mkdir(exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(pt), "r") as zf:
        cnt = safe_extract(zf, out)
        print(f"解密成功！共还原 {cnt} 个文件到: {out}")


if __name__ == "__main__":
    main()
