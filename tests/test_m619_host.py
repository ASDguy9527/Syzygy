#!/usr/bin/env python3
"""Host verification tests for Syzygy M6.19-OPEN (SOBS v1.0)."""
import gzip
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB_GZ_H = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else (ROOT / "build/u-boot-src/board/zte/zx279132_g7615/g7615_web_gz.h")
UIMG = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else (ROOT / "out/m619-universal-open-lan113-uimg.bin")
SIM_C = pathlib.Path(sys.argv[3]) if len(sys.argv) > 3 else (ROOT / "tests/test_m618_cfg_pool.c")


def test_gzip_web():
    txt = WEB_GZ_H.read_text(encoding="utf-8")
    gz_len = int(re.search(r"SYZYGY_WEB_GZ_LEN\s+(\d+)U", txt).group(1))
    hex_bytes = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", txt)]
    assert len(hex_bytes) == gz_len, f"gz_len mismatch: {len(hex_bytes)} != {gz_len}"
    raw = gzip.decompress(bytes(hex_bytes))
    raw_len = len(raw)
    html = raw.decode("utf-8")
    assert "Syzygy Open Boot" in html
    assert "UBOOT-UIMAGE" in html
    assert "clear-fail" not in html
    assert "ptPre('zwrt-full')" in html
    assert "ptPre('openwrt-single-ubi')" in html
    print(f"[PASS] Host Test 1: g7615_web_gz.h valid gzip ({gz_len} B -> {raw_len} B UTF-8 HTML)")


def test_uimage_7point():
    data = UIMG.read_bytes()
    assert len(data) == 262144
    magic, hcrc, ts, dsize, load, ep, dcrc, os_t, arch, itype, comp = struct.unpack(">IIIIIIIBBBB", data[:32])
    name = data[32:64].split(b"\x00", 1)[0].decode("ascii")
    assert magic == 0x27051956, f"bad magic 0x{magic:x}"
    assert arch == 22, f"bad arch {arch}"
    assert itype in (1, 2, 5), f"bad type {itype}"
    assert comp == 0
    assert dsize > 0 and 64 + dsize <= 262144
    hdr = bytearray(data[:64])
    hdr[4:8] = b"\x00\x00\x00\x00"
    assert (zlib.crc32(hdr) & 0xFFFFFFFF) == hcrc, "header CRC32 mismatch"
    assert (zlib.crc32(data[64 : 64 + dsize]) & 0xFFFFFFFF) == dcrc, "data CRC32 mismatch"
    assert name == "G7615-M6.19-OPEN", f"unexpected name {name}"
    rec_matches = [m.start() for m in re.finditer(b"G7615IP\x00.{4}\x00\x00\x00\x00", data[64 : 64 + dsize], re.S)]
    assert len(rec_matches) == 1, f"expected 1 G7615IP record, found {len(rec_matches)}"
    off = 64 + rec_matches[0]
    ip = list(data[off + 8 : off + 12])
    assert ip == [192, 168, 113, 1], f"unexpected default IP {ip}"
    print(f"[PASS] Host Test 2: M6.19 uImage 7-point CRC32 + unique G7615IP (dsize={dsize} B, headroom={262144 - 64 - dsize} B)")


def test_dynamic_fence_math():
    fmin = 0x00D00000
    bbt = 0x00100000
    cap = 0x1FF00000
    for mib, want in [(128, 0x07F00000), (256, 0x0FF00000), (512, 0x1FF00000)]:
        dyn = (mib << 20) - bbt
        got = min(dyn, cap) if (mib << 20) > fmin + bbt else fmin
        assert got == want, f"size={mib} MiB -> 0x{got:x} != 0x{want:x}"
    print("[PASS] Host Test 3: Dynamic FENCE_MAX math verified (128M->0x07f00000, 256M->0x0ff00000, 512M->0x1ff00000)")


def test_cfg_pool_simulator():
    with tempfile.TemporaryDirectory() as td:
        exe = pathlib.Path(td) / "test_cfg_pool"
        subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", str(SIM_C), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    test_gzip_web()
    test_uimage_7point()
    test_dynamic_fence_math()
    test_cfg_pool_simulator()
    print("=== ALL M6.19 HOST UNIT TESTS PASSED ===")
