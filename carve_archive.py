#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
carve_archive.py —— 从「伪装成视频/图片/文档」的文件里，把内嵌压缩包整段切出来

适用场景
--------
发布者把「MP4 视频」和「一个压缩包」首尾拼接，再把扩展名改成别的名字：
播放器只看文件头，能正常播放；本脚本不破解密码，只负责把压缩包那一段字节
原样切出来，得到一个可被 7-Zip / WinRAR / zipfile 正常打开的独立压缩包。

硬规则：只处理真身是 MP4 的文件。FLV / MKV / 图片 / PDF / PE / 本身就是压缩包等
一律跳过（只报告真实格式），命令行与界面两条入口口径一致。

典型组合：
    MP4  + ZIP     （含 ZIP64、moov 在尾、含 free 填充、中间有杂字节）
    MP4  + 7z      （连带尾部垃圾一起正确截断）
    MP4  + RAR / RAR5
    多个压缩包首尾串联（--all）

为什么不能简单「从第一个 PK\\x03\\x04 切到文件尾」
-----------------------------------------------
ZIP 的中央目录(CD)与 EOCD 在文件尾部，EOCD 里记录的 cd_size、cd_offset 都是
相对「压缩包真实起点」的。拼接后的文件里：
    archive_start = (EOCD绝对偏移 - cd_size) - cd_offset
反推出来的起点才是压缩包第一个字节，切出来的文件才与原始压缩包逐字节一致
（直接硬切会把填充/日志带进去，或漏掉头部）。7z 则用头部记录的
NextHeaderOffset/Size 算出精确结束位置，并对 StartHeaderCRC 做校验，
避免把媒体数据里的假签名当成压缩包。

用法
----
    python carve_archive.py "女王之刃NCED - 副本.mp4"
    python carve_archive.py xxx.mp4 --list            # 只分析，不写文件
    python carve_archive.py xxx.mp4 --carrier         # 顺带切出前段视频
    python carve_archive.py xxx.mp4 -o D:\\out --md5
    python carve_archive.py xxx.mp4 --all             # 切出所有识别到的压缩包
    python carve_archive.py D:\\dir --recursive       # 批量处理整个目录

支持的压缩包：ZIP(含 ZIP64、自解压前缀) > 7z > RAR/RAR5
不解密（WinZip AES / ZipCrypto 只报告）；不识别 gzip / xz / bz2 / zstd / tar 短签名格式。
仅依赖 Python 标准库，Python 3.8+。
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import struct
import sys
import time
import zipfile
import zlib

CHUNK = 8 << 20          # 写文件块大小
SCAN_CHUNK = 4 << 20     # 扫描块大小
QUIET = False            # True 时关闭内置进度输出（启动器自己画界面时用）
LAST_STATS = {}          # discover() 的统计：被结构校验否掉的伪签名数量等


# --------------------------------------------------------------------------
# 小工具
# --------------------------------------------------------------------------

def human(n: int) -> str:
    f, unit = float(n), 0
    for unit in range(5):
        if f < 1024 or unit == 4:
            break
        f /= 1024
    return f"{f:.2f} {('B', 'KB', 'MB', 'GB', 'TB')[unit]}" if unit else f"{n} B"


def size_str(n: int) -> str:
    return f"{n:,} 字节 ({human(n)})"


def off_str(o: int) -> str:
    return f"0x{o:X} ({o:,})"


def progress(done: int, total: int, label: str = "") -> None:
    """只在终端里显示进度，避免污染重定向输出。"""
    if QUIET or not sys.stderr.isatty() or total <= 0:
        return
    pct = done * 100.0 / total
    bar = "#" * int(pct / 3.33)
    sys.stderr.write(f"\r  {label} [{bar:<30}] {pct:5.1f}%  {human(done)}/{human(total)}")
    if done >= total:
        sys.stderr.write("\n")
    sys.stderr.flush()


def read_at(f, off: int, n: int) -> bytes:
    f.seek(off)
    return f.read(n)


def md5_of(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# --------------------------------------------------------------------------
# 载体类型识别：只用于判断真实格式（列表展示 / 跳过提示 / 报告），
# 不代表都能切割——按硬规则只有真身 MP4 参与处理。
CARRIERS = [
    (b"FLV\x01", "flv", "FLV 视频流"),
    (b"\x1a\x45\xdf\xa3", "mkv", "Matroska/WebM 视频"),
    (b"OggS", "ogg", "Ogg 媒体"),
    (b"fLaC", "flac", "FLAC 音频"),
    (b"ID3", "mp3", "MP3 音频"),
    (b"RIFF", "avi", "RIFF 容器 (AVI/WAV)"),
    (b"GIF8", "gif", "GIF 图片"),
    (b"\x89PNG", "png", "PNG 图片"),
    (b"\xff\xd8\xff", "jpg", "JPEG 图片"),
    (b"%PDF", "pdf", "PDF 文档"),
    (b"MZ", "exe", "PE 可执行文件（可能是自解压包）"),
    (b"\x7fELF", "elf", "ELF 可执行文件"),
    (b"PK\x03\x04", "zip", "ZIP 压缩包（本身就是包，无需切割）"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip 压缩包（本身就是包）"),
    (b"Rar!\x1a\x07", "rar", "RAR 压缩包（本身就是包）"),
]


MP4_EXTS = {"mp4", "m4v", "mov"}     # 真身 MP4 且扩展名在此集合内不算「伪装」


def detect_carrier(head: bytes, boxes=None):
    """返回 (扩展名, 描述)。boxes 为 MP4 顶层 box 列表时用于补充判定。"""
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "mp4", "MP4 视频"
    for magic, ext, desc in CARRIERS:
        if head.startswith(magic):
            return ext, desc
    if boxes and boxes[0][0] in ("ftyp", "moov", "mdat", "free", "wide", "skip", "styp"):
        return "mp4", "MP4 视频"
    return "bin", "未知格式"


def mp4_boxes(path: str, size: int, limit: int = 16):
    """遍历 MP4 顶层 box；遇到不合法 box 即停（拼接数据通常就在此处）。"""
    boxes = []
    with open(path, "rb") as f:
        pos = 0
        while pos + 8 <= size and len(boxes) < limit:
            h = read_at(f, pos, 16)
            if len(h) < 8:
                break
            bsize = struct.unpack(">I", h[:4])[0]
            btype = h[4:8]
            if not all(32 <= c < 127 for c in btype):
                break                                  # 不是合法 box 类型，说明已进入追加区
            hdr = 8
            if bsize == 1:
                if len(h) < 16:
                    break
                bsize, hdr = struct.unpack(">Q", h[8:16])[0], 16
            elif bsize == 0:
                bsize = size - pos                     # 延伸到文件尾
            if bsize < hdr or pos + bsize > size:
                boxes.append([btype.decode("latin1"), pos, pos + bsize, False])
                break
            boxes.append([btype.decode("latin1"), pos, pos + bsize, True])
            pos += bsize
    return boxes


# --------------------------------------------------------------------------
# 压缩包签名与边界解析
# --------------------------------------------------------------------------

SIGS = [
    ("zip", b"PK\x03\x04", ".zip"),
    ("7z", b"7z\xbc\xaf\x27\x1c", ".7z"),
    ("rar5", b"Rar!\x1a\x07\x01\x00", ".rar"),
    ("rar", b"Rar!\x1a\x07\x00", ".rar"),
]
# 说明：gzip(1f 8b 08)/xz(6 字节) 这类短签名在压缩视频码流里出现概率很高，
# 实测会把纯 FLV 误判成「GZ 压缩流」，且它们没有目录结构、无法当压缩包使用，
# 故不列入自动识别目标。
SIG_MAP = {name: magic for name, magic, _ in SIGS}
EXT_MAP = {name: ext for name, _, ext in SIGS}
# EOCD 只在 --all 时用于枚举多个 ZIP，不参与默认签名扫描
SIG_MAP["eocd"] = b"PK\x05\x06"
EXT_MAP["eocd"] = ".zip"
KIND_CN = {"zip": "ZIP", "7z": "7z", "rar": "RAR4", "rar5": "RAR5", "eocd": "ZIP-EOCD"}


def scan_sigs(path: str, size: int, kinds=None, note: str = "扫描签名"):
    """一次遍历找出所有压缩包签名偏移。"""
    kinds = kinds or [n for n, _, _ in SIGS]
    magics = [(n, SIG_MAP[n]) for n in kinds]
    maxlen = max(len(m) for _, m in magics)
    hits, seen = [], set()
    with open(path, "rb") as f:
        base, tail = 0, b""
        while base < size:
            chunk = f.read(SCAN_CHUNK)
            if not chunk:
                break
            buf = tail + chunk
            buf_base = base - len(tail)
            for name, magic in magics:
                pos = 0
                while True:
                    i = buf.find(magic, pos)
                    if i < 0:
                        break
                    off = buf_base + i
                    if (off, name) not in seen:
                        seen.add((off, name))
                        hits.append((off, name))
                    pos = i + 1
            tail = buf[-(maxlen - 1):] if maxlen > 1 else b""
            base += len(chunk)
            progress(base, size, note)
    hits.sort()
    return hits


# ---------------------------- ZIP -----------------------------------------

def find_eocd(f, lo: int, hi: int):
    """在 [lo, hi) 内从后往前找 EOCD（PK\\x05\\x06）。"""
    sig, block = b"PK\x05\x06", 1 << 20
    pos = hi
    while pos > lo:
        start = max(lo, pos - block)
        buf = read_at(f, start, pos - start)
        i = buf.rfind(sig)
        if i >= 0:
            return start + i
        if start <= lo:            # 已到区间起点，别再退
            break
        pos = start + 3          # 让 4 字节签名可以跨块
    return None


def find_zip64_locator(f, eocd_off: int):
    """EOCD 前 20 字节若是 ZIP64 定位器（PK\\x06\\x07），返回其中记录的位置。"""
    if eocd_off < 20:
        return None
    b = read_at(f, eocd_off - 20, 20)
    if len(b) < 20 or b[:4] != b"PK\x06\x07":
        return None
    _disk, z_pos, _total = struct.unpack("<IQI", b[4:20])
    return z_pos                       # 这是相对压缩包起点的偏移，不能直接当文件偏移用


def find_zip64_eocd(f, eocd_off: int):
    """从后往前找 ZIP64 EOCD 记录，并校验其后紧跟 ZIP64 定位器。"""
    sig = b"PK\x06\x06"
    lo = max(0, eocd_off - (1 << 20))
    pos = eocd_off
    while pos > lo:
        start = max(lo, pos - (1 << 16))
        buf = read_at(f, start, pos - start)
        i = buf.rfind(sig)
        while i >= 0:
            cand = start + i
            if read_at(f, cand + 56, 4) == b"PK\x06\x07":
                return cand
            i = buf.rfind(sig, 0, i)
        if start <= lo:
            break
        pos = start + 3
    return None


def zip_bounds_at_eocd(path: str, size: int, eocd: int, expect_start=None):
    """已知 EOCD 位置时，反推 ZIP 的真实起止偏移（兼容 ZIP64 + 前置载体）。"""
    with open(path, "rb") as f:
        b = read_at(f, eocd, 22)
        if len(b) < 22 or b[:4] != b"PK\x05\x06":
            return None
        disk, cddisk, e1, e2, cdsize, cdoff, clen = struct.unpack("<HHHHIIH", b[4:22])

        # 关键：ZIP64 不一定用 0xFFFFFFFF 占位。条目本身超 4GB、或中央目录用了
        # ZIP64 扩展字段时，普通 EOCD 里仍可能写着真实的 cdsize/cdoff，
        # 只靠哨兵值判断会漏掉 ZIP64，进而把 cd 的结束点错当成普通 EOCD 起点，
        # 反推出来的 archive_start 就整体偏移 76 字节（56 字节 ZIP64 EOCD + 20 字节定位器）。
        zip64 = False
        z_abs = None
        if (find_zip64_locator(f, eocd) is not None
                or cdsize == 0xFFFFFFFF or cdoff == 0xFFFFFFFF or e2 == 0xFFFF):
            z_abs = find_zip64_eocd(f, eocd)
        if z_abs is not None:
            zb = read_at(f, z_abs, 56)
            if len(zb) >= 56 and zb[:4] == b"PK\x06\x06":
                _z_e_disk, z_e, z_size, z_off = struct.unpack("<QQQQ", zb[24:56])
                if z_size not in (0, 0xFFFFFFFFFFFFFFFF):
                    cdsize = z_size
                if z_off not in (0, 0xFFFFFFFFFFFFFFFF):
                    cdoff = z_off
                if z_e not in (0, 0xFFFF, 0xFFFFFFFFFFFFFFFF):
                    e2 = z_e
                zip64 = True
            else:
                z_abs = None

        end = eocd + 22 + clen
        anchors = ([z_abs] if zip64 else []) + [eocd]
        cd_abs = None
        for a in anchors:
            cand = a - cdsize
            if cand >= 0 and read_at(f, cand, 4) == b"PK\x01\x02":
                cd_abs = cand
                break
        if cd_abs is None:
            if not cdsize:
                cd_abs = z_abs if zip64 else eocd        # 空包
            else:
                # 兜底：从 EOCD 往前找最近的中央目录记录
                lo = max(0, eocd - (1 << 20))
                buf = read_at(f, lo, eocd - lo)
                i = buf.rfind(b"PK\x01\x02")
                if i < 0:
                    return None
                cd_abs = lo + i

        start = cd_abs - cdoff

        # 校验：起点必须是本地文件头（空包是 EOCD）
        head = read_at(f, start, 4) if start >= 0 else b""
        if head not in (b"PK\x03\x04", b"PK\x05\x06"):
            # 兜底：从中央目录往前找最近的本地文件头
            lo = max(0, cd_abs - (1 << 20))
            buf = read_at(f, lo, cd_abs - lo)
            i = buf.rfind(b"PK\x03\x04")
            if i < 0:
                return None
            start = lo + i
        if expect_start is not None and start != expect_start:
            return None
        if not (0 <= start < end <= size):
            return None
        return {
            "kind": "zip", "ext": ".zip", "name": "ZIP 压缩包",
            "start": start, "end": end, "exact": True,
            "entries": e2, "zip64": zip64, "eocd": eocd,
        }


def zip_bounds(path: str, size: int, expect_start=None):
    """从文件尾部找 EOCD，再反推起止偏移。"""
    with open(path, "rb") as f:
        eocd = find_eocd(f, 0, size)
    if eocd is None:
        return None
    return zip_bounds_at_eocd(path, size, eocd, expect_start)


# 已知的 ZIP 压缩方法。随机数据里凑出的假本地文件头几乎不可能落在这张表里。
ZIP_METHODS = {0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 16, 18, 19, 93, 95, 96, 97, 98, 99}


def zip_local_ok(f, off: int) -> bool:
    """校验 off 处是否像一个真正的 ZIP 本地文件头（或空包 EOCD）。

    魔数只是 4 个字节：N 字节随机数据里出现指定 4 字节签名的期望次数约 N/2^32，
    即每 4GB 就有一次「纯巧合」。所以签名命中之后必须做字段级校验，
    否则会把视频码流里的偶然字节当成压缩包起点。
    """
    h = read_at(f, off, 30)
    if len(h) < 4:
        return False
    if h[:4] == b"PK\x05\x06":                       # 空压缩包
        return True
    if h[:4] != b"PK\x03\x04" or len(h) < 30:
        return False
    ver, flags, method, _t, _d, _crc, csize, usize, nlen, elen = \
        struct.unpack("<HHHHHIIIHH", h[4:30])
    if (ver & 0xFF) > 63:                            # 需要解压的版本 > 6.3 不合理
        return False
    if method not in ZIP_METHODS:
        return False
    if flags & 0x2000:                               # 保留位被置位
        return False
    if not (0 < nlen <= 1024) or elen > 4096:
        return False
    if method == 0 and 0 not in (csize, 0xFFFFFFFF) and 0 not in (usize, 0xFFFFFFFF) \
            and csize != usize:                      # 存储方式压缩前后必相等
        return False
    name = read_at(f, off + 30, nlen)
    if len(name) < nlen:
        return False
    if any(b < 0x20 or b == 0x7F for b in name):     # 文件名不该有控制字符
        return False
    return True


# ---------------------------- 7z -----------------------------------------

def sevenz_bounds(path: str, size: int, off: int):
    with open(path, "rb") as f:
        h = read_at(f, off, 32)
    if len(h) < 32 or h[:6] != b"7z\xbc\xaf\x27\x1c":
        return None
    if h[6] != 0 or h[7] != 4:                     # 版本号
        return None
    if struct.unpack("<I", h[8:12])[0] != zlib.crc32(h[12:32]) & 0xFFFFFFFF:
        return None                                # StartHeader CRC 不符 → 不是真的 7z 头
    off_next, size_next = struct.unpack("<QQ", h[12:28])
    end = off + 32 + off_next + size_next
    if not (off < end <= size):
        return None
    return {"kind": "7z", "ext": ".7z", "name": "7-Zip 压缩包",
            "start": off, "end": end, "exact": True, "entries": None}


def sevenz_header_ok(f, off: int, size: int) -> bool:
    """校验 off 处是否像真正的 7z 起始头，粒度与 zip_local_ok 对齐。

    7z 起始头 32 字节：签名(6) + 版本(2) + StartHeaderCRC(4) +
    NextHeaderOffset(8) + NextHeaderSize(8) + NextHeaderCRC(4)。
    其中 StartHeaderCRC 是后 20 字节的 CRC32，本身就是一道 2^-32 的巧合闸门；
    如果索引头也落在本文件内，再顺手验一次 NextHeaderCRC（合计 2^-64）。
    """
    h = read_at(f, off, 32)
    if len(h) < 32 or h[:6] != b"7z\xbc\xaf\x27\x1c":
        return False
    if (h[6], h[7]) != (0, 4):               # 7z 格式版本只有 0.4
        return False
    if struct.unpack("<I", h[8:12])[0] != zlib.crc32(h[12:32]) & 0xFFFFFFFF:
        return False                          # StartHeaderCRC 不符
    off_next, size_next, crc_next = struct.unpack("<QQI", h[12:32])
    if size_next == 0:                        # 空包（无条目）时索引头长度与 CRC 都应为 0
        return crc_next == 0
    if size_next > (1 << 30) or crc_next == 0:
        return False
    nxt = off + 32 + off_next
    if nxt + size_next <= size:               # 索引头在本文件内 → 验 NextHeaderCRC
        return (zlib.crc32(read_at(f, nxt, size_next)) & 0xFFFFFFFF) == crc_next
    return True                               # 分卷首卷：索引头在后续卷里，只能验到 StartHeaderCRC


# ---------------------------- RAR -----------------------------------------

def _vint(f):
    b = f.read(1)
    if not b:
        return None
    v, shift, cur = 0, 0, b[0]
    while True:
        v |= (cur & 0x7F) << shift
        if not cur & 0x80:
            return v
        shift += 7
        if shift > 63:
            return None
        b = f.read(1)
        if not b:
            return None
        cur = b[0]


def rar_bounds(path: str, size: int, off: int):
    """尽力解析结束块；失败则以文件末尾作为结束。"""
    with open(path, "rb") as f:
        pos = off
        if read_at(f, off, 8).startswith(b"Rar!\x1a\x07\x01\x00"):   # RAR5
            pos = off + 8
            while pos + 6 <= size:
                f.seek(pos)
                if len(f.read(4)) < 4:
                    break
                hsize = _vint(f)
                htype = _vint(f)
                if hsize is None or htype is None or hsize < 2:
                    break
                hflags = _vint(f) or 0
                data_size = 0
                if hflags & 0x0001:
                    _vint(f)                       # extra area size
                if hflags & 0x0002:
                    data_size = _vint(f) or 0
                block = 4 + hsize + data_size
                if htype == 5:                     # end of archive
                    end = pos + 4 + hsize
                    return {"kind": "rar", "ext": ".rar", "name": "RAR5 压缩包",
                            "start": off, "end": end, "exact": True, "entries": None}
                if block <= 0 or pos + block > size:
                    break
                pos += block
        else:                                                          # RAR4
            while pos + 7 <= size:
                h = read_at(f, pos, 7)
                if len(h) < 7:
                    break
                _crc, htype, hflags, hsize = struct.unpack("<HBHH", h)
                if hsize < 7:
                    break
                extra = 0
                if hflags & 0x8000:
                    extra = struct.unpack("<I", read_at(f, pos + 7, 4))[0]
                if htype == 0x7B:                  # end of archive
                    return {"kind": "rar", "ext": ".rar", "name": "RAR 压缩包",
                            "start": off, "end": pos + hsize, "exact": True, "entries": None}
                pos += hsize + extra
    return {"kind": "rar", "ext": ".rar", "name": "RAR 压缩包",
            "start": off, "end": size, "exact": False, "entries": None}


def bounds_for(kind: str, path: str, size: int, off: int):
    if kind == "zip":
        with open(path, "rb") as f:
            if not zip_local_ok(f, off):           # 伪签名：字段级校验直接否掉
                return None
        return zip_bounds(path, size, expect_start=off)
    if kind == "7z":
        with open(path, "rb") as f:
            if not sevenz_header_ok(f, off, size):   # 伪签名：StartHeaderCRC 直接否掉
                return None
        return sevenz_bounds(path, size, off)
    if kind in ("rar", "rar5"):
        return rar_bounds(path, size, off)
    return {"kind": kind, "ext": EXT_MAP[kind], "name": kind.upper() + " 压缩流",
            "start": off, "end": size, "exact": False, "entries": None}


# --------------------------------------------------------------------------
# 报告
# --------------------------------------------------------------------------

def aes_info(extra: bytes):
    """解析 WinZip AES 扩展字段 0x9901。"""
    p = 0
    while p + 4 <= len(extra):
        hid, hsz = struct.unpack("<HH", extra[p:p + 4])
        data = extra[p + 4:p + 4 + hsz]
        if hid == 0x9901 and len(data) >= 7:
            _ver, vendor, strength, method = struct.unpack("<H2sBH", data[:7])
            return vendor.decode("latin1", "replace"), strength, method
        p += 4 + hsz
    return None


def zip_entries(path: str, limit: int = 12):
    """用 zipfile 读中目录（不需要密码即可列出条目）。"""
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
    except Exception as e:                                   # noqa: BLE001
        return [], f"无法读取中目录：{e}"
    rows = []
    for i in infos[:limit]:
        enc = ""
        if i.flag_bits & 0x1:
            a = aes_info(i.extra) if i.compress_type == 99 else None
            if a:
                bits = {1: "128", 2: "192", 3: "256"}.get(a[1], f"?{a[1]}")
                enc = f"WinZip AES-{bits} 加密（需密码）"
            else:
                enc = "ZipCrypto 加密（需密码）"
        rows.append({
            "name": i.filename,
            "usize": i.file_size,
            "csize": i.compress_size,
            "method": i.compress_type,
            "enc": enc,
            "date": "%04d-%02d-%02d %02d:%02d" % i.date_time[:5],
        })
    return rows, (f"另有 {len(infos) - limit} 个条目未显示" if len(infos) > limit else "")


def bar(start: int, end: int, total: int, width: int = 62) -> str:
    """用 # 表示前缀载体、= 表示压缩包，直观看出两者比例。"""
    n1 = max(1, round(start / total * width)) if start > 0 else 0
    n1 = min(n1, width)
    n2 = max(0, width - n1)
    return "[" + "#" * n1 + "=" * n2 + "]"


# --------------------------------------------------------------------------
# 切割
# --------------------------------------------------------------------------

NOISE = re.compile(r"(?:\s*[-_]\s*(?:副本|拷贝|copy|copia))+\s*$|(?:\s*[\(（]\d+[\)）])\s*$", re.I)


def base_stem(src: str) -> str:
    stem = os.path.splitext(os.path.basename(src))[0]
    cleaned = NOISE.sub("", stem).strip()
    return cleaned or stem


def unique_path(path: str, force: bool) -> str:
    if force or not os.path.exists(path):
        return path
    root, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{root}-{i}{ext}"):
        i += 1
    return f"{root}-{i}{ext}"


def copy_range(src: str, dst: str, start: int, end: int, label: str = "写出",
               callback=None) -> int:
    """把 src 的 [start, end) 字节原样写到 dst。callback(done, total) 用于自定义进度。"""
    total = end - start
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        fi.seek(start)
        done = 0
        while done < total:
            buf = fi.read(min(CHUNK, total - done))
            if not buf:
                raise IOError("源文件提前结束，可能被其他程序占用或截断")
            fo.write(buf)
            done += len(buf)
            if callback:
                callback(done, total)
            else:
                progress(done, total, label)
    return total


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------

def discover(path: str, size: int, want_all: bool):
    """返回若干个 {start,end,kind,...}。"""
    found = []
    # sig:  命中魔数的次数（按格式分开）
    # rej:  魔数命中但结构校验不通过、被当成伪签名否掉的次数
    LAST_STATS.clear()
    LAST_STATS.update({"sig": {}, "rej": {}, "eocd": 0})
    stats = LAST_STATS

    def bump(bucket, kind):
        bucket[kind] = bucket.get(kind, 0) + 1

    def push(b):
        if not b:
            return
        for x in found:
            if x["start"] == b["start"] and x["end"] == b["end"]:
                return
        found.append(b)

    if not want_all:
        b = zip_bounds(path, size)          # 常见情况：压缩包就在尾部，秒出
        if b:
            stats["eocd"] += 1
            return [b]
        # 否则一次遍历同时找签名与 EOCD，避免重复读大文件
        hits = scan_sigs(path, size, kinds=[n for n, _, _ in SIGS] + ["eocd"])
        for off, kind in hits:
            if kind == "eocd":
                stats["eocd"] += 1
            else:
                bump(stats["sig"], kind)
            b = zip_bounds_at_eocd(path, size, off) if kind == "eocd" else \
                bounds_for(kind, path, size, off)
            if b:
                return [b]
            if kind != "eocd":
                bump(stats["rej"], kind)
        return []

    # --all：ZIP 按 EOCD 逐条反推（内层本地文件头不算候选），其它格式按签名
    for off, _ in scan_sigs(path, size, kinds=["eocd"], note="扫描 EOCD"):
        stats["eocd"] += 1
        push(zip_bounds_at_eocd(path, size, off))
    for off, kind in scan_sigs(path, size, kinds=["7z", "rar", "rar5"]):
        bump(stats["sig"], kind)
        b = bounds_for(kind, path, size, off)
        if b:
            push(b)
        else:
            bump(stats["rej"], kind)

    found.sort(key=lambda x: x["start"])
    # 丢掉被外层包完整包含的候选（嵌套包）
    pruned = [b for b in found
              if not any(o is not b
                         and o["start"] <= b["start"] and o["end"] >= b["end"]
                         and (o["end"] - o["start"]) > (b["end"] - b["start"])
                         for o in found)]
    return pruned


def process(path: str, args) -> int:
    size = os.path.getsize(path)
    ext_in = os.path.splitext(path)[1].lower().lstrip(".")
    with open(path, "rb") as f:
        head = f.read(64)
    boxes = mp4_boxes(path, size)
    c_ext, c_desc = detect_carrier(head, boxes)

    print("=" * 78)
    print(f"文件    : {path}")
    print(f"大小    : {size_str(size)}")
    # 「伪装」只认：真身 MP4 且扩展名不在 MP4_EXTS（与界面同一口径）
    disguised = bool(ext_in) and c_ext == "mp4" and ext_in not in MP4_EXTS
    print(f"真实格式: {c_desc}" + (f"   ← 扩展名 .{ext_in} 是伪装" if disguised else ""))

    if c_ext != "mp4":
        if c_ext in ("zip", "7z", "rar"):
            print("跳过    : 该文件本身就是压缩包，不是伪装的 MP4；请直接用 7-Zip 打开")
        else:
            print("跳过    : 本项目只切割伪装成 MP4 的载体，该文件不是 MP4，已跳过")
        print("=" * 78)
        return 0

    t0 = time.time()
    archives = discover(path, size, args.all)
    if not archives:
        print("结果    : 未发现可识别的压缩包（不是 ZIP/7z/RAR 拼接，或已加密到无法定位）")
        sig, rej = LAST_STATS.get("sig", {}), LAST_STATS.get("rej", {})
        if sig:
            hits = "、".join(f"{KIND_CN.get(k, k)} {v} 处" for k, v in sig.items())
            print(f"签名扫描: 命中 {hits}，结构校验全部不通过"
                  f"（{sum(rej.values())} 处判为伪签名）")
        return 0

    print(f"耗时    : 定位用时 {time.time() - t0:.1f}s")
    rej = LAST_STATS.get("rej", {})
    if rej:
        detail = " / ".join(f"{KIND_CN.get(k, k)} {v}" for k, v in rej.items())
        print(f"过滤    : 排除 {sum(rej.values())} 处伪签名（{detail}）"
              f"——魔数凑巧，头部字段或 CRC 校验不通过")
    print("-" * 78)

    for idx, a in enumerate(archives, 1):
        start, end = a["start"], a["end"]
        print(f"[压缩包 {idx}] {a['name']}")
        print(f"  起止偏移: {off_str(start)} → {off_str(end)}"
              + ("" if a.get("exact", True) else "  (结束位置按文件末尾估算)"))
        print(f"  包体大小: {size_str(end - start)}"
              + (f"  条目数 {a['entries']}" if a.get("entries") is not None else ""))
        if a.get("zip64"):
            print("  备注    : 使用了 ZIP64 扩展记录")
        if start > 0:
            print(f"  前缀部分: {size_str(start)}（{c_desc}）")
            print(f"  结构    : {bar(start, end, size)}")
            print(f"            0 .. {start:,} 载体   |   {start:,} .. {end:,} 压缩包")
            if c_ext == "mp4" and boxes:
                print("  MP4 顶层 box:")
                for name, bs, be, ok in boxes[:8]:
                    note = "" if ok else "   ← 尺寸异常，已进入追加数据"
                    print(f"    {name:<6}{bs:>13,} .. {be:>13,}{note}")
                last = boxes[-1]
                if last[2] == start:
                    print(f"    → box 结构正好在 {start:,} 结束，与压缩包起点吻合")
                elif last[2] < start:
                    print(f"    → box 在 {last[2]:,} 结束，其后有 {start - last[2]:,} 字节杂数据")

        # 条目预览优先用原文件（zipfile 支持前置数据偏移）
        if a["kind"] == "zip":
            rows, extra = zip_entries(path, 12)
            if rows:
                print("  条目预览:")
                for r in rows:
                    enc = f"  [{r['enc']}]" if r["enc"] else ""
                    print(f"    - {r['name']}")
                    print(f"      {size_str(r['usize'])}  压缩后 {size_str(r['csize'])}"
                          f"  method={r['method']}  {r['date']}{enc}")
                if extra:
                    print(f"    {extra}")
            elif extra:
                print(f"  {extra}")

        if args.list:
            print("  (--list：不写出文件)")
            print()
            continue

        out_dir = args.out or os.path.dirname(os.path.abspath(path))
        os.makedirs(out_dir, exist_ok=True)
        tag = f"_{idx}" if len(archives) > 1 else ""
        dst = unique_path(os.path.join(out_dir, f"{base_stem(path)}_carved{tag}{a['ext']}"),
                          args.force)

        if start == 0:
            if not args.force:
                print("  提示    : 整个文件就是压缩包，无需切割；如需另存请加 --force")
                print()
                continue
            print("  提示    : 整个文件就是压缩包，按 --force 另存一份")

        print(f"  输出    : {dst}")
        copy_range(path, dst, start, end)
        got = os.path.getsize(dst)
        ok = got == end - start
        print(f"  校验    : 写入 {size_str(got)} {'一致' if ok else '不一致！'}")
        if args.md5:
            print(f"  MD5     : {md5_of(dst)}")
        if a["kind"] == "zip":
            rows, _ = zip_entries(dst)
            print(f"  复核    : 切出的文件可被 zipfile 正常打开，条目 {len(rows) if rows else 0} 个"
                  if rows else "  复核    : 切出的文件无法作为 ZIP 打开（可能是估算边界）")
        print()

    if args.carrier and archives:
        a = min(archives, key=lambda x: x["start"])
        if a["start"] > 0:
            out_dir = args.out or os.path.dirname(os.path.abspath(path))
            dst = unique_path(os.path.join(out_dir, f"{base_stem(path)}_carrier.{c_ext}"),
                              args.force)
            print(f"[前段载体] {dst}")
            copy_range(path, dst, 0, a["start"], label="切出")
            print(f"  大小    : {size_str(os.path.getsize(dst))}")
            print()

    print("提示: 加密包需要密码才能解压，本脚本只做字节级切割，不做解密。")
    print("=" * 78)
    return 0


def collect(target: str, recursive: bool):
    if os.path.isfile(target):
        return [target]
    if not os.path.isdir(target):
        print(f"跳过（不存在）: {target}", file=sys.stderr)
        return []
    exts = {".mp4", ".mkv", ".avi", ".flv", ".wmv", ".mov", ".ts", ".m2ts",
            ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".pdf", ".bin", ".dat"}
    out = []
    for root, _dirs, files in os.walk(target):
        for fn in files:
            p = os.path.join(root, fn)
            if recursive:
                if os.path.splitext(fn)[1].lower() in exts:
                    out.append(p)
            elif os.path.dirname(os.path.abspath(p)) == os.path.abspath(target):
                out.append(p)
        if not recursive:
            break
    return sorted(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="从伪装文件中切出内嵌压缩包（不解密，只切割）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               '  python carve_archive.py "女王之刃NCED - 副本.mp4"\n'
               "  python carve_archive.py xxx.mp4 --list --carrier\n"
               "  python carve_archive.py D:\\PC --recursive -o D:\\out")
    ap.add_argument("targets", nargs="+", help="文件或目录")
    ap.add_argument("-o", "--out", help="输出目录（默认与源文件同目录）")
    ap.add_argument("--list", action="store_true", help="只分析并打印结构，不写出文件")
    ap.add_argument("--all", action="store_true", help="扫描并切出所有可识别的压缩包")
    ap.add_argument("--carrier", action="store_true", help="同时把前段媒体切出来")
    ap.add_argument("--recursive", action="store_true", help="目录模式下递归子目录")
    ap.add_argument("--force", action="store_true", help="覆盖已有输出文件")
    ap.add_argument("--md5", action="store_true", help="打印切出文件的 MD5")
    args = ap.parse_args(argv)

    rc = 0
    for t in args.targets:
        for p in collect(t, args.recursive):
            try:
                rc |= process(p, args)
            except KeyboardInterrupt:
                print("\n已中断", file=sys.stderr)
                return 130
            except Exception as e:                            # noqa: BLE001
                print(f"处理失败: {p}\n  {type(e).__name__}: {e}", file=sys.stderr)
                rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
