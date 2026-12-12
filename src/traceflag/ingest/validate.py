# -*- coding: utf-8 -*-
"""L1 文件校验：magic 嗅探 + 基本元数据。

不依赖 capinfos（它是 tshark 套件的一部分，但本机不一定有），
优先用文件头 + tshark 试读；capinfos 存在时用它拿更完整的元数据。
"""
from __future__ import annotations


from .. import subproc
import os
import shutil
import subprocess
from dataclasses import dataclass

# pcap 经典格式（大小端）与 pcapng（Section Header Block）
PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class IngestError(RuntimeError):
    pass


@dataclass
class FileInfo:
    path: str
    format: str          # "pcap" | "pcapng" | "unknown"
    size_bytes: int
    packet_count: int | None = None
    duration_s: float | None = None


def sniff_format(path: str) -> str:
    with open(path, "rb") as f:
        head = f.read(4)
    if head in PCAP_MAGICS:
        return "pcap"
    if head == PCAPNG_MAGIC:
        return "pcapng"
    return "unknown"


def capinfos(path: str) -> tuple[int | None, float | None]:
    """用 capinfos 取包数与时间跨度；不存在或失败返回 (None, None)。"""
    exe = shutil.which("capinfos")
    if not exe:
        return None, None
    try:
        # 显式 UTF-8：不能依赖系统 locale（中文路径/输出在 GBK 机器上会解码失败，
        # 而 subprocess 的 reader 线程一崩，stdout 直接变成 None）
        out = subproc.run(
            [exe, "-c", "-u", "-T", path],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=60, check=False,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return None, None
    count = duration = None
    for line in out.splitlines():
        parts = line.split(",")
        if len(parts) >= 3:
            try:
                count = int(parts[1])
                duration = float(parts[2])
            except ValueError:
                pass
    return count, duration


def validate(path: str) -> FileInfo:
    if not os.path.isfile(path):
        raise IngestError(f"文件不存在：{path}")
    size = os.path.getsize(path)
    if size < 24:
        raise IngestError(f"文件太小，不可能是完整抓包：{size} 字节")
    fmt = sniff_format(path)
    if fmt == "unknown":
        raise IngestError("不是 pcap/pcapng 文件（magic 不匹配）")
    count, duration = capinfos(path)
    return FileInfo(path=path, format=fmt, size_bytes=size,
                    packet_count=count, duration_s=duration)
