# -*- coding: utf-8 -*-
"""L1 无线头探测：判断包里有没有 radiotap / PPI / 802.11 裸帧。

设计文档 §6.4：探测不到无线头时明确报「非无线包，或无线头已被剥离」，
不静默返回空结果。
"""
from __future__ import annotations


from .. import subproc
import subprocess

WIRELESS_TOKENS = ("radiotap", "ppi", "wlan", "wlan_radio", "802.11")


def probe_wireless(path: str, sample_packets: int = 100, tshark: str = "tshark") -> bool:
    """扫前 N 包的协议链，命中无线协议即返回 True。"""
    try:
        out = subproc.run(
            [tshark, "-r", path, "-c", str(sample_packets),
             "-T", "fields", "-e", "frame.protocols"],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=120, check=False,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return False
    for line in out.splitlines():
        low = line.lower()
        if any(tok in low for tok in WIRELESS_TOKENS):
            return True
    return False
