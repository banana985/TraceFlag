# -*- coding: utf-8 -*-
"""综合流量跨协议关联（FTP + SMTP + ICMP + DNS 会话串联）。

真题回归逼出来的：DDCTF2018 这类题 FTP 下载文件 + SMTP 发邮件 + ICMP 传数据，
单协议检测器各看各的 flag 藏在协议关联里。本 pass 把会话串成证据链：
  FTP：凭证 + RETR/STOR 文件名
  SMTP：发件人/收件人 + 主题
  ICMP：载荷流
  DNS：查询名
关联线索：同一用户名出现在 FTP 和 SMTP（zhangsan ↔ zhangsan@didi-ctf.com）。
"""
from __future__ import annotations

import os
import re
import struct
from collections import defaultdict

from ..models import Artifact, Evidence, level_of
from .base import DetectContext, DetectResult

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _iter_pcap(f, head: bytes):
    endian, unit = PCAP_MAGICS[head]
    f.read(20)
    while True:
        rh = f.read(16)
        if len(rh) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", rh)
        data = f.read(incl)
        if len(data) < incl:
            return
        yield sec + frac * unit, data


def _iter_pcapng(f):
    f.seek(0)
    head = f.read(12)
    if len(head) < 12 or head[:4] != PCAPNG_MAGIC:
        return
    order = "<" if head[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    iorder = "little" if order == "<" else "big"   # int.from_bytes 要 little/big
    f.seek(0)
    linktypes: dict[int, int] = {}
    while True:
        bh = f.read(8)
        if len(bh) < 8:
            return
        btype, blen = struct.unpack(order + "II", bh)
        if blen < 12 or blen > 64 * 1024 * 1024:
            return
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            return
        if btype == 1 and len(body) >= 8:
            linktypes[len(linktypes)] = int.from_bytes(body[0:2], iorder)
        elif btype == 6 and len(body) >= 20:
            iface = int.from_bytes(body[0:4], iorder)
            caplen = int.from_bytes(body[12:16], iorder)
            data = body[20:20 + caplen]
            yield linktypes.get(iface, -1), data


def _strip_link(data: bytes, linktype: int) -> bytes:
    """剥链路层头（以太网/loopback），返回 IP 包。"""
    if linktype in (1, 113, 276):      # Ethernet / Loopback / Linux SLL
        if len(data) < 14:
            return b""
        if data[12:14] not in (b"\x08\x00", b"\x86\xdd"):
            return b""
        return data[14:]
    if linktype == 101:               # Raw IP
        return data
    return b""


def _parse_ip(data: bytes):
    """返回 (src, dst, proto, l4)。"""
    if len(data) < 20 or data[9] not in (6, 17, 1):
        return None
    src = ".".join(str(b) for b in data[12:16])
    dst = ".".join(str(b) for b in data[16:20])
    proto = data[9]
    ihl = (data[0] & 0xF) * 4
    return src, dst, proto, data[ihl:]


def collect_sessions(path: str) -> dict:
    """收集 FTP / SMTP / ICMP / DNS 会话。"""
    ftp_cmds: list[str] = []
    smtp_mails: list[dict] = []
    icmp_payloads: list[bytes] = []
    dns_queries: list[str] = []

    with open(path, "rb") as f:
        head = f.read(4)
        if head in PCAP_MAGICS:
            iter_gen = _iter_pcap(f, head)
            linktype = 1
            for _ts, data in iter_gen:
                ip = _strip_link(data, linktype)
                parsed = _parse_ip(ip)
                if not parsed:
                    continue
                src, dst, proto, l4 = parsed
                if proto == 6 and len(l4) >= 20:
                    sport, dport = struct.unpack(">HH", l4[0:4])
                    doff = (l4[12] >> 4) * 4
                    payload = l4[doff:]
                    if not payload:
                        continue
                    low = payload[:200].decode("latin-1", "replace").lower()
                    if dport == 21 and ("user " in low or "pass " in low
                                       or "retr " in low or " stor " in low
                                       or "list" in low):
                        ftp_cmds.append(payload[:120].decode("latin-1", "replace").strip())
                    elif sport == 25 or dport == 25:
                        txt = payload.decode("latin-1", "replace")
                        for line in txt.splitlines():
                            if line.startswith(("MAIL FROM:", "RCPT TO:", "Subject:")):
                                smtp_mails.append(line.strip())
                elif proto == 1 and len(l4) >= 8:
                    icmp_payloads.append(l4[8:])
                elif proto == 17 and len(l4) >= 8:
                    # DNS 查询名（简化：找可读 ASCII 段）
                    txt = l4[8:60].decode("latin-1", "replace")
                    m = re.search(r"[a-zA-Z0-9\-]{4,}\.[a-zA-Z]{2,}", txt)
                    if m:
                        dns_queries.append(m.group(0))
        elif head == PCAPNG_MAGIC:
            for linktype, data in _iter_pcapng(f):
                ip = _strip_link(data, linktype)
                parsed = _parse_ip(ip)
                if not parsed:
                    continue
                src, dst, proto, l4 = parsed
                if proto == 6 and len(l4) >= 20:
                    sport, dport = struct.unpack(">HH", l4[0:4])
                    doff = (l4[12] >> 4) * 4
                    payload = l4[doff:]
                    if not payload:
                        continue
                    low = payload[:200].decode("latin-1", "replace").lower()
                    if dport == 21 and ("user " in low or "pass " in low
                                       or "retr " in low or " stor " in low
                                       or "list" in low):
                        ftp_cmds.append(payload[:120].decode("latin-1", "replace").strip())
                    elif sport == 25 or dport == 25:
                        txt = payload.decode("latin-1", "replace")
                        for line in txt.splitlines():
                            if line.startswith(("MAIL FROM:", "RCPT TO:", "Subject:")):
                                smtp_mails.append(line.strip())
                elif proto == 1 and len(l4) >= 8:
                    icmp_payloads.append(l4[8:])
                elif proto == 17 and len(l4) >= 8:
                    txt = l4[8:60].decode("latin-1", "replace")
                    m = re.search(r"[a-zA-Z0-9\-]{4,}\.[a-zA-Z]{2,}", txt)
                    if m:
                        dns_queries.append(m.group(0))

    return {
        "ftp_cmds": ftp_cmds,
        "smtp_mails": smtp_mails,
        "icmp_count": len(icmp_payloads),
        "icmp_samples": [p[:40] for p in icmp_payloads[:5]],
        "dns_queries": dns_queries[:20],
    }


def detect(ctx: DetectContext) -> DetectResult:
    result = DetectResult()
    try:
        sessions = collect_sessions(ctx.pcap)
    except (OSError, struct.error):
        return result

    ftp = sessions["ftp_cmds"]
    smtp = sessions["smtp_mails"]
    has_ftp = bool(ftp)
    has_smtp = bool(smtp)
    has_icmp = sessions["icmp_count"] > 0
    if not (has_ftp or has_smtp or has_icmp):
        return result

    # FTP 会话摘要
    ftp_user = ftp_pass = ""
    ftp_files: list[str] = []
    for cmd in ftp:
        low = cmd.lower()
        if low.startswith("user "):
            ftp_user = cmd[5:].strip()
        elif low.startswith("pass "):
            ftp_pass = cmd[5:].strip()
        elif low.startswith("retr "):
            ftp_files.append(cmd[5:].strip())
        elif low.startswith("stor "):
            ftp_files.append(f"STOR {cmd[5:].strip()}")

    # SMTP 摘要
    smtp_from = smtp_to = ""
    smtp_subjects: list[str] = []
    for line in smtp:
        if line.startswith("MAIL FROM:"):
            smtp_from = line[10:].strip()
        elif line.startswith("RCPT TO:"):
            smtp_to = line[8:].strip()
        elif line.startswith("Subject:"):
            smtp_subjects.append(line[8:].strip()[:60])

    # 关联线索：FTP 用户名出现在 SMTP 地址里
    correlation = ""
    if ftp_user and smtp_from:
        name = ftp_user.split("@")[0]
        if name and name in smtp_from:
            correlation = f"FTP 用户 {ftp_user} ↔ SMTP 发件人 {smtp_from}（同一人）"

    notes = []
    if ftp:
        notes.append(f"FTP：用户 {ftp_user or '?'}，传输 {len(ftp_files)} 个文件"
                    + (f"（{', '.join(ftp_files[:5])}）" if ftp_files else ""))
    if smtp:
        notes.append(f"SMTP：{smtp_from or '?'} → {smtp_to or '?'}，"
                     f"{len(smtp_subjects)} 封邮件"
                     + (f"（主题：{smtp_subjects[0]}）" if smtp_subjects else ""))
    if has_icmp:
        notes.append(f"ICMP：{sessions['icmp_count']} 个载荷包")
    if sessions["dns_queries"]:
        notes.append(f"DNS：{len(sessions['dns_queries'])} 条查询")

    conf = 0.5
    if ftp and smtp:
        conf = 0.7     # 双协议关联
    if correlation:
        conf = min(0.85, conf + 0.1)

    result.artifacts.append(Artifact(
        kind="session-chain",
        label=f"跨协议会话链（FTP{' + SMTP' if smtp else ''}"
              f"{' + ICMP' if has_icmp else ''}）",
        path="", sha256="", score=conf,
    ))
    result.evidence.append(Evidence(
        detector="d1_objects", confidence=conf, level=level_of(conf),
        text="跨协议关联：" + "；".join(notes) + (f" ★ {correlation}" if correlation else ""),
        tags=["cross_protocol", "session_chain"] + (["correlated"] if correlation else []),
    ))
    return result
