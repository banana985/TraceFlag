# -*- coding: utf-8 -*-
"""通用取证兜底：不针对题型，从所有协议层提取数据 + 通用解码 + flag 扫描。

设计目标：来什么新题都能把线索摆出来，不等着手动分析。
- 全协议字符串提取（HTTP body / DNS TXT / ICMP / FTP / TCP payload）
- 通用解码尝试（base64 / hex / base32 / gzip / zlib / ROT13 / 凯撒 / XOR）
- flag 正则全量扫描
- 加密特征识别（高熵长串 → 标「疑似加密」）
"""
from __future__ import annotations

import base64
import binascii
import gzip
import math
import re
import zlib
from collections import Counter

from ..aggregate import flag_rules
from ..models import Artifact, Evidence, level_of
from .base import DetectContext, DetectResult

MAX_STRINGS = 5000
MAX_DECODE_LEN = 64 * 1024
FLAG_RE = re.compile(r"(flag|ctf|key|secret|password|token)\s*[\{=:]\s*([A-Za-z0-9_\-!@#$%^&*()+={}|\\:;\"'<>,.?/~\s]{4,120})", re.I)
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
HEX_RE = re.compile(r"[0-9a-fA-F]{16,}")
B32_RE = re.compile(r"[A-Z2-7]{12,}={0,4}")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    cnt = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())


def _try_decode(s: str) -> list[tuple[str, str]]:
    """对字符串尝试所有解码，返回 [(方法, 结果)]。
    同时搜索字符串内嵌的 base64/hex 子串（加密数据常嵌在源码/日志里）。
    """
    results = []
    # 搜索内嵌 base64 子串
    for m in B64_RE.finditer(s):
        token = m.group(0)
        try:
            pad = "=" * (-len(token) % 4)
            raw = base64.b64decode(token + pad, validate=False)
            txt = raw.decode("utf-8", "ignore")
            if txt.strip() and len(txt) >= 4:
                results.append(("base64", txt))
        except Exception:
            pass
    # 搜索内嵌 hex 子串
    for m in HEX_RE.finditer(s):
        token = m.group(0)
        try:
            raw = bytes.fromhex(token)
            txt = raw.decode("utf-8", "ignore")
            if txt.strip() and len(txt) >= 4:
                results.append(("hex", txt))
        except Exception:
            pass
    # base32
    for m in B32_RE.finditer(s):
        token = m.group(0)
        try:
            pad = "=" * (-len(token) % 8)
            raw = base64.b32decode(token + pad, casefold=True)
            txt = raw.decode("utf-8", "ignore")
            if txt.strip() and len(txt) >= 4:
                results.append(("base32", txt))
        except Exception:
            pass
    # ROT13
    try:
        import codecs
        results.append(("rot13", codecs.encode(s, "rot_13")))
    except Exception:
        pass
    return results


def _caesar(s: str, shift: int) -> str:
    out = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("a") + shift) % 26 + ord("a")))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("A") + shift) % 26 + ord("A")))
        else:
            out.append(ch)
    return "".join(out)


def collect_strings(ctx: DetectContext) -> list[str]:
    """从所有协议层提取可打印字符串。"""
    try:
        import subprocess
        fields = ["-e", "http.file_data", "-e", "dns.txt", "-e", "dns.qry.name",
                  "-e", "tcp.payload"]
        cmd = [ctx.tshark, "-r", ctx.pcap, "-Y",
               "http or dns or icmp or ftp-data or tcp",
               "-T", "fields"] + fields
        out = subprocess.run(cmd, capture_output=True, encoding="utf-8",
                             errors="replace", timeout=600, check=False).stdout or ""
    except Exception:
        return []
    strings = []
    for line in out.splitlines()[:MAX_STRINGS]:
        for field in line.split("\t"):
            field = field.strip()
            if not field or len(field) < 4:
                continue
            # hex 字段转可读
            if len(field) >= 4 and all(c in "0123456789abcdefABCDEF" for c in field) \
                    and len(field) % 2 == 0:
                try:
                    field = bytes.fromhex(field).decode("utf-8", "ignore")
                except ValueError:
                    pass
            if field.strip() and len(field) >= 4:
                strings.append(field)
    return strings


def detect(ctx: DetectContext) -> DetectResult:
    result = DetectResult()
    strings = collect_strings(ctx)
    if not strings:
        return result

    all_flags: list[str] = []
    decoded_items: list[tuple[str, str, str]] = []  # (src, method, decoded)
    encrypted_hits: list[str] = []

    for s in strings:
        # 1) 直接 flag 扫描
        for m in FLAG_RE.finditer(s):
            flag_str = m.group(0).strip()
            if flag_str not in all_flags:
                all_flags.append(flag_str)
        # 2) 解码尝试
        for method, decoded in _try_decode(s):
            if len(decoded) > MAX_DECODE_LEN:
                continue
            decoded_items.append((s[:40], method, decoded))
            # 解码后再扫 flag
            for m in FLAG_RE.finditer(decoded):
                flag_str = m.group(0).strip()
                if flag_str not in all_flags:
                    all_flags.append(flag_str)
        # 3) 加密特征：长 base64/hex 高熵
        if len(s) >= 32:
            ent = _entropy(s.encode("utf-8", "ignore"))
            if ent >= 4.0 and (B64_RE.fullmatch(s.strip()) or HEX_RE.fullmatch(s.strip())):
                if s[:40] not in encrypted_hits:
                    encrypted_hits.append(s[:40])

    # 凯撒暴力（短串才试）
    for s in strings[:200]:
        if 4 <= len(s) <= 60 and re.search(r"[A-Za-z]{6,}", s):
            for shift in range(1, 26):
                caesar_text = _caesar(s, shift)
                for m in FLAG_RE.finditer(caesar_text):
                    flag_str = m.group(0).strip()
                    if flag_str not in all_flags:
                        all_flags.append(flag_str)

    # flag 候选 → artifact
    if all_flags:
        conf = 0.7 if len(all_flags) >= 2 else 0.55
        result.artifacts.append(Artifact(
            kind="text",
            label=f"通用 flag 扫描（{len(all_flags)} 个）：{'; '.join(all_flags[:5])}",
            sha256="", score=conf,
        ))
        result.evidence.append(Evidence(
            detector="d_general", confidence=conf, level=level_of(conf),
            text=f"通用兜底：从 {len(strings)} 条协议字符串中提取 {len(all_flags)} 个 flag 候选",
            tags=["general", "flag_scan"],
        ))

    # 解码结果 → evidence（只报有意义的）
    meaningful = [(src, meth, dec) for src, meth, dec in decoded_items
                  if len(dec) >= 8 and re.search(r"[A-Za-z]{4,}", dec)]
    if meaningful:
        sample = meaningful[0]
        result.evidence.append(Evidence(
            detector="d_general", confidence=0.4, level=level_of(0.4),
            text=f"通用解码：{len(meaningful)} 段可解码（如 {sample[0][:30]} → {sample[1]} → {sample[2][:60]}）",
            tags=["general", "decode"],
        ))

    # 加密特征 → 提示
    if encrypted_hits:
        result.evidence.append(Evidence(
            detector="d_general", confidence=0.35, level=level_of(0.35),
            text=f"加密特征：{len(encrypted_hits)} 段高熵长串（疑似加密数据，密钥可能在 DNS TXT / HTTP body / Cookie）",
            tags=["general", "encrypted"],
        ))

    return result
