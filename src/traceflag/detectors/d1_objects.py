# -*- coding: utf-8 -*-
"""D1 通用对象提取（HTTP / FTP / SMB / SMTP）。

M1 范围（设计文档 §6.2）：
1. 基线 tshark --export-objects 导出对象；
2. 魔数嗅探（含 RAR5 与 RAR4 区分、Java 序列化、ICO/HEIC 不强判）；
3. gzip 透明解压（带上限）；
4. base64 载荷识别与解码（`$$$...$$$` 分块 与 长串两种形态）；
5. 嵌套 ZIP 弱口令解包（深度 ≤3，带 zip bomb / zip slip 防护）；
6. 可疑度打分 + 证据（每条都说明"凭什么可疑"）；
7. 安全：单对象 200MB / 总量 2GB / 解码 200MB 上限，超限只记录不解压。
"""
from __future__ import annotations


from .. import subproc
import base64
import binascii
import hashlib
import os
import re
import shutil
import subprocess
import zlib
from dataclasses import dataclass

from ..aggregate import flag_rules
from ..models import Artifact, Evidence, level_of
from . import archive
from .base import DetectContext, DetectResult

MAX_OBJECT_BYTES = 200 * 1024 * 1024      # 单对象 200MB
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024  # 总量 2GB
MAX_DECODED_BYTES = 200 * 1024 * 1024     # 解码上限 200MB
MAX_ARTIFACTS = 200                        # 防止结果爆炸
MIN_OBJECT_BYTES = 16                      # 太小的导出对象是请求体碎片，跳过
MAX_ZIP_TOTAL = 200 * 1024 * 1024          # 嵌套 ZIP 全层共享的累计预算
MAX_ZIP_DEPTH = 3

MAGICS: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"Rar!\x1a\x07\x01\x00", "rar5"),
    (b"Rar!\x1a\x07\x00", "rar4"),
    (b"\x1f\x8b", "gzip"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"\xac\xed\x00\x05", "java-serialized"),
    (b"SQLite format 3", "sqlite"),
    (b"RIFF", "riff"),
]

B64_CHUNK_RE = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}")
SUSPICIOUS_WORDS = ("passwd", "shadow", "/etc/", "flag", "secret", "key", "token", "id_rsa")


def sniff_magic(head: bytes) -> str:
    for magic, kind in MAGICS:
        if head.startswith(magic):
            return kind
    return "unknown"


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def looks_text(data: bytes) -> bool:
    """可读文本判定：先试 UTF-8，失败再看 ASCII 可打印比例（高字节不算可打印）。"""
    if b"\x00" in data[:1024]:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        pass
    sample = data[:4096]
    if not sample:
        return False
    ok = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b <= 126)
    return ok / len(sample) > 0.95


def gunzip_limited(data: bytes, limit: int = MAX_DECODED_BYTES) -> bytes | None:
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(data, limit)
        return out or None
    except zlib.error:
        return None


def meaningful_payload(dec: bytes) -> bool:
    """判断解码结果是不是有意义的内容：可读文本或已知魔数，否则当噪声丢掉。"""
    if not dec:
        return False
    if sniff_magic(dec[:64]) != "unknown":
        return True
    if looks_text(dec):
        text = dec.decode("utf-8", errors="ignore")
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        return len(text.strip()) >= 4 and printable / max(1, len(text)) > 0.85
    return False


def decode_b64_payloads(data: bytes) -> list[tuple[bytes, str]]:
    """返回 [(decoded, why)]：先按 $$$ 分块，再退回长串扫描。"""
    found: list[tuple[bytes, str]] = []
    parts = data.split(b"$$$")
    if len(parts) > 1:
        for p in parts:
            p = p.strip()
            if len(p) < 8:  # 短载荷也常见（如 base64("root\n") 只有 8 字符）
                continue
            try:
                dec = base64.b64decode(p, validate=False)
            except Exception:
                continue
            if dec and len(dec) >= 4:  # 短载荷也保真，噪声交给 meaningful_payload 过滤
                found.append((dec, "$$$ 分块 base64"))
    if found:
        return found
    for m in B64_CHUNK_RE.finditer(data):
        token = m.group(0)
        if len(token) % 4:
            continue
        try:
            dec = base64.b64decode(token, validate=False)
        except Exception:
            continue
        if len(dec) >= 12:
            found.append((dec, "长串 base64"))
        if len(found) >= 20:
            break
    return found


def walk_zip(data: bytes, chain: str = "", depth: int = 0, budget: dict | None = None):
    """递归解 ZIP，yield (chain_name, payload, depth, note)。

    全层共享一个累计预算（评审 P0 补强）：嵌套 3 层也不能把总量放大到 600MB+。
    安全拒绝、条目解密失败都通过 note 上报，不静默。
    """
    if budget is None:
        budget = {"left": MAX_ZIP_TOTAL}
    if depth >= MAX_ZIP_DEPTH or sniff_magic(data[:8]) != "zip":
        return
    try:
        entries, failures = archive.extract_entries(data, max_total=budget["left"])
    except archive.ZipSkip as exc:
        yield (chain or "zip", b"", depth, str(exc))
        return
    for name, payload in entries:
        budget["left"] -= len(payload)
        inner = f"{chain}!/{name}" if chain else name
        yield (inner, payload, depth + 1, "")
        if budget["left"] <= 0:
            yield (inner, b"", depth + 1, "累计解压超预算，停止递归")
            return
        if sniff_magic(payload[:8]) == "zip":
            yield from walk_zip(payload, inner, depth + 1, budget)
    for failed in failures:
        yield (f"{chain}!/{failed}" if chain else failed, b"", depth, f"条目未解出：{failed}")


@dataclass
class ObjectInfo:
    path: str
    name: str
    size: int
    kind: str
    sha256: str = ""


_WIN_RESERVED = {"con", "prn", "aux", "nul"} \
    | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}


def _safe_object_name(name: str) -> bool:
    """对象文件名白名单校验（评审 P2）：tshark 从 pcap 内容取名，防御性拒绝
    Windows 保留名与非法字符，避免后续 os.path.join 出幺蛾子。"""
    if not name or name in (".", ".."):
        return False
    if any(ch in name for ch in '\\/:*?"<>|'):
        return False
    base = os.path.splitext(name)[0].lower()
    return base not in _WIN_RESERVED


def extract_objects(ctx: DetectContext) -> list[ObjectInfo]:
    protos = [p for p in ("http", "ftp", "smb", "smtp") if ctx.protocols.get(p, 0) > 0]
    if not protos:
        return []
    infos: list[ObjectInfo] = []
    total = 0
    for proto in protos:
        out_dir = os.path.join(ctx.workdir, f"objects_{proto}")
        if os.path.isdir(out_dir):
            shutil.rmtree(out_dir, ignore_errors=True)  # 重跑不累积旧对象
        os.makedirs(out_dir, exist_ok=True)
        try:
            subproc.run(
                [ctx.tshark, "-r", ctx.pcap, "--export-objects", f"{proto},{out_dir}"],
                capture_output=True, timeout=600, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        for name in sorted(os.listdir(out_dir)):
            if not _safe_object_name(name):
                continue
            path = os.path.join(out_dir, name)
            if not os.path.isfile(path):
                continue
            size = os.path.getsize(path)
            if size < MIN_OBJECT_BYTES or size > MAX_OBJECT_BYTES:
                continue
            if total + size > MAX_TOTAL_BYTES:
                break
            total += size
            with open(path, "rb") as f:
                head = f.read(64)
            infos.append(ObjectInfo(path=path, name=name, size=size, kind=sniff_magic(head)))
            if len(infos) >= MAX_ARTIFACTS:
                break
    return infos


def score_artifact(kind: str, text: str | None, base64_hits: int, size: int) -> float:
    score = 0.3
    if kind in ("elf", "pe", "java-serialized", "rar4", "rar5", "zip"):
        score += 0.2
    if text:
        low = text.lower()
        if any(w in low for w in SUSPICIOUS_WORDS):
            score += 0.25
        if "flag{" in low or "ctf{" in low:
            score += 0.3
    if base64_hits:
        score += 0.15
    if size > 4 * 1024 * 1024:
        score += 0.1
    return round(min(score, 0.95), 2)


def decode_http_payloads(ctx: DetectContext) -> DetectResult:
    """HTTP 请求/响应体解码（菜刀/webshell 类流量：POST base64 参数 + 响应 base64/zlib）。

    导出对象抓不到 POST 体，所以单独走一遍 http.file_data：
    每个 body 尝试 URL 解码 / base64 长串解码 / zlib 解压，命中的 flag 直接出候选。
    """
    result = DetectResult()
    try:
        out = subproc.run(
            [ctx.tshark, "-r", ctx.pcap, "-Y", "http", "-T", "fields",
             "-e", "http.file_data"],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=600, check=False,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return result

    import urllib.parse

    n = 0
    emitted = 0
    for line in out.splitlines():
        line = line.strip()
        if not line or n >= 300:
            continue
        try:
            raw = bytes.fromhex(line)
        except ValueError:
            continue
        if len(raw) < 8 or len(raw) > 262144:
            continue
        n += 1
        candidates: list[tuple[bytes, str]] = [(raw, "原文")]
        if b"%" in raw:
            try:
                dec = urllib.parse.unquote(raw.decode("latin-1")).encode("latin-1")
                if dec != raw:
                    candidates.append((dec, "URL 解码"))
            except (UnicodeDecodeError, ValueError):
                pass
        for cand, why in candidates:
            pieces: list[tuple[bytes, str]] = [(cand, why)]
            for m in re.finditer(rb"[A-Za-z0-9+/]{24,}={0,2}", cand):
                try:
                    b = base64.b64decode(m.group(0), validate=False)
                    if b and b not in [p[0] for p in pieces]:
                        pieces.append((b, f"{why}→base64"))
                except (binascii.Error, ValueError):
                    pass
            if raw[:2] == b"\x78\x9c" or raw[:2] == b"\x78\x01":
                try:
                    z = zlib.decompress(raw)
                    pieces.append((z, f"{why}→zlib"))
                except zlib.error:
                    pass
            for b, why2 in pieces:
                if len(b) < 4 or len(b) > MAX_DECODED_BYTES:
                    continue
                text = b.decode("utf-8", errors="ignore")
                flags = flag_rules.scan_text(text)
                low = text.lower()
                interesting = bool(flags) or any(w in low for w in SUSPICIOUS_WORDS)
                if not interesting or emitted >= 20:
                    continue
                emitted += 1
                dscore = round(min(0.9, 0.45 + 0.3 * bool(flags) + 0.15 * (why2 != "原文")), 2)
                result.artifacts.append(Artifact(
                    kind="text", label=f"HTTP 载荷{why2}（{len(b)} 字节）"
                    + (f"：{text[:50]}" if flags else ""),
                    sha256=sha256_of(b), score=dscore,
                ))
                result.evidence.append(Evidence(
                    detector="d1_objects", confidence=dscore, level=level_of(dscore),
                    tags=["decode"] + (["flag"] if flags else []),
                    text=(f"HTTP body {why2} 解码 → {text[:90]}"
                          + (f"（flag 候选：{flags[0]['value'][:60]}" if flags else "")),
                ))
    return result


def detect(ctx: DetectContext) -> DetectResult:
    result = DetectResult()
    # webshell/菜刀类流量：导出对象抓不到 POST 体，先走载荷解码
    payloads = decode_http_payloads(ctx)
    result.artifacts.extend(payloads.artifacts)
    result.evidence.extend(payloads.evidence)
    infos = extract_objects(ctx)
    if not infos:
        return result

    for info in infos:
        with open(info.path, "rb") as f:
            data = f.read()
        digest = sha256_of(data)
        text = data.decode("utf-8", errors="replace") if looks_text(data) else None
        if text is not None and info.kind == "unknown":
            info.kind = "text"

        decoded: list[tuple[bytes, str]] = []
        if info.kind == "gzip":
            raw = gunzip_limited(data)
            if raw:
                decoded.append((raw, "gzip 解压"))
                data = raw
                text = raw.decode("utf-8", errors="replace") if looks_text(raw) else None
        if text is not None:
            decoded.extend(decode_b64_payloads(data))
        decoded = [(d, why) for d, why in decoded if meaningful_payload(d)]

        score = score_artifact(info.kind, text, len(decoded), info.size)
        for d, _ in decoded:
            if looks_text(d):
                low = d.decode("utf-8", errors="ignore").lower()
                if any(w in low for w in SUSPICIOUS_WORDS):
                    score = round(min(score + 0.2, 0.95), 2)
                    break

        result.artifacts.append(Artifact(
            kind=info.kind, label=f"{info.name}（{info.size} 字节）",
            sha256=digest, path=info.path, score=score,
        ))
        notes = [f"类型 {info.kind}", f"{info.size} 字节"]
        if decoded:
            notes.append(f"{len(decoded)} 段编码载荷")
        result.evidence.append(Evidence(
            detector="d1_objects", confidence=score, level=level_of(score),
            tags=["object", info.kind],
            text=f"{info.name}：{', '.join(notes)}",
        ))

        for dec, why in decoded[:10]:
            dec_text = dec.decode("utf-8", errors="replace")
            dec_kind = sniff_magic(dec[:64]) if not looks_text(dec) else "text"
            flags = flag_rules.scan_text(dec_text) if dec_kind == "text" else []
            dscore = round(min(0.5 + 0.2 * bool(flags) + 0.1 * bool(dec_kind != "text"), 0.95), 2)
            result.artifacts.append(Artifact(
                kind=dec_kind, label=f"{info.name} ← {why}（{len(dec)} 字节）",
                sha256=sha256_of(dec), score=dscore,
            ))
            preview = dec_text[:80].replace("\n", "\\n")
            result.evidence.append(Evidence(
                detector="d1_objects", confidence=dscore, level=level_of(dscore),
                tags=["decode"] + (["flag"] if flags else []),
                text=f"{info.name} 内 {why} 解码{'出 flag 候选' if flags else ''}：{preview}",
            ))
            if flags:
                result.evidence[-1].text += f"（{', '.join(f['value'][:60] for f in flags)}）"

        # 嵌套 ZIP（深度 ≤3，弱口令表 + 炸弹/穿越防护 + 全层共享预算）
        if info.kind == "zip":
            for chain, payload, depth, note in walk_zip(data):
                if note:  # 安全拒绝 / 条目解密失败 / 超预算，都上报
                    result.evidence.append(Evidence(
                        detector="d1_objects", confidence=0.35, level=level_of(0.35),
                        tags=["zip_issue"],
                        text=f"{info.name}：{note}",
                    ))
                    continue
                if not payload:  # 空文件不产出 artifact
                    continue
                kind = sniff_magic(payload[:64]) if not looks_text(payload) else "text"
                ztext = payload.decode("utf-8", errors="replace") if kind == "text" else ""
                flags = flag_rules.scan_text(ztext) if kind == "text" else []
                zscore = round(min(0.55 + 0.15 * depth + 0.25 * bool(flags)
                                   + 0.1 * (kind in ("elf", "pe", "pdf")), 0.95), 2)
                result.artifacts.append(Artifact(
                    kind=kind, label=f"{info.name}!/{chain}（{len(payload)} 字节）",
                    sha256=sha256_of(payload), score=zscore,
                ))
                result.evidence.append(Evidence(
                    detector="d1_objects", confidence=zscore, level=level_of(zscore),
                    tags=["zip_entry"],
                    text=f"{info.name} 内 ZIP 条目 {chain}（{kind}，{len(payload)} 字节）"
                         + (f"，flag 候选：{flags[0]['value'][:60]}" if flags else ""),
                ))
    return result
