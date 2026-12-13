# -*- coding: utf-8 -*-
"""D5 DNS / ICMP 隧道还原（M3）。

判定线索（设计文档 §6.6）：
- 同一父域下大量随机子域；单标签长度偏长（> 20）；字符集集中（base32/hex/base64）
- 香农熵显著高于正常域名
- ICMP：大量 echo request 带一致长度的高熵载荷（隧道分片）

还原步骤（DNS）：
1. 收集查询名，剥离父域；
2. 先按熵与字符集判定编码类型（剪枝搜索空间）；
3. 用标签内序号（前 1~3 位数字）重排；无序号则按到达顺序；
4. 解码，命中魔数/可读文本即输出；再嗅探嵌套文件。

ICMP 分支：固定长度高熵分片 → base64/hex/base32 多编码尝试解码。

代价上限：单域名标签数 ≤ 8、候选编码 ≤ 4 种、总查询数封顶、全局超时保护。
"""
from __future__ import annotations


from .. import subproc
import base64
import binascii
import math
import re
import subprocess
from collections import Counter, defaultdict

from ..aggregate import flag_rules
from ..models import Artifact, Evidence, level_of
from .base import DetectContext, DetectResult

MIN_QUERIES = 6            # 真实题通常 ≥80；阈值可调，测试用小样本
MIN_TUNNEL_QUERIES = 30    # 正判定门槛：真题回归逼出来的——CDN/遥测的长标签
                           # 小组（≤29 条）会解出几十字节可打印垃圾，真隧道最少 150+ 条
MAX_LABELS_PER_NAME = 8
MAX_QUERIES = 20000
MAX_DECODED = 4 * 1024 * 1024

IDX_RE = re.compile(r"^(\d{1,3})([A-Za-z0-9+/=_-]{8,})$")
B32_RE = re.compile(r"^[A-Z2-7]+=*$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+=*$")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    cnt = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())


def collect(ctx: DetectContext) -> list[tuple[str, float]]:
    """返回 [(qname, ts)]，只看查询（response==0）。"""
    try:
        out = subproc.run(
            [ctx.tshark, "-r", ctx.pcap, "-Y", "dns.flags.response==0",
             "-T", "fields", "-e", "dns.qry.name", "-e", "frame.time_epoch"],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=600, check=False,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return []
    rows: list[tuple[str, float]] = []
    for line in out.splitlines()[:MAX_QUERIES]:
        parts = line.split("\t")
        if not parts or not parts[0].strip():
            continue
        try:
            ts = float(parts[1]) if len(parts) > 1 and parts[1].strip() else 0.0
        except ValueError:
            ts = 0.0
        rows.append((parts[0].strip().rstrip("."), ts))
    return rows


def collect_txt(ctx: DetectContext) -> list[str]:
    """收集 DNS TXT 记录内容（response==16）——另一种常见外带载体。

    真题形态：flag 分段 base64/hex 编码后塞进多条 TXT 记录，按到达顺序拼接。
    """
    try:
        out = subproc.run(
            [ctx.tshark, "-r", ctx.pcap, "-Y", "dns.resp.type==16",
             "-T", "fields", "-e", "dns.txt"],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=600, check=False,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return []
    vals: list[str] = []
    for line in out.splitlines()[:MAX_QUERIES]:
        v = line.strip()
        if v and v not in vals:
            vals.append(v)
    return vals


def decode_txt_exfil(txts: list[str]) -> tuple[str, list[str]]:
    """TXT 外带：每条记录一段（明文 / base64 / hex），按序拼接。"""
    pieces: list[str] = []
    for t in txts:
        core = t.strip()
        if not core:
            continue
        piece = None
        # 先试编码解码（外带数据几乎总是编码的）
        for enc in ("base64", "base32", "hex"):
            raw = decode(core, enc)
            if raw:
                txt = raw.decode("utf-8", "ignore").strip()
                if txt and sum(1 for ch in txt if ch.isprintable()) / max(1, len(txt)) >= 0.85:
                    piece = txt
                    break
        if piece is None:
            # 明文兜底
            if core and sum(1 for ch in core if ch.isprintable()) / max(1, len(core)) >= 0.95:
                piece = core
        if piece:
            pieces.append(piece)
    return "".join(pieces), pieces


def parent_of(name: str, labels: int = 2) -> str:
    """父域：取末尾 labels 个标签；遇到 ccTLD 二级结构（co.uk / com.br / co.jp）
    自动多取一级，否则 'a.com.br' 会被切成 'com.br' 这种伪父域，把正常流量聚成假组
    （真题回归里 normal_00000 就是这么被误判成隧道的）。"""
    parts = [p for p in name.split(".") if p]
    if len(parts) > labels and len(parts[-1]) == 2 and 0 < len(parts[-2]) <= 4:
        return ".".join(parts[-(labels + 1):])
    return ".".join(parts[-labels:]) if len(parts) > labels else name


def classify(payload: str) -> str:
    # base32 先按大小写不敏感判（iodine/dnscat2 实际都发小写 base32），
    # 否则会被当成 base64 解出一堆 binascii.Error
    if len(payload) >= 8 and B32_RE.match(payload.upper()):
        return "base32"
    if HEX_RE.match(payload) and len(payload) % 2 == 0:
        return "hex"
    if B64_RE.match(payload):
        return "base64"
    return "raw"


def decode(payload: str, enc: str) -> bytes | None:
    try:
        p = payload.rstrip("=")
        if enc == "base32":
            pad = "=" * (-len(p) % 8)
            return base64.b32decode(p + pad, casefold=True)
        if enc == "hex":
            return bytes.fromhex(p if len(p) % 2 == 0 else p + "0")
        if enc == "base64":
            pad = "=" * (-len(p) % 4)
            return base64.b64decode(p + pad, validate=False)
        return payload.encode()
    except (binascii.Error, ValueError):
        return None


def try_group(names: list[str], bare: bool = False) -> tuple[bytes | None, str, int, list[str]]:
    """对一个父域下的查询名尝试还原。返回 (数据, 编码, 段数, 问题列表)。

    评审 P0-3：序号空洞/重复必须上报，不能悄悄错排。
    bare=True：dnscat2 风格——查询只有两个编码标签、没有域名后缀，两段拼起来才是载荷。
    """
    chunks: dict[int, str] = {}
    plain: list[str] = []
    issues: list[str] = []
    dup = 0
    seq: list[str] = []          # 原始到达顺序（序号不可信时的兜底）
    for name in names:
        labels = [l for l in name.split(".") if l]
        if len(labels) > MAX_LABELS_PER_NAME:
            continue
        body = labels[:-2]
        if body:
            label = max(body, key=len)
        elif bare and len(labels) == 2:
            label = labels[0] + labels[1]
        else:
            continue
        m = IDX_RE.match(label)
        if m:
            idx = int(m.group(1))
            if idx in chunks:
                dup += 1
            chunks[idx] = m.group(2)
            seq.append(m.group(2))
        else:
            plain.append(label)

    if chunks:
        ordered_keys = sorted(chunks)
        # 序号可信度：dnscat2 的载荷自带时间戳前缀（如 5a63032e…），
        # 会被 IDX_RE 截成"序号 5"——全组同一个序号=这不是序号，是数据。
        # 只有当序号集合像真序列（最大值小 + 重复率低）才按序号排。
        max_idx = ordered_keys[-1]
        dup_ratio = dup / max(1, len(ordered_keys))
        if max_idx <= 4096 and dup_ratio < 0.3:
            gap = sorted(set(range(ordered_keys[0], ordered_keys[-1] + 1)) - set(ordered_keys))
            if gap:
                issues.append(f"序号空洞 {gap[:8]}{'…' if len(gap) > 8 else ''}")
            if dup:
                issues.append(f"序号重复 {dup} 处")
            ordered = [chunks[k] for k in ordered_keys]
        else:
            # 前面那几位数字是载荷的一部分（如 dnscat2 的时间戳前缀），
            # 按到达顺序拼——chunks 字典会把它们全覆盖成一条
            if dup:
                issues.append(f"前缀数字更像数据而非序号（重复 {dup} 处），按到达顺序拼接")
            ordered = seq
    elif plain:
        ordered = plain
    else:
        return None, "", 0, issues

    enc = classify(ordered[0])
    out = bytearray()
    skipped = 0
    for payload in ordered:
        piece = decode(payload, classify(payload))
        if not piece:
            # 隧道流量里混着协议开销/半截标签（iodine 的 11 字符标签就不是合法
            # base32 长度）：能解的解、解不了的跳过，别让一段废数据毁掉整组
            skipped += 1
            continue
        out.extend(piece)
        if len(out) > MAX_DECODED:
            break
    if skipped:
        issues.append(f"{skipped} 段无法解码已跳过")
    if not out:
        return None, enc, 0, issues
    return bytes(out), enc, len(ordered), issues


def _payload_labels(names: list[str], bare: bool) -> list[str]:
    """每个查询的候选载荷标签（与 try_group 的挑选口径一致）。"""
    out = []
    for n in names:
        labels = [l for l in n.split(".") if l]
        body = labels[:-2]
        if body:
            out.append(max(body, key=len))
        elif bare and len(labels) == 2:
            out.append(labels[0] + labels[1])
    return out


def _group_quality(names: list[str], bare: bool) -> bool:
    """组内质量门（真题回归逼出来的）：隧道载荷标签普遍又长又密；
    正常域名是短词。只看候选载荷标签的分布与密度，域名尾巴不参与计算，
    否则自造样本（tunnel.example.com）的正常结构词会把中位数拖红。"""
    labels = _payload_labels(names, bare)
    if not labels:
        return False
    lengths = sorted(len(x) for x in labels)
    median = lengths[len(lengths) // 2]
    long_share = sum(1 for x in lengths if x >= 8) / len(lengths)
    return median >= 8 and long_share >= 0.6


def collect_icmp(ctx: DetectContext) -> list[bytes]:
    """收集 ICMP echo request 载荷（ICMP 隧道分支）。"""
    try:
        out = subproc.run(
            [ctx.tshark, "-r", ctx.pcap, "-Y", "icmp.type==8",
             "-T", "fields", "-e", "icmp.data"],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=600, check=False,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return []
    rows: list[bytes] = []
    for line in out.splitlines()[:MAX_QUERIES]:
        line = line.strip()
        if not line:
            continue
        try:
            raw = bytes.fromhex(line)
        except ValueError:
            continue
        if len(raw) >= 8:
            rows.append(raw)
    return rows


def detect_icmp_tunnel(icmp_payloads: list[bytes]) -> tuple[Artifact | None, Evidence | None]:
    """ICMP 隧道判定：大量 echo request 带一致长度的高熵载荷。

    隧道协议发固定大小分片，载荷熵高；正常 ping 是固定小载荷或空。
    """
    if len(icmp_payloads) < MIN_TUNNEL_QUERIES:
        return None, None
    sizes = [len(p) for p in icmp_payloads]
    common_sizes = Counter(sizes).most_common(3)
    # 多数载荷长度一致（隧道分片）且 ≥16 字节
    if not common_sizes or common_sizes[0][1] / len(sizes) < 0.5:
        return None, None
    if common_sizes[0][0] < 16:
        return None, None
    # 熵判定
    sample = icmp_payloads[0]
    try:
        entropy = shannon(sample.hex()[:256])
    except Exception:
        return None, None
    if entropy < 3.0:
        return None, None
    # 尝试解码（base64/hex/base32 都试——classify 会把大写 base64 误判成 base32）
    decoded_all = bytearray()
    for p in icmp_payloads[:200]:
        try:
            text = p.decode("ascii", "ignore")
        except Exception:
            continue
        piece = None
        for enc in ("base64", "hex", "base32"):
            piece = decode(text, enc)
            if piece:
                break
        if piece:
            decoded_all.extend(piece)
    if len(decoded_all) < 16:
        return None, None
    text = decoded_all.decode("utf-8", "ignore")
    flags = flag_rules.scan_text(text)
    conf = round(min(0.8, 0.5 + 0.05 * min(len(icmp_payloads), 100) / 100), 2)
    preview = text[:60] if (flags or sum(1 for c in text if c.isprintable()) / max(1, len(text)) >= 0.85) \
        else f"<二进制 {len(decoded_all)} 字节，熵 {entropy:.2f}>"
    art = Artifact(
        kind="text",
        label=f"ICMP 隧道还原（{len(icmp_payloads)} 包，{common_sizes[0][0]} 字节/包）：{preview}",
        sha256="", score=conf,
    )
    ev = Evidence(
        detector="d5_tunnel", confidence=conf, level=level_of(conf),
        text=(f"ICMP 隧道：{len(icmp_payloads)} 个 echo request，"
              f"载荷 {common_sizes[0][0]} 字节/包，熵 {entropy:.2f}，"
              f"解码 {len(decoded_all)} 字节 → {text[:80] if (flags or sum(1 for c in text if c.isprintable()) / max(1, len(text)) >= 0.85) else preview}"),
        tags=["tunnel", "icmp", "recovery"],
    )
    return art, ev


_EXFIL_SKIP = {"dnslog", "cn", "com", "net", "org", "local", "localdomain",
               "lan", "home", "arpa", "invalid", "test", "www", "root"}
# flag 明文可能出现的字符（排除 ]] .| 这类编码误解垃圾）
_EXFIL_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                   "0123456789_{}-!@#$%^&*()+=.,? /:")


def decode_dns_exfil(names: list[str]) -> tuple[str, list[tuple[str, str, str]]]:
    """DNSlog 外带：把查询名标签里 base64 编码的明文片段拼出来。

    与隧道不同：数据量小、标签短（6~16 字符）、每个标签是一段独立的 base64。
    真题 dns.pcapng：ZmxhZ3tlNj → flag{e6、YTM3NmUxYz → a376e1c …
    拼接时相邻重复片段去重（ZmxhZ3 → flag 会被 flag{e6 覆盖掉）。
    """
    seen_names: list[str] = []
    seen: set[str] = set()
    for n in names:
        if n not in seen:
            seen.add(n)
            seen_names.append(n)

    pieces: list[tuple[str, str, str]] = []
    for name in seen_names:
        for label in name.split("."):
            if len(label) < 6 or label.lower() in _EXFIL_SKIP:
                continue
            for enc in ("base64", "base32", "hex"):
                piece = decode(label, enc)
                if not piece:
                    continue
                txt = piece.decode("utf-8", "ignore")
                if not txt.strip():
                    continue
                printable = sum(1 for ch in txt if ch.isprintable()) / max(1, len(txt))
                core = txt.strip()
                allowed = sum(1 for ch in core if ch in _EXFIL_CHARS) / max(1, len(core))
                if printable >= 0.85 and allowed >= 0.95 and any(ch.isalnum() or ch in "_{}" for ch in core):
                    pieces.append((label, enc, core))
                    break

    joined = ""
    for _label, _enc, txt in pieces:
        if len(txt) >= 3 and txt in joined:
            continue  # 重复前缀（如 "flag" 已被 "flag{e6" 覆盖）
        joined += txt
    return joined, pieces


def detect_dns_exfil(names: list[str]):
    """DNS 外带判定：标签 base64 片段拼接后出现 flag 形态。"""
    if len(names) < 6:
        return None, None
    joined, pieces = decode_dns_exfil(names)
    if not joined:
        return None, None
    flags = flag_rules.scan_text(joined)
    if not flags and "flag{" not in joined.lower() and "ctf{" not in joined.lower():
        return None, None
    conf = round(min(0.9, 0.55 + 0.05 * min(len(pieces), 20) / 20
                     + (0.2 if flags else 0)), 2)
    preview = joined.strip()[:100]
    art = Artifact(
        kind="text",
        label=f"DNS 外带还原（{len(pieces)} 段）：{preview}",
        sha256="", score=conf,
    )
    ev = Evidence(
        detector="d5_tunnel", confidence=conf, level=level_of(conf),
        text=(f"DNS 外带：{len(names)} 条查询，{len(pieces)} 段 base64 解码 → {preview}"),
        tags=["tunnel", "recovery", "dns_exfil"],
    )
    return art, ev


def detect(ctx: DetectContext) -> DetectResult:
    result = DetectResult()
    # ICMP 隧道分支
    try:
        icmp_data = collect_icmp(ctx)
    except (OSError, subprocess.SubprocessError):
        icmp_data = []
    if icmp_data:
        art, ev = detect_icmp_tunnel(icmp_data)
        if art:
            result.artifacts.append(art)
        if ev:
            result.evidence.append(ev)

    # TXT 记录外带（response==16）：独立通道，先跑（查询少也能命中）
    try:
        txts = collect_txt(ctx)
    except (OSError, subprocess.SubprocessError):
        txts = []
    if txts:
        joined, pieces = decode_txt_exfil(txts)
        if joined:
            flags = flag_rules.scan_text(joined)
            conf = round(min(0.9, 0.55 + 0.05 * min(len(pieces), 20) / 20
                             + (0.2 if flags else 0)), 2)
            preview = joined.strip()[:100]
            result.artifacts.append(Artifact(
                kind="text",
                label=f"DNS TXT 外带还原（{len(pieces)} 段）：{preview}",
                sha256="", score=conf,
            ))
            result.evidence.append(Evidence(
                detector="d5_tunnel", confidence=conf, level=level_of(conf),
                text=f"DNS TXT 外带：{len(txts)} 条 TXT 记录，{len(pieces)} 段解码 → {preview}",
                tags=["tunnel", "recovery", "dns_txt"],
            ))

    rows = collect(ctx)
    if len(rows) < MIN_QUERIES:
        return result

    # DNS 外带（DNSlog 类）：数据量小、标签短，走独立通道，不受隧道门槛限制
    all_names = [n for n, _ in rows]
    exfil_art, exfil_ev = detect_dns_exfil(all_names)
    if exfil_art:
        result.artifacts.append(exfil_art)
    if exfil_ev:
        result.evidence.append(exfil_ev)

    groups: dict[str, list[str]] = defaultdict(list)
    for name, _ in rows:
        groups[parent_of(name)].append(name)

    for parent, names in groups.items():
        names = [n for n in names if n.endswith(parent)]
        if len(names) < MIN_QUERIES:
            continue
        if len(names) < MIN_TUNNEL_QUERIES:
            continue  # 小组只观察不下结论（CDN 遥测误报防线）
        # 名字去重率：隧道每段载荷都不同；健康探测/轮询是同一个名字反复发
        # （真题回归 normal_00000 的 gtimg.cn 组 9 条全是 qzonestyle.gtimg.cn）
        if len(set(names)) / len(names) < 0.5:
            continue
        if not _group_quality(names, False):
            continue
        # 熵与字符集判定：取最长标签
        longest = max((max(l.split("."), key=len, default="") for l in names), key=len, default="")
        body = re.sub(r"^\d{1,3}", "", longest)
        if len(body) < 8 or shannon(body) < 2.0:
            continue

        data, enc, count, issues = try_group(names)
        if not data:
            continue
        text = data.decode("utf-8", errors="ignore")
        flags = flag_rules.scan_text(text)
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t") / max(1, len(text))
        binary_tunnel = printable < 0.85 and len(data) >= 64 \
            and shannon(data[:4096]) >= 4.5
        if not flags and printable < 0.85 and not binary_tunnel:
            continue

        if flags or printable >= 0.85:
            conf = round(min(0.95, 0.55 + 0.1 * min(count, 20) / 20
                             + (0.25 if flags else 0) - (0.1 if issues else 0)), 2)
            preview = text[:60]
        else:
            # dnscat2 这类二进制隧道：高熵帧本身就是证据，标 binary_payload 降一档
            conf = round(min(0.8, 0.5 + 0.05 * min(count, 40) / 40), 2)
            preview = f"<二进制 {len(data)} 字节，熵 {shannon(data[:4096]):.2f}>"
            issues = issues + ["载荷为高熵二进制帧（非明文）"]
        result.artifacts.append(Artifact(
            kind="text",
            label=f"DNS 隧道还原（{parent}，{count} 段，{enc}）：{preview}",
            sha256="", score=conf,
        ))
        result.evidence.append(Evidence(
            detector="d5_tunnel", confidence=conf, level=level_of(conf),
            text=(f"{parent}：{len(names)} 条查询，熵 {shannon(body):.2f}，"
                  f"{enc} 解码 {count} 段 → {text[:80] if (flags or printable >= 0.85) else preview}"
                  + (f"（{'；'.join(issues)}）" if issues else "")),
            tags=["tunnel", "recovery"] + (["binary_payload"] if binary_tunnel else [])
            + (["sequence_issue"] if issues else []),
        ))
        if len(names) < 80:
            result.evidence.append(Evidence(
                detector="d5_tunnel", confidence=0.4, level=level_of(0.4),
                text=f"{parent}：查询数 {len(names)} 低于建议阈值 80，结论置信度有限",
                tags=["low_sample"],
            ))
    return result
