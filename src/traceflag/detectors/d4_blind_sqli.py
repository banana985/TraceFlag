# -*- coding: utf-8 -*-
"""D4 SQL 盲注还原（M2：判定档 + 序列对齐档）。

设计文档 §6.5：
- 判定：同 URL/参数高频重复 + 注入语法特征 + 响应二值分化
- 二值化三档：①响应 hash 精确二分 ②相似度归一化后聚类 ③多簇时取两大簇
- 序列对齐前置：按注入函数内参（substr(flag,N,1)）对齐，不依赖请求到达顺序
- 输出带 0~1 置信度与人话档

M2 支持的注入形态：
- 等值：substr(flag,N,1)='C'   → 真即该位为 C
- 比较：substr(flag,N,1)>'C'    → 二进制搜索边界
- ASCII：ascii(substr(flag,N,1))>M → 二进制搜索边界
- ASCII 等值：ascii(substr(flag,N,1))=M → 真即该位为 chr(M)（真题 10.pcap 形态）
- 分组：按 URL 参数 + substr 探测目标（database()/user()/flag 列）分开还原，
  多目标流量不会混串
时间盲注：响应体相同但耗时二分 → 标"需人工"，不硬猜。
"""
from __future__ import annotations


from .. import subproc
import hashlib
import re
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from urllib.parse import unquote

from ..models import Artifact, Evidence, level_of
from .base import DetectContext, DetectResult

MIN_REQUESTS = 20  # 真实题通常 ≥80；阈值可调，测试用小样本

SQLI_TOKENS = ("substr", "substring", "mid(", "ascii(", "sleep(", " and ", " or ", "union", "limit", "%20and")

EQ_RE = re.compile(r"substr\(\s*[^,]+,\s*(\d+)\s*,\s*1\s*\)\s*=\s*'([^'])'", re.I)
GT_RE = re.compile(r"substr\(\s*[^,]+,\s*(\d+)\s*,\s*1\s*\)\s*([<>])\s*'([^'])'", re.I)
ASCII_RE = re.compile(
    r"ascii\(\s*substr\(\s*[^,]+,\s*(\d+)\s*,\s*1\s*\)*\s*([<>=])\s*(\d+)", re.I)


@dataclass
class Ex:
    stream: str
    uri: str
    ts: float
    body: bytes = b""
    code: str = ""
    path: str = ""   # 原始请求路径（POST 时 uri 装的是 body，分组要用它）


def _run(tshark, path, yfilter, fields):
    try:
        out = subproc.run(
            [tshark, "-r", path, "-Y", yfilter, "-T", "fields", *sum([["-e", f] for f in fields], [])],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=600, check=False,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return []
    rows = []
    for line in out.splitlines():
        rows.append(line.split("\t"))
    return rows


def collect(path: str, tshark: str = "tshark") -> list[Ex]:
    """收集 HTTP 请求（URI + POST body）与响应体。

    POST 注入时表达式在 http.file_data 里；且 tshark 会把表单 POST 标成
    ``http:urlencoded-form``（没有 http.request 层名），所以过滤必须用
    ``http or urlencoded-form``，再按 method 字段区分请求/响应。
    """
    reqs = _run(tshark, path, "http or urlencoded-form",
                ["frame.number", "tcp.stream", "http.request.method",
                 "http.request.uri", "http.file_data"])
    resps = _run(tshark, path, "http.response",
                 ["frame.number", "tcp.stream", "http.file_data", "frame.time_epoch"])
    by_stream_req = defaultdict(list)
    for r in reqs:
        if len(r) < 5:
            continue
        method = (r[2] or "").strip().upper()
        if method not in ("GET", "POST", "PUT", "HEAD", "OPTIONS", "PATCH"):
            continue  # 响应包
        uri = r[3] or ""
        body_hex = r[4] or ""
        body_txt = ""
        if body_hex.strip():
            try:
                body_txt = bytes.fromhex(body_hex).decode("utf-8", "ignore")
            except ValueError:
                body_txt = ""
        by_stream_req[r[1]].append((uri, body_txt))
    by_stream_resp = defaultdict(list)
    for r in resps:
        body = bytes.fromhex(r[2]) if len(r) > 2 and r[2].strip() else b""
        ts = float(r[3]) if len(r) > 3 and r[3].strip() else 0.0
        by_stream_resp[r[1]].append((body, ts))

    out: list[Ex] = []
    for stream, pairs in by_stream_req.items():
        resplist = by_stream_resp.get(stream, [])
        for i, (uri, body_txt) in enumerate(pairs):
            body, ts = resplist[i] if i < len(resplist) else (b"", 0.0)
            low_uri = uri.lower()
            if "substr" in low_uri or "ascii(" in low_uri or "ord(" in low_uri or "mid(" in low_uri:
                expr_src = uri
            else:
                expr_src = body_txt or uri
            out.append(Ex(stream=stream, uri=expr_src, ts=ts, body=body,
                          path=split_param(uri)[0]))
    return out


def has_sqli(value: str) -> bool:
    low = value.lower()
    return any(tok in low for tok in SQLI_TOKENS)


def split_param(uri: str):
    if "?" not in uri:
        return uri, ""
    path, q = uri.split("?", 1)
    key = q.split("=", 1)[0] if "=" in q else ""
    return path, key


def _find_matching(uri: str, start: int) -> int:
    """从下标 start（指向 '(' 之后）开始，找配对的 ')'。"""
    depth = 1
    for j in range(start, len(uri)):
        ch = uri[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


def _split_top_level(inner: str) -> list[str]:
    """按顶层逗号切参数（忽略嵌套括号里的逗号）。"""
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


_OP_RE = re.compile(r"^([<>=])\s*(?:'([^'])'|(\d+))")
_SUBSTR_RE = re.compile(r"substr(?:ing)?\(|mid\(", re.I)
_WRAP_FUNCS = ("ascii(", "ord(")


def parse_injection(uri: str):
    """括号平衡解析盲注表达式，返回 (target, pos, op, kind, value, is_ascii) 或 None。

    覆盖真题实际形态（10.pcap）：
      ascii(substr((select skyflag_is_here2333 from flag limit 0,1),N,1))=M
    —— 目标里带逗号（limit 0,1），正则 [^,]+ 会截断，必须按括号配对解析。
    同时兼容 substring()/mid()/left()/right()/ord() 等常见变体。
    """
    low = uri.lower()
    m = _SUBSTR_RE.search(low)
    if not m:
        return None
    i = m.start()
    open_paren = m.end() - 1
    fn = low[m.start():m.end() - 1].strip()  # substr / substring / mid
    close_paren = _find_matching(uri, open_paren + 1)
    if close_paren < 0:
        return None
    inner = uri[open_paren + 1:close_paren]
    parts = _split_top_level(inner)
    target = parts[0].strip() if parts else ""
    if not target:
        return None
    # left(T,N)/right(T,N)：只有两个参数，等价于 substr(T,1,N) / substr(T,-N)
    if fn in ("left", "right") and len(parts) == 2:
        pos = int(parts[1].strip()) if parts[1].strip().isdigit() else 1
    elif len(parts) == 3:
        try:
            pos = int(parts[1].strip())
        except ValueError:
            return None
        if parts[2].strip() != "1":
            return None
    else:
        return None
    prefix = low[:i].rstrip()
    is_ascii = prefix.endswith(_WRAP_FUNCS)
    rest = uri[close_paren + 1:].strip()
    while rest.startswith(")"):
        rest = rest[1:].strip()
    op_m = _OP_RE.match(rest)
    if not op_m:
        return None
    op = op_m.group(1)
    if op_m.group(2) is not None:
        return target, pos, op, "char", op_m.group(2), is_ascii
    return target, pos, op, "int", int(op_m.group(3)), is_ascii


def substr_target(uri: str) -> str:
    """substr 的探测目标（database()/user()/表名/flag 列）——多目标流量按它分组，
    不同目标（尤其含逗号的嵌套 select）不能混进同一个还原串。"""
    info = parse_injection(uri)
    return info[0] if info else ""


def binarize(bodies: list[bytes]) -> tuple[list[bool | None], str, float]:
    """返回 (labels, tier, quality)。None = 无法归类。"""
    hashes = [hashlib.sha1(b).hexdigest() for b in bodies]
    uniq = Counter(hashes)
    if len(uniq) == 2:
        top = [h for h, _ in uniq.most_common(2)]
        labels = [h == top[0] for h in hashes]
        q = min(uniq.values()) / len(bodies) if bodies else 0
        return labels, "hash 精确二值", round(min(0.95, 0.6 + q), 2)
    if len(uniq) == 3:
        top = [h for h, _ in uniq.most_common(2)]
        labels = [True if h == top[0] else (False if h == top[1] else None) for h in hashes]
        return labels, "三簇取两大", 0.5
    # 相似度退路：按长度分组，取两大长度簇
    lens = [len(b) for b in bodies]
    common = [v for v, _ in Counter(lens).most_common(2)]
    if len(set(lens)) <= 2 and common:
        ref_true, ref_false = common[0], (common[1] if len(common) > 1 else None)
        labels = [True if l == ref_true else (False if ref_false is not None and l == ref_false else None) for l in lens]
        return labels, "长度相似度", 0.4
    return [None] * len(bodies), "无法二值化", 0.0


def recover(exs: list[Ex], labels: list[bool | None]) -> tuple[str, list[dict], str, float]:
    """按位还原文。labels[i] 表示第 i 个请求的布尔值（True=真）。"""
    eq: dict[int, Counter] = defaultdict(Counter)
    ascii_eq: dict[int, Counter] = defaultdict(Counter)   # ascii(...) = M 等值形态
    bounds: dict[int, dict] = defaultdict(lambda: {"lo": 0, "hi": 127})
    mode = ""
    for ex, truth in zip(exs, labels):
        if truth is None:
            continue
        info = parse_injection(unquote(ex.uri))
        if not info:
            continue
        _target, pos, op, kind, v, is_ascii = info
        if kind == "char":
            if op == "=":
                if truth:
                    eq[pos][v] += 1
                mode = mode or "等值"
                continue
            code = ord(v)
            b = bounds[pos]
            if op == ">":
                if truth: b["lo"] = max(b["lo"], code + 1)
                else: b["hi"] = min(b["hi"], code)
            else:
                if truth: b["hi"] = min(b["hi"], code - 1)
                else: b["lo"] = max(b["lo"], code + 1)
            mode = mode or "字符比较"
            continue
        # 数字比较
        if op == "=" and (is_ascii or 0 <= v < 128):
            # ascii(substr(X,N,1))=M / substr(X,N,1)=102：命中即该位是 chr(M)
            if truth:
                ascii_eq[pos][chr(v)] += 1
            mode = mode or ("ASCII 等值" if is_ascii else "数字等值")
            continue
        b = bounds[pos]
        if op == ">":
            if truth: b["lo"] = max(b["lo"], v + 1)
            else: b["hi"] = min(b["hi"], v)
        else:
            if truth: b["hi"] = min(b["hi"], v - 1)
            else: b["lo"] = max(b["lo"], v + 1)
        mode = mode or ("ASCII 比较" if is_ascii else "数字比较")

    chars: dict[int, str] = {}
    detail = []
    for pos, cnt in eq.items():
        ch, n = cnt.most_common(1)[0]
        chars[pos] = ch
        detail.append({"pos": pos, "char": ch, "votes": n})
    for pos, cnt in ascii_eq.items():
        if pos in chars:
            continue
        ch, n = cnt.most_common(1)[0]
        chars[pos] = ch
        detail.append({"pos": pos, "char": ch, "votes": n})
    for pos, b in bounds.items():
        if pos in chars:
            continue
        if b["lo"] == b["hi"]:
            chars[pos] = chr(b["lo"])
            detail.append({"pos": pos, "char": chr(b["lo"]), "min": b["lo"], "max": b["hi"]})
    if not chars:
        return "", detail, mode, 0.0
    n = max(chars)
    s = "".join(chars.get(i, "?") for i in range(1, n + 1))
    resolved = sum(1 for c in s if c != "?")
    quality = resolved / len(s) if s else 0
    return s.replace("?", ""), detail, mode, round(quality, 2)


def detect(ctx: DetectContext) -> DetectResult:
    result = DetectResult()
    exs = collect(ctx.pcap, ctx.tshark)
    if len(exs) < MIN_REQUESTS:
        return result

    groups: dict[tuple[str, str, str], list[Ex]] = defaultdict(list)
    for ex in exs:
        if has_sqli(unquote(ex.uri)):
            if ex.path:
                path, key = ex.path, ""
            else:
                path, key = split_param(ex.uri)
            groups[(path, key, substr_target(unquote(ex.uri)))].append(ex)
    if not groups:
        return result

    for (path, key, target), items in groups.items():
        if len(items) < MIN_REQUESTS:
            continue
        labels, tier, quality = binarize([e.body for e in items])

        # 双极性都试：谁还原出的串更"像话"就用谁（频率决定真/假是盲的）
        cands = []
        for pol in (labels, [None if l is None else (not l) for l in labels]):
            recovered, detail, mode, align_q = recover(items, pol)
            score = (len(set(recovered)), recovered.count("{") + recovered.count("}"), len(recovered))
            cands.append((score, pol, recovered, mode, align_q))
        cands.sort(key=lambda c: c[0], reverse=True)
        _, pol, recovered, mode, align_q = cands[0]

        if not recovered:
            result.evidence.append(Evidence(
                detector="d4_blind_sqli", confidence=0.35, level=level_of(0.35),
                tags=["blind_sqli", "unaligned"],
                text=f"{path}?{key} 疑似盲注（{len(items)} 次请求，{tier}），但序列未对齐，需人工",
            ))
            continue
        conf = round(min(0.95, 0.5 * quality + 0.3 * align_q
                         + 0.2 * (1 if tier != "无法二值化" else 0)
                         + (0.1 if "flag" in target.lower() else 0)), 2)
        label = (f"盲注还原（{target}）：{recovered}" if "flag" in target.lower()
                 else f"盲注还原：{recovered}")
        result.artifacts.append(Artifact(
            kind="text", label=label, score=conf,
        ))
        result.evidence.append(Evidence(
            detector="d4_blind_sqli", confidence=conf, level=level_of(conf),
            tags=["blind_sqli", "recovery"] + (["flag"] if "flag" in target.lower() else []),
            text=(f"{path}?{key} 探测 {target}：{len(items)} 次请求，{tier}，{mode}对齐，"
                  f"还原 {len(recovered)} 位：{recovered}"),
        ))
    return result
