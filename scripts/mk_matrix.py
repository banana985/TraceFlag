# -*- coding: utf-8 -*-
"""D4/D5 形态矩阵生成器：按「维度组合」造样本，不针对任何单一例题。

用法：
    python scripts/mk_matrix.py            # 生成到 samples/matrix/
    python scripts/mk_matrix.py --check    # 生成后跑 analyze，输出命中矩阵

设计原则：每个维度是一个变体，组合出 N 个独立样本；工具应该对「任何组合」都还原，
而不是只对参数里写死的那一个。回归时看矩阵命中率，而不看单点。
"""
from __future__ import annotations

import base64
import itertools
import os
import struct
import sys
import tempfile
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, "..", "samples", "matrix")

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"
CMAC, SMAC = b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x02"


# ---------- pcap 基础 ----------
def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv4(src, dst, payload, ident):
    total = 20 + len(payload)
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000, 64, 6, 0,
                      bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    hdr = hdr[:10] + struct.pack(">H", csum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(sport, dport, seq, ack, flags, payload, src, dst):
    hdr = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = bytes(map(int, src.split("."))) + bytes(map(int, dst.split("."))) + \
        struct.pack(">BBH", 0, 6, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload)
    hdr = hdr[:16] + struct.pack(">H", c) + hdr[18:]
    return hdr + payload


class Pcap:
    def __init__(self):
        self.frames = []
        self.ident = 1
        self.seq_c, self.seq_s = 1000, 5000
        self.t = 1000.0

    def add(self, payload: bytes, from_client=True, flags=0x18):
        if from_client:
            f = b"" + CMAC + SMAC + b"\x08\x00" + ipv4(
                CLIENT, SERVER,
                tcp(40000, 80, self.seq_c, self.seq_s, flags, payload, CLIENT, SERVER),
                self.ident)
            self.seq_c += len(payload)
        else:
            f = b"" + SMAC + CMAC + b"\x08\x00" + ipv4(
                SERVER, CLIENT,
                tcp(80, 40000, self.seq_s, self.seq_c, flags, payload, SERVER, CLIENT),
                self.ident)
            self.seq_s += len(payload)
        self.ident += 1
        self.frames.append((self.t, f))
        self.t += 0.01

    def handshake(self):
        self.add(b"", True, 0x02)
        self.add(b"", False, 0x12)
        self.add(b"", True, 0x10)

    def http_exchange(self, method, uri, body, resp_body: bytes):
        if method == "GET":
            req = (f"GET {uri} HTTP/1.1\r\nHost: {SERVER}\r\n"
                   f"User-Agent: sqlmap/1.7\r\n\r\n").encode()
        else:
            req = (f"POST {uri} HTTP/1.1\r\nHost: {SERVER}\r\n"
                   f"Content-Type: application/x-www-form-urlencoded\r\n"
                   f"Content-Length: {len(body)}\r\n\r\n").encode() + body.encode()
        self.add(req, True)
        resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: %d\r\n\r\n" % len(resp_body)) + resp_body
        self.add(resp, False)

    def save(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, data in self.frames:
                sec = int(ts)
                usec = int((ts - sec) * 1_000_000)
                f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
                f.write(data)


# ---------- D4 注入变体 ----------
def expr_for(variant: dict, pos: int, ch: str) -> str:
    """按维度组合出注入表达式。"""
    func = variant["func"]
    op = variant["op"]
    target = variant["target"]
    quoted = variant["quoted"]
    if func in ("substr", "substring", "mid"):
        core = f"{func}({target},{pos},1)"
    elif func == "left":
        core = f"left({target},{pos})"
    elif func == "right":
        core = f"right({target},{pos})"
    else:
        core = f"{func}(substr({target},{pos},1))"
    if op in (">", "<"):
        v = repr(ch) if quoted else str(ord(ch))
    else:
        v = f"'{ch}'" if quoted else str(ord(ch))
    return f"{core}{op}{v}"


def encode_uri(uri: str, enc: str) -> str:
    if enc == "plain":
        return uri
    if enc == "url":
        return uri.replace(" ", "%20").replace("'", "%27")
    if enc == "double_url":
        once = uri.replace(" ", "%20").replace("'", "%27")
        return once.replace("%", "%25")
    if enc == "base64":
        return base64.b64encode(uri.encode()).decode()
    return uri


def probe_sequence(v: dict, i: int, ch: str):
    """按比较符造探测序列：等值一次；比较造标准二分（否则数据本身不可还原）。"""
    if v["op"] == "=":
        return [(expr_for(v, i, ch), True),
                (expr_for(v, i, "zz"[(i % 2)]), False)]
    seq = []
    lo, hi = 32, 126
    code = ord(ch)
    func = v["func"]
    for _ in range(8):
        if lo > hi:
            break
        m = (lo + hi) // 2
        if func in ("ascii", "ord"):
            expr = f"{func}(substr({v['target']},{i},1))>{m}"
        else:
            expr = f"{func}({v['target']},{i},1)>'{chr(m)}'"
        truth = code > m
        seq.append((expr, truth))
        if truth:
            lo = m + 1
        else:
            hi = m - 1
    return seq


def build_sqli(variant: dict, flag: str, out: str) -> None:
    p = Pcap()
    p.handshake()
    target = variant["target"].format(flag=flag)
    v = dict(variant, target=target)
    for i, ch in enumerate(flag, 1):
        for expr, truth in probe_sequence(v, i, ch):
            resp = b"yes" if truth else b"no"
            if variant["inject"] == "post":
                p.http_exchange("POST", "/blind.php", f"id=1' and {expr}", resp)
            else:
                uri = f"/blind.php?id=1'%20and%20{urllib.parse.quote(expr)}"
                p.http_exchange("GET", encode_uri(uri, variant["enc"]), "", resp)
    # 补量到阈值以上（truth 必须按真实字符算，否则会污染第 1 位的 bounds）
    for k in range(12):
        ch = chr(ord("a") + k)
        expr = expr_for(v, 1, ch)
        truth = (flag[0] == ch) if v["op"] == "=" else (flag[0] > ch)
        uri = f"/blind.php?id=1'%20and%20{urllib.parse.quote(expr)}"
        p.http_exchange("GET", encode_uri(uri, variant["enc"]), "",
                        b"yes" if truth else b"no")
    p.save(out)


D4_MATRIX = {
    "func": ["substr", "substring", "mid", "ascii", "ord"],
    "op": ["=", ">"],
    "quoted": [True, False],
    "inject": ["get", "post"],
    "enc": ["plain", "url"],
    "target": ["flag", "(select flag from flag limit 0,1)"],
}


def gen_d4(flag="flag{d4_matrix_ok}"):
    os.makedirs(OUT_DIR, exist_ok=True)
    combos = []
    for i, combo in enumerate(itertools.product(
            D4_MATRIX["func"], D4_MATRIX["op"], D4_MATRIX["quoted"],
            D4_MATRIX["inject"], D4_MATRIX["enc"])):
        variant = dict(zip(("func", "op", "quoted", "inject", "enc"), combo))
        # target 只取常量/嵌套两种，轮流配
        variant["target"] = ("flag", "(select flag from flag limit 0,1)")[i % 2]
        name = (f"d4_{variant['func']}_{'gt' if variant['op'] == '>' else 'eq'}_"
                f"{'q' if variant['quoted'] else 'n'}_{variant['inject']}_{variant['enc']}_"
                f"{'nest' if 'select' in variant['target'] else 'plain'}.pcap")
        combos.append((variant, name))
    for variant, name in combos:
        build_sqli(variant, flag, os.path.join(OUT_DIR, name))
    print(f"D4 变体 {len(combos)} 个 → {OUT_DIR}")
    return combos


def main():
    flag = "flag{d4_matrix_ok}"
    gen_d4(flag)
    if "--check" in sys.argv:
        sys.path.insert(0, os.path.join(HERE, "..", "src"))
        os.environ.setdefault("TRACEFLAG_TSHARK",
                              os.path.join(HERE, "..", "dist", "TraceFlag", "tshark", "tshark.exe"))
        from traceflag.pipeline import analyze
        ok = 0
        rows = []
        for name in sorted(os.listdir(OUT_DIR)):
            if not name.startswith("d4_") or not name.endswith(".pcap"):
                continue
            r = analyze(os.path.join(OUT_DIR, name),
                        workdir=os.path.join(tempfile.gettempdir(), "tf-matrix"))
            cands = r["summary"]["flag_candidates"] or []
            hit = flag in cands
            ok += hit
            top = (r["summary"]["hypotheses"] or [{"kind": "-", "score": 0}])[0]
            rows.append((name, hit, top["kind"], top["score"], cands[:1]))
        print(f"\n=== D4 矩阵命中 {ok}/{len(rows)} ===")
        for name, hit, kind, score, first in rows:
            print(f"{'OK ' if hit else 'MISS'} {name[:58]:60s} {kind} {score} {first}")


if __name__ == "__main__":
    main()
