# -*- coding: utf-8 -*-
"""编排：L1 校验/探测 → L2 流式归一化 → L3 检测器 → L4 聚合 → JSON 结果。"""
from __future__ import annotations

import ctypes
import os
import sys
import tempfile
import time
from collections import Counter

from . import __version__
from .aggregate import flag_rules
from .detectors import d1_objects, d1_cross, d2_usb, d3_wifi, d4_blind_sqli, d5_tunnel, d_general
from .detectors.base import DetectContext, DetectResult
from .ingest import probe, shard, validate
from .models import Evidence, Flow, Hypothesis, level_of
from .normalize import tshark_adapter as adapter

OBJECT_PROTOCOLS = ("http", "ftp", "smb", "smtp")


def peak_mem_mb() -> float | None:
    """当前进程峰值工作集（Windows）；其他平台返回 None。"""
    if sys.platform != "win32":
        return None
    try:
        class PMC(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
            ]
        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        if psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return round(pmc.PeakWorkingSetSize / 1024 / 1024, 1)
    except Exception:
        return None
    return None


def flow_key(ev: dict) -> str:
    src, dst = ev.get("src"), ev.get("dst")
    if not src or not dst:
        return "non-ip"
    sport, dport = ev.get("sport") or "-", ev.get("dport") or "-"
    a, b = f"{src}:{sport}", f"{dst}:{dport}"
    return " -> ".join(sorted((a, b)))


def collect_flags(evidence) -> list[dict]:
    flags: dict[str, dict] = {}
    for ev in evidence:
        for f in flag_rules.scan_text(ev.text):
            flags.setdefault(f["value"], f)
    return sorted(flags.values(), key=lambda x: -x["confidence"])


def analyze(path: str, *, allow_mismatch: bool = False, tshark: str = "tshark",
            do_shard: bool = False, top_n: int = 20, workdir: str | None = None,
            run_detectors: bool = True) -> dict:
    t0 = time.perf_counter()
    tshark = adapter.find_tshark(tshark)
    info = validate.validate(path)
    # CI/测试环境开关：允许非随包 tshark（GitHub Actions 的 apt 版本不是 4.4.2）
    if not allow_mismatch and os.environ.get("TRACEFLAG_ALLOW_MISMATCH") == "1":
        allow_mismatch = True
    version = adapter.check_version(allow_mismatch, tshark)
    wireless = probe.probe_wireless(path, tshark=tshark)
    workdir = workdir or tempfile.mkdtemp(prefix="traceflag-")
    os.makedirs(workdir, exist_ok=True)

    protocols: Counter = Counter()
    streams: Counter = Counter()
    flows: dict[str, Flow] = {}
    packets = 0
    first_ts = last_ts = None
    parse_warnings: list[str] = []

    for ev in adapter.iter_packets(path, tshark, warnings=parse_warnings):
        packets += 1
        protocols[adapter.top_protocol(ev["protocols"])] += 1
        ts = ev["ts"]
        if ts is not None:
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
        if ev.get("stream") is not None:
            streams[str(ev["stream"])] += 1
        key = flow_key(ev)
        f = flows.get(key)
        if f is None:
            flows[key] = Flow(key=key)
            f = flows[key]
        f.observe(ts, ev["length"])

    shard_plan = None
    if do_shard and shard.should_shard(path):
        stats = shard.build_stream_stats(path, tshark)
        shard_plan = shard.plan_shards(stats)
    elif shard.should_shard(path):
        shard_plan = "pending"  # 超过阈值但未开 --shard：只标记

    # L3 检测器（M1：D1；M2：D4）
    det = DetectResult()
    if run_detectors:
        ctx = DetectContext(pcap=path, workdir=workdir, tshark=tshark,
                            protocols=dict(protocols), wireless=wireless)
        # D1：对象协议，或 webshell 流量（ek 把 POST 表单标成 urlencoded-form，
        # 不带 http 层名——菜刀类流量就卡在这道门上）
        if any(protocols.get(p, 0) for p in OBJECT_PROTOCOLS) \
                or protocols.get("urlencoded-form", 0) \
                or protocols.get("data-text-lines", 0):
            d1 = d1_objects.detect(ctx)
            det.artifacts.extend(d1.artifacts)
            det.evidence.extend(d1.evidence)
        # 跨协议关联（FTP/SMTP/ICMP 综合流量题）
        d1x = d1_cross.detect(ctx)
        det.artifacts.extend(d1x.artifacts)
        det.evidence.extend(d1x.evidence)
        d4 = d4_blind_sqli.detect(ctx)
        det.artifacts.extend(d4.artifacts)
        det.evidence.extend(d4.evidence)
        d5 = d5_tunnel.detect(ctx)
        det.artifacts.extend(d5.artifacts)
        det.evidence.extend(d5.evidence)
        # 通用兜底：不针对题型，提取所有协议字符串 + 通用解码 + flag 扫描
        dg = d_general.detect(ctx)
        det.artifacts.extend(dg.artifacts)
        det.evidence.extend(dg.evidence)
        # D2 USB HID：链路类型或协议栈里有 usb 才跑（自解析，不依赖 tshark 字段）
        if any(str(p).startswith("usb") for p in protocols) \
                or d2_usb.linktype_of(path) in d2_usb.USB_LINKTYPES:
            d2 = d2_usb.detect(ctx)
            det.artifacts.extend(d2.artifacts)
            det.evidence.extend(d2.evidence)
        if wireless:
            d3 = d3_wifi.detect(ctx)
            det.artifacts.extend(d3.artifacts)
            det.evidence.extend(d3.evidence)
        # 评审 P0-1：tshark 部分失败必须显式上报（低置信 + 人话档）
        for w in parse_warnings:
            det.evidence.append(Evidence(
                detector="l2_parse", confidence=0.3, level=level_of(0.3),
                text=f"低置信：解析不完整——{w[:300]}",
            ))

    # L4 聚合：题型判定 + flag 排行
    from .aggregate import hypotheses as agg
    det.artifacts.sort(key=lambda a: -a.score)
    det.evidence.sort(key=lambda e: -e.confidence)
    hyps = agg.classify(dict(protocols), wireless, det.artifacts, det.evidence)
    flags = agg.rank_flags(det.evidence)

    def sanitize_artifact(a):
        d = a.to_dict()
        if d.get("path"):
            d["path"] = os.path.basename(d["path"])  # 输出只留文件名，不泄露本机路径
        return d

    top_flows = sorted(flows.values(), key=lambda f: f.packets, reverse=True)[:top_n]
    elapsed = round(time.perf_counter() - t0, 2)

    return {
        "meta": {
            "tool": "traceflag",
            "version": __version__,
            "file": os.path.basename(info.path),  # 只留文件名，绝不泄露本机绝对路径
            "format": info.format,
            "size_bytes": info.size_bytes,
            "tshark_version": version,
            "wireless": wireless,
            "packets": packets,
            "duration_s": round(last_ts - first_ts, 3) if (first_ts and last_ts) else None,
            "elapsed_s": elapsed,
            "peak_mem_mb": peak_mem_mb(),
            "parse_warnings": parse_warnings,
            "shard_plan": shard_plan,
        },
        "summary": {
            "protocols": dict(protocols.most_common()),
            "top_streams": dict(streams.most_common(10)),
            "top_flows": [f.to_dict() for f in top_flows],
            "top_artifacts": [
                {"label": a.label, "kind": a.kind, "score": a.score}
                for a in det.artifacts[:10]
            ],
            "flag_candidates": [f["value"] for f in flags],
            "flag_detail": flags,
            "hypotheses": [
                {"kind": h.kind, "name": agg.TYPE_NAMES.get(h.kind, h.kind),
                 "score": h.score, "ambiguous": h.ambiguous}
                for h in hyps
            ],
        },
        "hypothesis": [h.to_dict() for h in hyps],
        "evidence": [e.to_dict() for e in det.evidence],
        "artifact_count": len(det.artifacts),
        "artifacts": [sanitize_artifact(a) for a in det.artifacts],
    }
