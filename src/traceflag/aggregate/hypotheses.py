# -*- coding: utf-8 -*-
"""L4 聚合推理：题型判定 + flag 候选排行。

输入：L2 协议统计 + L1 无线判断 + L3 各检测器产出。
输出：按分数排序的 Hypothesis（"这题考什么"）与 flag 候选（带来源与置信度）。
"""
from __future__ import annotations

from ..models import Evidence, Hypothesis, level_of

OBJECT_PROTOCOLS = ("http", "ftp", "smb", "smtp", "urlencoded-form", "data-text-lines")

TYPE_NAMES = {
    "d1_objects": "通用对象提取（HTTP/FTP/SMB/SMTP）",
    "d4_blind_sqli": "SQL 盲注还原",
    "d5_tunnel": "DNS / ICMP 隧道",
    "d3_wifi": "802.11 握手提取",
    "d2_usb": "USB HID 还原（键盘/鼠标）",
    "unknown": "未识别",
}


def _by_detector(evidence: list[Evidence], name: str) -> list[Evidence]:
    return [e for e in evidence if e.detector == name]


def _has_tag(evidence: list[Evidence], tag: str) -> bool:
    return any(tag in e.tags for e in evidence)


def classify(protocols: dict, wireless: bool, artifacts: list, evidence: list[Evidence]) -> list[Hypothesis]:
    """给出题型候选（按分数降序）。判断依赖结构化 tags，不用中文子串（评审 P1-7）。"""
    hyps: list[Hypothesis] = []

    # D1 通用对象提取
    obj_proto = sum(protocols.get(p, 0) for p in OBJECT_PROTOCOLS)
    if obj_proto:
        score = 0.35
        kinds = {a.kind for a in artifacts}
        if kinds & {"zip", "rar4", "rar5", "elf", "pe", "pdf", "java-serialized"}:
            score += 0.25
        d1_ev = _by_detector(evidence, "d1_objects")
        if any(e.confidence >= 0.6 for e in d1_ev):
            score += 0.2
        if _has_tag(d1_ev, "decode"):
            score += 0.1
        hyps.append(Hypothesis(kind="d1_objects", score=round(min(score, 0.95), 2),
                               evidence=d1_ev[:3]))

    # D4 SQL 盲注
    d4_ev = _by_detector(evidence, "d4_blind_sqli")
    if d4_ev:
        score = 0.55
        if _has_tag(d4_ev, "recovery"):
            score += 0.3
        if _has_tag(d4_ev, "unaligned"):
            score = 0.4
        hyps.append(Hypothesis(kind="d4_blind_sqli", score=round(min(score, 0.95), 2),
                               evidence=d4_ev[:3]))

    # D5 隧道
    d5_ev = _by_detector(evidence, "d5_tunnel")
    if d5_ev:
        score = 0.6
        if _has_tag(d5_ev, "recovery"):
            score += 0.25
        if _has_tag(d5_ev, "sequence_issue"):
            score -= 0.15
        hyps.append(Hypothesis(kind="d5_tunnel", score=round(max(0.3, min(score, 0.95)), 2),
                               evidence=d5_ev[:3]))

    # D3 无线：纳入 d3 证据置信度与哈希产物（评审 P1-8）
    d3_ev = _by_detector(evidence, "d3_wifi")
    if wireless or d3_ev:
        score = 0.45 if wireless else 0.3
        if any(e.confidence >= 0.7 for e in d3_ev):
            score += 0.3
        if any(a.kind == "hash" for a in artifacts):
            score += 0.15
        if _has_tag(d3_ev, "sae"):
            score += 0.05
        hyps.append(Hypothesis(kind="d3_wifi", score=round(min(score, 0.95), 2),
                               evidence=d3_ev[:3]))

    # D2 USB HID：有击键/轨迹还原才算命中；只有原始 dump 时压低分数
    d2_ev = _by_detector(evidence, "d2_usb")
    if d2_ev:
        score = 0.45
        if _has_tag(d2_ev, "recovery"):
            score += 0.2
        if _has_tag(d2_ev, "descriptor"):
            score += 0.2
        if _has_tag(d2_ev, "flag"):
            score += 0.15
        if _has_tag(d2_ev, "unverified"):
            score = 0.28
        hyps.append(Hypothesis(kind="d2_usb", score=round(min(score, 0.95), 2),
                               evidence=d2_ev[:3]))

    hyps.sort(key=lambda h: -h.score)
    if not hyps or hyps[0].score < 0.4:
        hyps.append(Hypothesis(kind="unknown", score=0.3, evidence=[]))
        hyps.sort(key=lambda h: -h.score)
    # 前两名接近时标 ambiguous，不假装确定（评审 P2-17）
    if len(hyps) >= 2 and hyps[0].kind != "unknown" \
            and abs(hyps[0].score - hyps[1].score) < 0.1:
        hyps[0].ambiguous = True
    return hyps


def rank_flags(evidence: list[Evidence]) -> list[dict]:
    """从证据里汇总 flag 候选，按"最高置信度 + 多来源一致性"排序。"""
    from . import flag_rules

    found: dict[str, dict] = {}
    for ev in evidence:
        for f in flag_rules.scan_text(ev.text):
            item = found.get(f["value"])
            if item is None:
                found[f["value"]] = {
                    "value": f["value"],
                    "score": float(f["confidence"]),
                    "detectors": {ev.detector},
                    "level": level_of(float(f["confidence"])),
                }
            else:
                item["score"] = max(item["score"], float(f["confidence"]))
                item["detectors"].add(ev.detector)
                item["level"] = level_of(item["score"])

    out = []
    for item in found.values():
        # 多检测器一致 → 小幅加权（同一 flag 被两处独立看到，可信度更高）
        bonus = 0.03 * (len(item["detectors"]) - 1)
        out.append({
            "value": item["value"],
            "score": round(min(0.99, item["score"] + bonus), 2),
            "detectors": sorted(item["detectors"]),
            "level": level_of(min(0.99, item["score"] + bonus)),
        })
    out.sort(key=lambda x: (-x["score"], x["value"]))
    return out
