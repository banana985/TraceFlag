# -*- coding: utf-8 -*-
"""五实体模型（Flow / PacketRef / Artifact / Evidence / Hypothesis）

M0 只实现最小字段集，但字段名与设计文档 v0.4.2 §5.3 一致，后续检测器直接复用。
纯 dataclass，零第三方依赖。
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class PacketRef:
    """对原始包的轻量引用：文件 + 包序号 + 时间戳。"""
    file: str
    number: int
    ts: float | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Flow:
    """一条双向会话（M0 以五元组键聚合）。"""
    key: str
    packets: int = 0
    bytes: int = 0
    first_ts: float | None = None
    last_ts: float | None = None

    def observe(self, ts: float | None, nbytes: int = 0) -> None:
        self.packets += 1
        self.bytes += nbytes
        if ts is not None:
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Artifact:
    """从流量里还原出的实体（文件/文本/凭据/证书/轨迹图）。"""
    kind: str
    label: str
    sha256: str = ""
    path: str = ""
    score: float = 0.0
    refs: list[PacketRef] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["refs"] = [r.to_dict() for r in self.refs]
        return d


@dataclass
class Evidence:
    """一条可解释的判断依据。level 是人话档：高 / 中 / 需人工确认。

    tags 是结构化标签（如 decode / handshake / recovery），下游按标签判断，
    不要用中文子串匹配（评审 P1-7）。
    """
    detector: str
    confidence: float
    level: str
    text: str
    tags: list[str] = field(default_factory=list)
    packet_refs: list[PacketRef] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["packet_refs"] = [r.to_dict() for r in self.packet_refs]
        return d


@dataclass
class Hypothesis:
    """对"这题考什么"的假设。ambiguous=True 表示前两名分数接近，不能武断。"""
    kind: str
    score: float
    ambiguous: bool = False
    evidence: list[Evidence] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["evidence"] = [e.to_dict() for e in self.evidence]
        return d


def level_of(confidence: float) -> str:
    """置信度 → 人话档（与设计文档 §6.5 口径一致）。"""
    if confidence >= 0.8:
        return "高"
    if confidence >= 0.5:
        return "中"
    return "需人工确认"
