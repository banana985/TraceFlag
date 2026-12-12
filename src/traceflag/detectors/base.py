# -*- coding: utf-8 -*-
"""检测器接口（设计文档 §10.1）。

新增题型只需实现 `match()` 与 `detect()`，不改核心代码。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from ..models import Artifact, Evidence


@dataclass
class DetectContext:
    pcap: str
    workdir: str
    tshark: str = "tshark"
    protocols: dict[str, int] = field(default_factory=dict)
    wireless: bool = False


@dataclass
class DetectResult:
    artifacts: list[Artifact] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)


class Detector(Protocol):
    name: str
    cost: str  # "light" | "heavy"

    def match(self, ctx: DetectContext) -> float:
        ...

    def detect(self, ctx: DetectContext) -> DetectResult:
        ...
