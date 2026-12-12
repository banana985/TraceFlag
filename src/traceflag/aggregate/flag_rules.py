# -*- coding: utf-8 -*-
"""flag 候选正则（配置化，不 hardcode）。

规则文件 `rules/flag_patterns.json` 可编辑；找不到时用内置默认（与文件同内容）。
"""
from __future__ import annotations

import json
import os
import re

DEFAULT_RULES = {
    "patterns": [
        {"name": "flag_braces", "regex": r"flag\{[^}\r\n]{1,160}\}", "confidence": 0.95},
        {"name": "ctf_braces", "regex": r"CTF\{[^}\r\n]{1,160}\}", "confidence": 0.9},
        {"name": "fctf_braces", "regex": r"FCTF\{[^}\r\n]{1,160}\}", "confidence": 0.9},
        {"name": "key_braces", "regex": r"key\{[^}\r\n]{1,160}\}", "confidence": 0.8},
        {"name": "flag_dash", "regex": r"flag-[0-9a-zA-Z_]{8,64}", "confidence": 0.7},
    ]
}


def rules_path() -> str:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(here, "rules", "flag_patterns.json")


def load_rules(path: str | None = None) -> list[dict]:
    p = path or rules_path()
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("patterns"), list):
                return data["patterns"]
        except (OSError, json.JSONDecodeError):
            pass
    return DEFAULT_RULES["patterns"]


def scan_text(text: str, patterns: list[dict] | None = None) -> list[dict]:
    """返回 [{value, name, confidence}]，按置信度降序去重。"""
    pats = patterns or load_rules()
    found: dict[str, dict] = {}
    for p in pats:
        try:
            rx = re.compile(p["regex"])
        except re.error:
            continue
        for m in rx.finditer(text):
            value = m.group(0)
            if value not in found:
                found[value] = {"value": value, "name": p["name"], "confidence": p["confidence"]}
    return sorted(found.values(), key=lambda x: -x["confidence"])
