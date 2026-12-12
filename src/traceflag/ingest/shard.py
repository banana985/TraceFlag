# -*- coding: utf-8 -*-
"""L1 按流哈希分片（两遍扫描，确定性装箱）。

设计文档 §6.1 / 评审组终审 #8：editcap 只能按包号范围切，做不到直接按流哈希切。
实现是两遍扫描：
  第一遍  tshark -T fields -e tcp.stream -e frame.number -e frame.len
          建（流 → 包号区间 + 字节数）映射
  第二遍  editcap -r <input> <output> <start>-<end>  按区间切片

分片装箱用 **按字节数降序的贪心（LPT）**，完全不依赖 hash()——
Python 的 hash() 受 PYTHONHASHSEED 影响、跨进程不可复现，
用它会做出「同样输入、不同分片」的不确定行为（M0 审验点）。

同一条会话必须落在同一片内；M0 只做映射与阈值判断，实际切片由
`--shard` 实验开关触发（阈值待 1GB 压测 spike 修正）。
"""
from __future__ import annotations


from .. import subproc
import os
import subprocess
from dataclasses import dataclass

SHARD_THRESHOLD_BYTES = 512 * 1024 * 1024  # 512MB，M0 spike 后按实测修正


@dataclass
class StreamStat:
    stream: str
    first: int
    last: int
    nbytes: int = 0


def should_shard(path: str, threshold: int = SHARD_THRESHOLD_BYTES) -> bool:
    return os.path.getsize(path) > threshold


def build_stream_stats(path: str, tshark: str = "tshark") -> dict[str, StreamStat]:
    """返回 {stream_id: StreamStat}（含包号区间与字节数）。"""
    try:
        out = subproc.run(
            [tshark, "-r", path, "-T", "fields",
             "-e", "tcp.stream", "-e", "frame.number", "-e", "frame.len"],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=1800, check=False,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return {}

    stats: dict[str, StreamStat] = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not parts[0].strip().isdigit():
            continue
        stream = parts[0].strip()
        try:
            number = int(parts[1])
        except ValueError:
            continue
        try:
            nbytes = int(parts[2]) if len(parts) > 2 and parts[2].strip() else 0
        except ValueError:
            nbytes = 0
        st = stats.get(stream)
        if st is None:
            stats[stream] = StreamStat(stream=stream, first=number, last=number, nbytes=nbytes)
        else:
            st.first = min(st.first, number)
            st.last = max(st.last, number)
            st.nbytes += nbytes
    return stats


def plan_shards(stats: dict[str, StreamStat], shards: int = 4) -> list[tuple[int, int]]:
    """确定性 LPT 装箱：字节多的流先放，放进当前最轻的桶。

    返回合并后的连续包号段列表（按起始包号排序）。
    """
    if not stats:
        return []
    buckets: list[list[StreamStat]] = [[] for _ in range(shards)]
    loads = [0] * shards
    for st in sorted(stats.values(), key=lambda s: (-s.nbytes, s.stream)):
        idx = min(range(shards), key=lambda i: (loads[i], i))
        buckets[idx].append(st)
        loads[idx] += st.nbytes

    spans: list[tuple[int, int]] = []
    for b in buckets:
        if b:
            spans.append((min(s.first for s in b), max(s.last for s in b)))
    spans.sort()
    merged: list[tuple[int, int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def cut(path: str, spans: list[tuple[int, int]], out_dir: str, editcap: str = "editcap") -> list[str]:
    """按包号区间切片，返回产物列表。M0 仅实验路径。"""
    os.makedirs(out_dir, exist_ok=True)
    outs: list[str] = []
    base = os.path.splitext(os.path.basename(path))[0]
    for i, (start, end) in enumerate(spans, 1):
        dst = os.path.join(out_dir, f"{base}.part{i:02d}.pcap")
        subproc.run([editcap, "-r", path, dst, f"{start}-{end}"], check=False)
        if os.path.exists(dst):
            outs.append(dst)
    return outs
