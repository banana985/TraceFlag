# -*- coding: utf-8 -*-
"""L2 tshark 适配层：版本校验 + `-T ek` 流式解析。

设计文档 §6.1：运行时只认随包版本（4.4.2），版本不符时明确提示并退出，
不静默降级；golden file 的 3.6/4.0/4.2 快照只用于升级评估。

ek 输出实测要点（tshark 4.4.2）：
- 顶层 "timestamp" 是 epoch 毫秒字符串
- frame.frame_frame_time_epoch 是 ISO 字符串（不是浮点）
- frame.frame_frame_protocols 可能是字符串或列表（版本差异，两种都吃）
"""
from __future__ import annotations


from .. import subproc
import json
import subprocess
from collections import Counter
from datetime import datetime, timezone
from typing import Iterator

PINNED_TSHARK = "4.4.2"


class TsharkError(RuntimeError):
    pass


def find_tshark(explicit: str | None = None) -> str:
    """找 tshark：显式指定 > 环境变量 > 随包目录 > PATH。"""
    import os
    import shutil
    import sys

    if explicit and explicit != "tshark" and os.path.exists(explicit):
        return explicit
    env = os.environ.get("TRACEFLAG_TSHARK")
    if env and os.path.exists(env):
        return env
    roots = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        roots.append(meipass)
    roots.append(os.path.dirname(os.path.abspath(sys.executable)))
    roots.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    for root in roots:
        for cand in (os.path.join(root, "tshark", "tshark.exe"), os.path.join(root, "tshark.exe")):
            if os.path.exists(cand):
                return cand
    found = shutil.which("tshark")
    return found or "tshark"


def tshark_version(tshark: str = "tshark") -> str:
    try:
        out = subproc.run(
            [tshark, "-v"], capture_output=True, encoding="utf-8", errors="replace",
            timeout=30,
        ).stdout or ""
    except (OSError, subprocess.SubprocessError) as exc:
        raise TsharkError(f"无法执行 tshark：{exc}") from exc
    first = out.splitlines()[0] if out.strip() else ""
    # 形如：TShark (Wireshark) 4.4.2 (v4.4.2-0-g9947b17309f4)
    for token in first.replace("(", " ").replace(")", " ").split():
        if token[:1].isdigit() and token.count(".") >= 2:
            return token
    return "unknown"


def check_version(allow_mismatch: bool = False, tshark: str = "tshark") -> str:
    ver = tshark_version(tshark)
    if ver != PINNED_TSHARK and not allow_mismatch:
        raise TsharkError(
            f"tshark 版本不符：当前 {ver}，本项目只认随包版本 {PINNED_TSHARK}。\n"
            f"请使用随包 tshark；开发调试可加 --allow-tshark-mismatch 临时放行。"
        )
    return ver


# L2 只需要这 9 个字段（检测器各自跑自己的 tshark 查询，不依赖全量 JSON）。
# 用 -T fields 替代 -T ek：大包（260MB）从「输出 1322MB / 107s」降到「约 40MB / 8s」。
_FIELDS = (
    "frame.number", "frame.protocols", "frame.len", "frame.time_epoch",
    "ip.src", "ip.dst",
    "tcp.stream", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
)


def _int_or_zero(v: str) -> int:
    try:
        return int(v) if v else 0
    except ValueError:
        return 0


def iter_packets(path: str, tshark: str = "tshark", warnings: list | None = None) -> Iterator[dict]:
    """流式读 `tshark -T fields`，逐包 yield 精简事件（不整包驻留内存）。

    stderr 落到临时文件。评审 P0-1：rc!=0 时即使已解析出部分包，也必须上报
    （partial=True 计入 meta + 低置信证据），不能静默用残缺数据出结果。

    性能：早期版本用 `-T ek` 输出全量 JSON（260MB 包 → 1322MB 输出 / 107s），
    但 L2 只用 9 个字段；改 `-T fields` + `-n` 后同样数据约 8s。
    """
    import tempfile

    cmd = [tshark, "-r", path, "-T", "fields", "-n",
           "-E", "separator=\t", "-E", "occurrence=f"]
    for f in _FIELDS:
        cmd += ["-e", f]

    err = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
    proc = subproc.popen(
        cmd, stdout=subprocess.PIPE, stderr=err,
        encoding="utf-8", errors="replace", bufsize=1,
    )
    assert proc.stdout is not None
    seen = 0
    try:
        for line in proc.stdout:
            line = line.rstrip("\r\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < len(_FIELDS):
                parts += [""] * (len(_FIELDS) - len(parts))
            number, protocols, length, epoch, src, dst, stream, sport, dport, usport, udport = parts[:11]
            seen += 1
            try:
                ts = float(epoch) if epoch else None
            except ValueError:
                ts = None
            yield {
                "number": _int_or_zero(number),
                "ts": ts,
                "length": _int_or_zero(length),
                "protocols": protocols,
                "src": src or None,
                "dst": dst or None,
                "stream": stream or None,
                "sport": sport or usport or None,
                "dport": dport or udport or None,
            }
    finally:
        proc.stdout.close()
        rc = proc.wait()
        err.seek(0)
        tail = err.read().strip()
        err.close()
        if rc != 0:
            detail = tail[-500:] or "无 stderr 输出"
            if seen == 0:
                raise TsharkError(f"tshark 解析失败（退出码 {rc}）：{detail}")
            msg = f"tshark 退出码 {rc}，已解析 {seen} 包，结果可能不完整：{detail}"
            if warnings is not None:
                warnings.append(msg)


def _first(value):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _epoch_ms(rec: dict, frame: dict) -> float | None:
    raw = rec.get("timestamp")
    if raw is not None and str(raw).strip().isdigit():
        return int(raw) / 1000.0
    iso = _first(frame.get("frame_frame_time_epoch")) or _first(frame.get("frame_frame_time"))
    if iso:
        try:
            return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def extract(rec: dict, layers: dict) -> dict:
    frame = layers.get("frame", {})
    ip = layers.get("ip", {})
    tcp = layers.get("tcp", {})
    udp = layers.get("udp", {})
    protocols = _first(frame.get("frame_frame_protocols")) or ""
    try:
        length = int(_first(frame.get("frame_frame_len")) or 0)
    except (TypeError, ValueError):
        length = 0
    try:
        number = int(_first(frame.get("frame_frame_number")) or 0)
    except (TypeError, ValueError):
        number = 0
    return {
        "number": number,
        "ts": _epoch_ms(rec, frame),
        "length": length,
        "protocols": protocols,
        "src": _first(ip.get("ip_ip_src")),
        "dst": _first(ip.get("ip_ip_dst")),
        "stream": _first(tcp.get("tcp_tcp_stream")),
        "sport": _first(tcp.get("tcp_tcp_srcport")) or _first(udp.get("udp_udp_srcport")),
        "dport": _first(tcp.get("tcp_tcp_dstport")) or _first(udp.get("udp_udp_dstport")),
    }


def top_protocol(protocols: str) -> str:
    """eth:ethertype:ip:tcp:http → http（最高层协议）。"""
    if not protocols:
        return "unknown"
    if isinstance(protocols, (list, tuple)):
        protocols = protocols[0] if protocols else ""
    parts = [p for p in str(protocols).split(":") if p]
    return parts[-1] if parts else "unknown"


def protocol_distribution(events: Iterator[dict]) -> Counter:
    counter: Counter = Counter()
    for ev in events:
        counter[top_protocol(ev["protocols"])] += 1
    return counter
