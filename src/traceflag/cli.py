# -*- coding: utf-8 -*-
"""命令行入口：`traceflag analyze <pcap> [--json]`

CLI 是第一公民（设计文档 §5.4）：`--json` 输出全量结构化结果，
Web UI 只是其上的可视化壳。
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys

from . import __version__
from .ingest.validate import IngestError
from .normalize.tshark_adapter import TsharkError
from .pipeline import analyze


def cmd_analyze(args: argparse.Namespace) -> int:
    try:
        result = analyze(
            args.pcap,
            allow_mismatch=args.allow_tshark_mismatch,
            tshark=args.tshark,
            do_shard=args.shard,
            top_n=args.top,
            workdir=args.workdir,
            run_detectors=not args.no_detect,
        )
    except (IngestError, TsharkError) as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 2

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"[已写出] {args.out}")

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        m, s = result["meta"], result["summary"]
        print(f"文件      {m['file']}  ({m['format']}, {m['size_bytes']} 字节)")
        print(f"包数      {m['packets']}   时长  {m['duration_s']} 秒   耗时 {m['elapsed_s']} 秒")
        print(f"tshark    {m['tshark_version']}   无线头  {'有' if m['wireless'] else '无'}")
        if m["peak_mem_mb"] is not None:
            print(f"内存峰值  {m['peak_mem_mb']} MB")
        print("协议分布  " + "  ".join(f"{k}:{v}" for k, v in s["protocols"].items()))
        hyps = s.get("hypotheses") or []
        if hyps:
            print("题型判定  " + "  ".join(f"{h['name']}({h['score']})" for h in hyps[:3]))
        if s["top_streams"]:
            print("TCP 流    " + "  ".join(f"#{k}({v}包)" for k, v in s["top_streams"].items()))
        if s["top_flows"]:
            f = s["top_flows"][0]
            print(f"最大会话  {f['key']}  {f['packets']} 包 / {f['bytes']} 字节")

        arts, evs = result["artifacts"], result["evidence"]
        if arts:
            print(f"\n对象      {len(arts)} 个（含解码产物）")
            for e in evs[:5]:
                print(f"  [{e['level']}] {e['text'][:100]}")
        flags = s.get("flag_candidates") or []
        if flags:
            print("\nflag 候选  " + "  ".join(flags[:5]))
        if not args.no_detect and m.get("shard_plan") is None:
            pass
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .web.server import serve
    serve(host=args.host, port=args.port, workdir=args.workdir or "",
          open_browser=args.open)
    return 0


def cmd_gui(args: argparse.Namespace) -> int:
    from .gui import run_gui
    run_gui(args.pcap)
    return 0


def cmd_self_check(args: argparse.Namespace) -> int:
    """自诊断：无 tshark 时打印降级模式与可用功能子集（评审 P1-11）。"""
    import os
    import shutil
    import sys

    from . import __version__
    from .normalize import tshark_adapter as adapter

    print(f"TraceFlag {__version__}")
    print(f"Python   {sys.version.split()[0]}")
    path = adapter.find_tshark(args.tshark)
    exists = os.path.exists(path) or bool(shutil.which(path))
    print(f"tshark   {path}")
    if exists:
        try:
            ver = adapter.tshark_version(path)
            flag = "[OK]" if ver == adapter.PINNED_TSHARK else "[WARN] 版本不符（仅调试可用）"
            print(f"版本     {ver}（期望 {adapter.PINNED_TSHARK}）{flag}")
        except Exception as exc:
            print(f"版本     读取失败：{exc}")
    else:
        print("状态     降级模式：未找到 tshark")
        print("         可用：L1 文件校验、D2 USB HID（自解析，不依赖 tshark）")
        print("         不可用：L2 解析、D1/D3/D4/D5（需要 tshark）")
    workdir = args.workdir or os.getcwd()
    try:
        os.makedirs(workdir, exist_ok=True)
        probe = os.path.join(workdir, ".traceflag_write_test")
        with open(probe, "w") as f:
            f.write("ok")
        os.remove(probe)
        print(f"工作目录 {workdir}（可写）")
    except OSError as exc:
        print(f"工作目录 {workdir}（不可写：{exc}）")
    from .detectors import d1_objects, d2_usb, d3_wifi, d4_blind_sqli, d5_tunnel  # noqa: F401
    print("检测器   D1 对象 / D2 USB HID / D3 802.11 / D4 盲注 / D5 隧道（五类齐）")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="traceflag", description="CTF 流量分析平台（M0/M1/M2 骨架）")
    p.add_argument("--version", action="version", version=f"traceflag {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="分析一个 pcap/pcapng")
    a.add_argument("pcap", help="抓包文件路径")
    a.add_argument("--json", action="store_true", help="输出全量 JSON（第一公民）")
    a.add_argument("--out", help="同时把 JSON 写入文件")
    a.add_argument("--top", type=int, default=20, help="保留前 N 条会话（默认 20）")
    a.add_argument("--workdir", help="对象/解码产物落地目录（默认系统临时目录）")
    a.add_argument("--no-detect", action="store_true", help="只跑 L1/L2，不跑检测器")
    a.add_argument("--shard", action="store_true", help="超过 512MB 时启用分片规划（实验）")
    a.add_argument("--allow-tshark-mismatch", action="store_true", help="允许非随包 tshark 版本（仅调试）")
    a.add_argument("--tshark", default="tshark", help="tshark 可执行文件路径")
    a.set_defaults(func=cmd_analyze)

    s = sub.add_parser("serve", help="启动本地 Web UI（默认 127.0.0.1:8790）")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8790)
    s.add_argument("--workdir", help="分析产物目录")
    s.add_argument("--open", action="store_true", help="启动后自动打开浏览器")
    s.set_defaults(func=cmd_serve)

    g = sub.add_parser("gui", help="启动桌面窗口（原生 GUI）")
    g.add_argument("pcap", nargs="?", help="可选：启动后直接分析这个 pcap")
    g.set_defaults(func=cmd_gui)

    sc = sub.add_parser("self-check", help="自诊断：环境、tshark、工作目录、可用检测器")
    sc.add_argument("--workdir", help="要检查的工作目录")
    sc.add_argument("--tshark", default="tshark")
    sc.set_defaults(func=cmd_self_check)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
