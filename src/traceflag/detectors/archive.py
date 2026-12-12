# -*- coding: utf-8 -*-
"""ZIP 解包（D1 嵌套用）：逐条目弱口令 + zip bomb / zip slip 防护。

安全约束（设计文档 §9，按评审 P0-2/P0-3 修订）：
- **按实际解出字节累计**，超过 200MB 立即中止（不信任 ZIP 头里声明的 file_size）；
- 压缩比 > 200 且总量 > 5MB 判定为炸弹，不解；
- 条目路径一律取 basename，拒绝 `..`、绝对路径、盘符；**`:` 拦的是 NTFS ADS（file.txt:stream）**，
  不是路径分隔符——注释固化，防止后人当 bug 删掉；
- 加密条目**逐条尝试弱口令**，失败条目单独标记，不因首个条目失败就判全盘加密。
"""
from __future__ import annotations

import io
import os
import zipfile

MAX_UNCOMPRESSED = 200 * 1024 * 1024   # 单次解压总量 200MB（实际字节）
MAX_RATIO = 200                         # 压缩比阈值
BOMB_MIN_SIZE = 5 * 1024 * 1024         # 小于这个体积不做炸弹判定

# 常见弱口令（CTF 题高频），不做字典攻击，只试固定小表
WEAK_PASSWORDS = ["", "123456", "password", "1234", "flag", "ctf", "admin",
                  "root", "qwerty", "infected", "flag123", "111111"]


class ZipSkip(Exception):
    """解包被安全策略拒绝。"""


def safe_name(name: str) -> str | None:
    """zip slip 防护：只留 basename，拒绝穿越/绝对路径/ADS。"""
    if not name or name.endswith("/"):
        return None
    if name.startswith("/") or ":" in name or ".." in name.split("/"):
        # 注意：":" 拦截的是 NTFS 备用数据流（如 evil.txt:payload），
        # 不是路径分隔符，别当 bug 删掉。
        return None
    base = os.path.basename(name)
    return base or None


def _declared_total(zf: zipfile.ZipFile) -> int:
    return sum(i.file_size for i in zf.infolist() if not i.is_dir())


def open_zip(data: bytes) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        raise ZipSkip(f"不是有效 ZIP：{exc}") from exc
    declared = _declared_total(zf)
    if declared > MAX_UNCOMPRESSED:
        zf.close()
        raise ZipSkip(f"声明解压总量 {declared} 超过上限")
    if declared > BOMB_MIN_SIZE and data and declared / len(data) > MAX_RATIO:
        zf.close()
        raise ZipSkip(f"压缩比异常（声明 {declared}/{len(data)}），疑似 zip 炸弹")
    return zf


def _read_limited(zf: zipfile.ZipFile, entry: zipfile.ZipInfo, pwd: bytes | None,
                  max_bytes: int) -> tuple[bytes | None, str]:
    """流式限量读（评审 P1：不信任 ZIP 头声明的 file_size）。

    zf.read() 会先整条读进内存再返回，声明值造假时能直接把内存吃满；
    这里按 64KB 分块累计，超过上限立刻中止。
    """
    chunks: list[bytes] = []
    total = 0
    with zf.open(entry, pwd=pwd) as fh:
        while True:
            chunk = fh.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ZipSkip(
                    f"{entry.filename}：实际解压超过 {max_bytes} 字节"
                    f"（声明 {entry.file_size}），疑似伪造声明值的炸弹"
                )
            chunks.append(chunk)
    return b"".join(chunks), ""


def read_entry(zf: zipfile.ZipFile, entry: zipfile.ZipInfo,
               max_bytes: int = MAX_UNCOMPRESSED) -> tuple[bytes | None, str]:
    """读一个条目：非加密直接读；加密逐口令尝试。返回 (数据|None, 失败原因)。

    一律走 `_read_limited` 流式限量读，解压后不再信任声明值。
    """
    try:
        if not entry.flag_bits & 0x1:
            data, why = _read_limited(zf, entry, None, max_bytes)
            return data, why
        for pwd in WEAK_PASSWORDS[1:]:
            try:
                data, why = _read_limited(zf, entry, pwd.encode(), max_bytes)
                if data is not None:
                    return data, ""
            except (RuntimeError, zipfile.BadZipFile, ValueError):
                continue
        return None, "弱口令未命中"
    except (RuntimeError, zipfile.BadZipFile, ValueError) as exc:
        return None, f"读取失败：{exc}"


def extract_entries(data: bytes, limit_entries: int = 50,
                    max_total: int = MAX_UNCOMPRESSED) -> tuple[list[tuple[str, bytes]], list[str]]:
    """解出 ([(安全文件名, 内容)], [失败条目])。

    安全策略拒绝时抛 ZipSkip；加密条目失败的单独进 failures，不整体判失败。
    """
    zf = open_zip(data)
    out: list[tuple[str, bytes]] = []
    failures: list[str] = []
    total = 0
    try:
        for entry in zf.infolist():
            if entry.is_dir():
                continue
            name = safe_name(entry.filename)
            if not name:
                continue  # zip slip / ADS 条目直接跳过
            payload, why = read_entry(zf, entry)
            if payload is None:
                failures.append(f"{name}（{why}）")
                continue
            total += len(payload)
            if total > max_total:
                # 按实际字节判定，防「声明值造假」的炸弹
                raise ZipSkip(f"实际解压量超过上限（>{max_total} 字节），已中止")
            out.append((name, payload))
            if len(out) >= limit_entries:
                break
    finally:
        zf.close()
    return out, failures
