# -*- coding: utf-8 -*-
"""D2 USB HID 还原（自解析 USBPcap / usbmon，报告描述符驱动）。

设计口径（对应设计文档 §6.3 与 v0.4 评审"错的输出比没输出更伤"）：

1. **只认结构明确的抓包**：USBPcap(linktype 249)、usbmon(189/220)；其它链路直接返回空。
2. **先做枚举重建**：device / config（含接口与端点）/ HID(0x21) / report descriptor(0x22)
   全部按 bus+dev 归堆；报告描述符只在该设备那次 GET_DESCRIPTOR 的完成帧里出现。
3. **键盘**：descriptor 驱动（modifier 位 + 键码数组 + Shift 映射），按住去重；
   缺 descriptor 但接口 protocol=1 时走 boot 协议并按"未验证"降级。
4. **鼠标**：descriptor 驱动取 buttons/X/Y/Wheel，累积位移；有按键笔画时落 SVG 轨迹。
5. **看不懂就明说**：布局未知只导出原始 dump（低置信），绝不硬套偏移瞎猜。

不依赖 tshark：EAPOL 那种"tshark 字段不全"的情况在 USB 上更明显
（report descriptor 根本没有稳定字段），所以 D2 与 D3 一样自解析。
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

from ..aggregate import flag_rules
from ..models import Artifact, Evidence, level_of
from .base import DetectContext, DetectResult

LINK_USBPCAP = 249
LINK_USB_LINUX = 189
LINK_USB_LINUX_MMAPPED = 220
USB_LINKTYPES = (LINK_USBPCAP, LINK_USB_LINUX, LINK_USB_LINUX_MMAPPED)

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

XFER_INTERRUPT = 1
XFER_CONTROL = 2
XFER_BULK = 3

MAX_FRAMES = 600_000        # 单文件帧上限，防超大包拖死
MAX_REPORTS = 200_000       # 单设备 HID 报告上限
MAX_DUMP_LINES = 200        # 原始 dump 最多写多少行
MIN_REPORTS = 3             # 少于 3 条报告不做结论

# 标准 HID 键码（usage page 0x07）→ 字符
USAGE_CHAR = {
    0x04: "a", 0x05: "b", 0x06: "c", 0x07: "d", 0x08: "e", 0x09: "f", 0x0A: "g",
    0x0B: "h", 0x0C: "i", 0x0D: "j", 0x0E: "k", 0x0F: "l", 0x10: "m", 0x11: "n",
    0x12: "o", 0x13: "p", 0x14: "q", 0x15: "r", 0x16: "s", 0x17: "t", 0x18: "u",
    0x19: "v", 0x1A: "w", 0x1B: "x", 0x1C: "y", 0x1D: "z",
    0x1E: "1", 0x1F: "2", 0x20: "3", 0x21: "4", 0x22: "5", 0x23: "6", 0x24: "7",
    0x25: "8", 0x26: "9", 0x27: "0",
    0x28: "\n", 0x29: "", 0x2A: "\b", 0x2B: "\t", 0x2C: " ", 0x2D: "-", 0x2E: "=",
    0x2F: "[", 0x30: "]", 0x31: "\\", 0x32: "#", 0x33: ";", 0x34: "'", 0x35: "`",
    0x36: ",", 0x37: ".", 0x38: "/", 0x64: "<",
}
SHIFT_CHAR = {
    "1": "!", "2": "@", "3": "#", "4": "$", "5": "%", "6": "^", "7": "&", "8": "*",
    "9": "(", "0": ")", "-": "_", "=": "+", "[": "{", "]": "}", "\\": "|",
    ";": ":", "'": '"', "`": "~", ",": "<", ".": ">", "/": "?",
}

PAGE_GENERIC = 0x01
PAGE_KEYBOARD = 0x07
PAGE_BUTTON = 0x09

USAGE_X, USAGE_Y, USAGE_WHEEL = 0x30, 0x31, 0x38


# ------------------------------------------------------------------ 抓包读取

def linktype_of(path: str) -> int | None:
    """快速嗅探链路类型（只看文件头，不整包扫描）。"""
    try:
        with open(path, "rb") as f:
            head = f.read(28)
    except OSError:
        return None
    if len(head) >= 24 and head[:4] in PCAP_MAGICS:
        endian = PCAP_MAGICS[head[:4]][0]
        return struct.unpack(endian + "I", head[20:24])[0]
    return None  # pcapng 需要读 IDB，交给完整解析


def iter_capture(path: str):
    """yield (linktype, ts, raw)；支持 pcap 与 pcapng（大小端）。"""
    with open(path, "rb") as f:
        head = f.read(4)
        if head in PCAP_MAGICS:
            yield from _iter_pcap(f, head)
        elif head == PCAPNG_MAGIC:
            yield from _iter_pcapng(f)


def _iter_pcap(f, head: bytes):
    endian, divisor = PCAP_MAGICS[head]
    rest = f.read(20)
    if len(rest) < 20:
        return
    linktype = struct.unpack(endian + "I", rest[16:20])[0]
    for _ in range(MAX_FRAMES):
        rh = f.read(16)
        if len(rh) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", rh)
        data = f.read(incl)
        if len(data) < incl:
            return
        yield linktype, sec + frac / divisor, data


def _iter_pcapng(f):
    f.seek(0)
    head = f.read(12)
    if len(head) < 12 or head[:4] != PCAPNG_MAGIC:
        return
    # 字节序标记 0x1A2B3C4D
    endian = "<" if head[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    f.seek(0)
    linktypes: dict[int, int] = {}
    seen = 0
    while seen < MAX_FRAMES:
        bh = f.read(8)
        if len(bh) < 8:
            return
        btype, blen = struct.unpack(endian + "II", bh)
        if blen < 12 or blen > 64 * 1024 * 1024:
            return
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            return
        seen += 1
        if btype == 1 and len(body) >= 8:                       # IDB
            linktype = struct.unpack(endian + "H", body[0:2])[0]
            linktypes[len(linktypes)] = linktype
        elif btype == 6 and len(body) >= 20:                    # EPB
            iface, tsh, tsl, caplen, _orig = struct.unpack(endian + "IIIII", body[0:20])
            data = body[20:20 + caplen]
            ts = ((tsh << 32) | tsl) / 1_000_000.0
            yield linktypes.get(iface, -1), ts, data
        elif btype == 3 and len(body) >= 4:                     # SPB
            origlen = struct.unpack(endian + "I", body[0:4])[0]
            yield linktypes.get(0, -1), 0.0, body[4:4 + origlen]


# ------------------------------------------------------------------ 记录解析

@dataclass
class UsbRecord:
    bus: int
    dev: int
    ep: int
    xfer: int
    in_dir: bool
    data: bytes
    setup: bytes = b""
    ts: float | None = None


def _parse_usbpcap(raw: bytes) -> UsbRecord | None:
    if len(raw) < 27:
        return None
    hlen = struct.unpack("<H", raw[0:2])[0]
    if hlen < 27 or hlen > len(raw):
        return None
    info = raw[16]
    bus, dev = struct.unpack("<HH", raw[17:21])
    ep = raw[21]
    xfer = raw[22]
    dlen = struct.unpack("<I", raw[23:27])[0]
    data = raw[hlen:hlen + dlen] if dlen else b""
    setup = data if (xfer == XFER_CONTROL and not info & 1 and len(data) >= 8) else b""
    return UsbRecord(bus=bus, dev=dev, ep=ep, xfer=xfer,
                     in_dir=bool(info & 1), data=data, setup=setup)


def _parse_usbmon(raw: bytes, mmapped: bool) -> UsbRecord | None:
    """usbmon：完成事件('C')带数据，提交事件('S')带 setup。"""
    hdr = 64 if mmapped else 48
    if len(raw) < hdr:
        return None
    etype = chr(raw[8]) if raw[8] else "?"
    xfer = raw[9]
    ep = raw[10]
    dev = raw[11]
    bus = struct.unpack("<H", raw[12:14])[0]
    len_cap = struct.unpack("<I", raw[36:40])[0]
    data = raw[hdr:hdr + min(len_cap, len(raw) - hdr)]
    setup = raw[40:48] if (xfer == XFER_CONTROL and etype == "S") else b""
    return UsbRecord(bus=bus, dev=dev, ep=ep, xfer=xfer,
                     in_dir=bool(ep & 0x80), data=data, setup=setup)


def iter_usb_records(path: str):
    """统一成 UsbRecord 流。

    usbmon 的 setup 在提交事件('S')里、数据在完成事件('C')里，
    两个事件都原样交出去，由 collect_devices 按方向配对。
    """
    for linktype, ts, raw in iter_capture(path):
        if linktype == LINK_USBPCAP:
            rec = _parse_usbpcap(raw)
        elif linktype in (LINK_USB_LINUX, LINK_USB_LINUX_MMAPPED):
            rec = _parse_usbmon(raw, linktype == LINK_USB_LINUX_MMAPPED)
        else:
            continue
        if rec:
            rec.ts = ts
            yield rec


# ------------------------------------------------------------------ 枚举重建

@dataclass
class Iface:
    number: int
    cls: int = 0
    proto: int = 0
    report_len: int | None = None


@dataclass
class Device:
    bus: int
    dev: int
    ifaces: dict[int, Iface] = field(default_factory=dict)
    ep_iface: dict[int, int] = field(default_factory=dict)
    report_desc: dict[int, bytes] = field(default_factory=dict)
    reports: dict[int, list[bytes]] = field(default_factory=dict)   # ep → 报告
    warnings: list[str] = field(default_factory=list)


def _parse_config(data: bytes) -> tuple[dict[int, Iface], dict[int, int]]:
    """走一遍 config 描述符：接口（含 class/proto）+ 端点→接口映射 + HID 报告长度。"""
    ifaces: dict[int, Iface] = {}
    ep_iface: dict[int, int] = {}
    i = 0
    cur: int | None = None
    while i + 2 <= len(data):
        blen, btype = data[i], data[i + 1]
        if blen < 2 or i + blen > len(data):
            break
        body = data[i + 2:i + blen]
        if btype == 0x04 and len(body) >= 7:          # interface
            num = body[0]
            cur = num
            ifaces[num] = Iface(number=num, cls=body[3], proto=body[5])
        elif btype == 0x21 and cur is not None and len(body) >= 6:   # HID
            count = body[3]
            # HID 描述符后面跟 num_descriptors 个 (type,length) 对
            for k in range(count):
                off = 4 + k * 3
                if off + 2 < len(body) and body[off] == 0x22:
                    ifaces[cur].report_len = body[off + 1] | (body[off + 2] << 8)
        elif btype == 0x05 and cur is not None and len(body) >= 5:   # endpoint
            ep_iface[body[0]] = cur
        i += blen
    return ifaces, ep_iface


def _signed(value: int, bits: int) -> int:
    if bits and value & (1 << (bits - 1)):
        return value - (1 << bits)
    return value


# ------------------------------------------------------------------ 报告描述符

@dataclass
class HidField:
    report_id: int
    offset: int      # 位偏移
    size: int        # 单个单元位宽
    count: int
    page: int
    usages: list[int]
    constant: bool
    variable: bool


def parse_report_descriptor(buf: bytes) -> tuple[list[HidField], bool]:
    """解析 HID 报告描述符 → (输入字段列表, 是否使用 Report ID)。"""
    fields: list[HidField] = []
    if not buf:
        return fields, False
    page = 0
    report_id = 0
    size = 0
    count = 0
    usages: list[int] = []
    usage_min = usage_max = None
    cursor: dict[int, int] = {}
    uses_id = False
    i = 0
    n = len(buf)
    while i < n:
        prefix = buf[i]
        bsize = prefix & 0x03
        btype = (prefix >> 2) & 0x03
        btag = (prefix >> 4) & 0x0F
        nbytes = 4 if bsize == 3 else bsize
        raw = buf[i + 1:i + 1 + nbytes]
        if len(raw) < nbytes:
            break
        val = int.from_bytes(raw, "little") if nbytes else 0
        i += 1 + nbytes
        if btype == 1:              # global
            if btag == 0x0:
                page = val
            elif btag == 0x7:       # Report Size
                size = val
            elif btag == 0x8:       # Report ID
                report_id = val
                uses_id = uses_id or val != 0
            elif btag == 0x9:       # Report Count
                count = val
        elif btype == 2:            # local
            if btag == 0x0:
                usages.append(val)
            elif btag == 0x1:
                usage_min = val
            elif btag == 0x2:
                usage_max = val
        elif btype == 0 and btag == 0x8:    # main: Input
            expanded = list(usages)
            if not expanded and usage_min is not None and usage_max is not None \
                    and usage_max >= usage_min and usage_max - usage_min < 256:
                expanded = list(range(usage_min, usage_max + 1))
            off = cursor.get(report_id, 0)
            fields.append(HidField(
                report_id=report_id, offset=off, size=size, count=count, page=page,
                usages=expanded, constant=bool(val & 1), variable=bool(val & 2),
            ))
            cursor[report_id] = off + size * count
            usages = []
            usage_min = usage_max = None
        elif btype == 0:            # 其它 main（Output/Feature/Collection）
            usages = []
            usage_min = usage_max = None
    return fields, uses_id


def _bits(data: bytes, off: int, size: int) -> int | None:
    value = 0
    for k in range(size):
        idx = off + k
        if idx >> 3 >= len(data):
            return None
        value |= ((data[idx >> 3] >> (idx & 7)) & 1) << k
    return value


def _payload(rec: bytes, uses_id: bool) -> bytes:
    return rec[1:] if uses_id and len(rec) > 1 else rec


# ------------------------------------------------------------------ 键盘还原

def _char_of(usage: int, shift: bool) -> str:
    base = USAGE_CHAR.get(usage)
    if base is None:
        return ""
    if shift:
        if base in SHIFT_CHAR:
            return SHIFT_CHAR[base]
        return base.upper()
    return base


def _key_layout(fields: list[HidField]) -> tuple[list[HidField], list[HidField]]:
    """挑出 (modifier 位字段, 键码数组字段)。"""
    mods = [f for f in fields if f.page == PAGE_KEYBOARD and f.variable and not f.constant
            and f.usages and all(0xE0 <= u <= 0xE7 for u in f.usages)]
    keys = [f for f in fields if f.page == PAGE_KEYBOARD and not f.variable
            and not f.constant and f.count >= 1]
    return mods, keys


def decode_keyboard(reports: list[bytes], fields: list[HidField],
                    uses_id: bool, boot: bool) -> tuple[str, int, list[str]]:
    """返回 (文本, 按键次数, 备注)。"""
    notes: list[str] = []
    mods, keys = _key_layout(fields) if fields else ([], [])
    text: list[str] = []
    presses = 0
    prev: list[int] = []

    for rep in reports[:MAX_REPORTS]:
        if boot and len(rep) < 3:
            continue
        if fields and keys:
            payload = _payload(rep, uses_id)
            shift = False
            for f in mods:
                for k in range(f.count):
                    bit = _bits(payload, f.offset + k * f.size, f.size)
                    if bit and f.usages[k] in (0xE1, 0xE5):
                        shift = True
            codes: list[int] = []
            for k in range(keys[0].count):
                v = _bits(payload, keys[0].offset + k * keys[0].size, keys[0].size)
                if v:
                    codes.append(v)
        elif boot:
            shift = bool(rep[0] & 0x22)
            codes = [b for b in rep[2:8] if b]
        else:
            notes.append("布局未知")
            return "".join(text), presses, notes

        fresh = [c for c in codes if c not in prev]
        for code in fresh:
            if code == 0x01:          # ErrorRollOver
                notes.append("检测到按键溢出（ErrorRollOver），可能有丢键")
                continue
            ch = _char_of(code, shift)
            if ch:
                text.append(ch)
                presses += 1
        prev = [c for c in codes if c]
    return "".join(text), presses, notes


# ------------------------------------------------------------------ 鼠标还原

def _locate(fields: list[HidField], page: int, usage: int) -> tuple[HidField | None, int]:
    """在输入字段里定位某个 usage 的位偏移（同一字段可能塞多个 usage）。"""
    for f in fields:
        if f.page != page or not f.variable or f.constant:
            continue
        if usage in f.usages:
            return f, f.offset + f.usages.index(usage) * f.size
    return None, 0


def _mouse_layout(fields: list[HidField]) -> dict[str, tuple[HidField, int]] | None:
    axes: dict[str, tuple[HidField, int]] = {}
    for name, usage in (("x", USAGE_X), ("y", USAGE_Y), ("wheel", USAGE_WHEEL)):
        f, off = _locate(fields, PAGE_GENERIC, usage)
        if f:
            axes[name] = (f, off)
    if "x" not in axes or "y" not in axes:
        return None
    buttons = [f for f in fields
               if f.page == PAGE_BUTTON and f.variable and not f.constant
               and set(f.usages) & set(range(1, 9))]
    axes["buttons"] = (buttons[0], buttons[0].offset) if buttons else (None, 0)  # type: ignore[assignment]
    return axes


def decode_mouse(reports: list[bytes], fields: list[HidField], uses_id: bool,
                 boot: bool) -> tuple[list[tuple[int, int, int]], int, int, list[str]]:
    """返回 (轨迹点[(x,y,button)], 总位移, 滚轮, 备注)。"""
    notes: list[str] = []
    if not fields and not boot:
        return [], 0, 0, ["布局未知"]
    axes = _mouse_layout(fields) if fields else None
    if fields and axes is None:
        return [], 0, 0, ["报告描述符里找不到 X/Y 轴"]

    x = y = 0
    wheel = 0
    moved = 0
    points: list[tuple[int, int, int]] = []

    for rep in reports[:MAX_REPORTS]:
        if axes:
            xf, xoff = axes["x"]
            yf, yoff = axes["y"]
            payload = _payload(rep, uses_id)
            vx = _bits(payload, xoff, xf.size)
            vy = _bits(payload, yoff, yf.size)
            if vx is None or vy is None:
                notes.append("有报告长度不足，未能全部解码")
                continue
            dx, dy = _signed(vx, xf.size), _signed(vy, yf.size)
            wheel_delta = 0
            if "wheel" in axes:
                wf, woff = axes["wheel"]
                vw = _bits(payload, woff, wf.size)
                if vw is not None:
                    wheel_delta = _signed(vw, wf.size)
            btn = 0
            bf, _boff = axes["buttons"]
            if bf is not None:
                for k in range(bf.count):
                    if _bits(payload, bf.offset + k * bf.size, bf.size):
                        btn |= 1 << k
            x += dx
            y += dy
            moved += abs(dx) + abs(dy)
            wheel += wheel_delta
            points.append((x, y, btn))
            continue

        if boot:
            if len(rep) < 3:
                continue
            btn = rep[0] & 0x07
            dx = _signed(rep[1], 8)
            dy = _signed(rep[2], 8)
            x += dx
            y += dy
            moved += abs(dx) + abs(dy)
            if len(rep) > 3:
                wheel += _signed(rep[3], 8)
            points.append((x, y, btn))
    return points, moved, wheel, notes


def write_trace_svg(path: str, points: list[tuple[int, int, int]], scale: int = 3) -> bool:
    """把鼠标轨迹写成 SVG（笔画按"按下/抬起"切开，长跳当提笔）。"""
    if len(points) < 5:
        return False
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    minx, maxx = min(xs), max(xs)
    miny, maxy = min(ys), max(ys)
    pad = 20
    w = max(1, (maxx - minx) * scale + pad * 2)
    h = max(1, (maxy - miny) * scale + pad * 2)

    def tx(v):
        return (v - minx) * scale + pad

    def ty(v):
        return (v - miny) * scale + pad

    strokes: list[list[tuple[int, int]]] = []
    cur: list[tuple[int, int]] = []
    prev = points[0]
    for p in points:
        if cur and ((p[0] - prev[0]) ** 2 + (p[1] - prev[1]) ** 2) > 60 ** 2:
            if len(cur) > 1:
                strokes.append(cur)
            cur = []
        cur.append((tx(p[0]), ty(p[1])))
        prev = p
    if len(cur) > 1:
        strokes.append(cur)
    if not strokes:
        return False

    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
             f'viewBox="0 0 {w} {h}"><rect width="100%" height="100%" fill="#ffffff"/>']
    for stroke in strokes:
        pts = " ".join(f"{a},{b}" for a, b in stroke)
        parts.append(f'<polyline points="{pts}" fill="none" stroke="#000000" '
                     f'stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>')
    parts.append("</svg>")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(parts))
    except OSError:
        return False
    return True


def write_raw_dump(path: str, reports: list[bytes]) -> bool:
    try:
        with open(path, "w", encoding="utf-8") as f:
            for rep in reports[:MAX_DUMP_LINES]:
                f.write(rep.hex() + "\n")
            if len(reports) > MAX_DUMP_LINES:
                f.write(f"# ... 共 {len(reports)} 条，已截断\n")
    except OSError:
        return False
    return True


# ------------------------------------------------------------------ 主流程

def collect_devices(path: str) -> dict[tuple[int, int], Device]:
    devices: dict[tuple[int, int], Device] = {}
    pending: dict[tuple[int, int], list[tuple[int, int, int]]] = {}
    for rec in iter_usb_records(path):
        key = (rec.bus, rec.dev)
        dev = devices.get(key)
        if dev is None:
            dev = devices[key] = Device(bus=rec.bus, dev=rec.dev)
        if rec.xfer == XFER_CONTROL:
            # 请求阶段：不带数据、只带 8 字节 setup（usbmon 叫 'S'，USBPcap 是 info=0）
            if rec.setup and len(rec.setup) >= 8 and not (rec.in_dir and rec.data):
                bm, req = rec.setup[0], rec.setup[1]
                wvalue, windex = struct.unpack("<HH", rec.setup[2:6])
                if req == 0x06:                     # GET_DESCRIPTOR
                    dtype = (wvalue >> 8) & 0xFF
                    iface = windex if (bm & 0x1F) == 1 else 0
                    pending.setdefault(key, []).append((dtype, iface, wvalue & 0xFF))
            # 完成阶段：带数据（方向 IN）
            elif rec.in_dir and rec.data:
                queue = pending.get(key)
                if not queue:
                    continue
                dtype, iface, _index = queue.pop(0)
                if dtype == 0x02:
                    ifaces, ep_iface = _parse_config(rec.data)
                    dev.ifaces.update(ifaces)
                    dev.ep_iface.update(ep_iface)
                elif dtype == 0x22 and rec.data:
                    dev.report_desc[iface] = rec.data
            continue
        if rec.xfer in (XFER_INTERRUPT, XFER_BULK) and rec.in_dir and rec.data:
            dev.reports.setdefault(rec.ep, []).append(rec.data)
    return devices


def detect(ctx: DetectContext) -> DetectResult:
    result = DetectResult()
    try:
        devices = collect_devices(ctx.pcap)
    except (OSError, struct.error):
        return result

    for dev in devices.values():
        hid_ifaces = {n: i for n, i in dev.ifaces.items() if i.cls == 0x03}
        if not dev.reports and not hid_ifaces:
            continue
        if not dev.reports:
            continue

        # 端点 → 接口；无法映射时，单 HID 接口则全算给它
        by_iface: dict[int, list[bytes]] = {}
        for ep, reports in dev.reports.items():
            iface = dev.ep_iface.get(ep)
            if iface is None:
                iface = next(iter(hid_ifaces), 0) if len(hid_ifaces) <= 1 else 0
            by_iface.setdefault(iface, []).extend(reports)

        for iface_num, reports in by_iface.items():
            if len(reports) < MIN_REPORTS:
                continue
            spec = dev.ifaces.get(iface_num)
            descriptor = dev.report_desc.get(iface_num, b"")
            fields, uses_id = parse_report_descriptor(descriptor) if descriptor else ([], False)
            boot_keyboard = bool(spec and spec.cls == 0x03 and spec.proto == 1)
            boot_mouse = bool(spec and spec.cls == 0x03 and spec.proto == 2)
            name = f"bus{dev.bus}/dev{dev.dev}/if{iface_num}"

            # boot 协议只在报告长度与标准布局吻合时启用（评审：错的输出比没输出更伤）
            boot_kb_ok = boot_keyboard and all(len(r) == 8 for r in reports[:32])
            boot_ms_ok = boot_mouse and all(len(r) in (3, 4) for r in reports[:32])
            if fields:
                mods, keys = _key_layout(fields)
                axes = _mouse_layout(fields)
                kind = "keyboard" if keys or mods else ("mouse" if axes else "other")
            elif boot_kb_ok:
                kind = "keyboard"
            elif boot_ms_ok:
                kind = "mouse"
            else:
                kind = "unknown"

            if kind == "keyboard":
                text, presses, notes = decode_keyboard(reports, fields, uses_id, not fields)
                if not text:
                    continue
                flags = flag_rules.scan_text(text)
                if fields:
                    conf = 0.95 if flags else 0.85
                else:
                    # boot 协议是推断出来的布局：命中 flag 也压到 0.88，别装成实锤
                    conf = 0.88 if flags else 0.68
                    notes.append("无 report descriptor，按 boot 协议推断（未验证）")
                label = f"USB 键盘还原（{name}，{presses} 次按键）：{text[:60]}"
                result.artifacts.append(Artifact(
                    kind="keystroke", label=label, sha256="", score=conf,
                ))
                tags = ["usb", "hid", "recovery"]
                tags.append("descriptor" if fields else "boot_protocol")
                if flags:
                    tags.append("flag")
                result.evidence.append(Evidence(
                    detector="d2_usb", confidence=conf, level=level_of(conf),
                    text=f"{name}：{len(reports)} 条 HID 报告，还原 {presses} 次按键 → {text[:120]}"
                         + (f"（{'；'.join(notes)}）" if notes else ""),
                    tags=tags,
                ))
            elif kind == "mouse":
                points, moved, wheel, notes = decode_mouse(reports, fields, uses_id, not fields)
                if not points:
                    continue
                conf = 0.75 if fields else 0.55
                svg_path = ""
                if points and any(p[2] for p in points) and len(points) >= 10:
                    svg_path = os.path.join(ctx.workdir, f"usb_mouse_{dev.bus}_{dev.dev}.svg")
                    if not write_trace_svg(svg_path, points):
                        svg_path = ""
                        notes.append("轨迹点太少，未生成 SVG")
                path_txt = os.path.basename(svg_path) if svg_path else ""
                result.artifacts.append(Artifact(
                    kind="trajectory",
                    label=(f"USB 鼠标轨迹（{name}，{len(points)} 次移动，"
                           f"总位移 {moved}，滚轮 {wheel}）"
                           + (f" → {path_txt}" if path_txt else "")),
                    path=svg_path, sha256="", score=conf,
                ))
                result.evidence.append(Evidence(
                    detector="d2_usb", confidence=conf, level=level_of(conf),
                    text=f"{name}：{len(points)} 条鼠标报告，总位移 {moved}px，滚轮 {wheel}"
                         + (f"，轨迹已导出 {path_txt}" if path_txt else "")
                         + (f"（{'；'.join(notes)}）" if notes else ""),
                    tags=["usb", "hid", "trajectory"] + (["descriptor"] if fields else ["boot_protocol"]),
                ))
            else:
                dump = os.path.join(ctx.workdir, f"usb_raw_{dev.bus}_{dev.dev}_{iface_num}.txt")
                ok = write_raw_dump(dump, reports)
                result.artifacts.append(Artifact(
                    kind="raw-dump",
                    label=(f"USB HID 原始报告（{name}，{len(reports)} 条 × "
                           f"{len(reports[0])} 字节，布局未知）"
                           + (f" → {os.path.basename(dump)}" if ok else "")),
                    path=dump if ok else "", sha256="", score=0.3,
                ))
                result.evidence.append(Evidence(
                    detector="d2_usb", confidence=0.3, level=level_of(0.3),
                    text=(f"{name}：{len(reports)} 条 HID 报告，无可用 report descriptor，"
                          f"报告长度 {len(reports[0])} 字节与标准 boot 布局不符，"
                          f"未做推测还原"
                          + (f"，原始数据已导出 {os.path.basename(dump)}" if ok else "")),
                    tags=["usb", "hid", "unverified", "raw_dump"],
                ))
    return result
