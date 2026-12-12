# -*- coding: utf-8 -*-
"""生成 USB HID 测试抓包（USBPcap 伪头 / linktype 249），纯标准库。

三个样本对应 D2 的三条路径：

| 输出 | 场景 | 期望 |
|---|---|---|
| `usb-keyboard.pcap` | 键盘 + 完整报告描述符(0x22) | descriptor 驱动还原 `flag{usb_hid_ok}` |
| `usb-mouse.pcap` | 鼠标 + 报告描述符，按住拖动画方框 | 位移统计 + 轨迹产物 |
| `usb-nodesc.pcap` | 键盘但**缺** 0x22 响应 | 走 boot 协议降级，标注"未验证" |

用法：
    python scripts/mk_usb_pcap.py            # 三个都生成到 samples/usb/synthetic/
    python scripts/mk_usb_pcap.py out.pcap   # 只生成键盘样本
"""
from __future__ import annotations

import os
import struct
import sys

# ---------------------------------------------------------------- USBPcap 封装

XFER_ISOCH, XFER_INTERRUPT, XFER_CONTROL, XFER_BULK = 0, 1, 2, 3
INFO_OUT, INFO_IN = 0x00, 0x01

_LINKTYPE_USBPCAP = 249


def usbpcap_frame(bus: int, dev: int, ep: int, xfer: int, info: int,
                  payload: bytes, status: int = 0, function: int = 0x9,
                  irp: int = 0, hlen: int = 27) -> bytes:
    """USBPcap 伪头 + 原始数据。

    hlen=27 是 1.x 基础头；控制传输实录里是 28（多 1 字节扩展），
    数据从 hlen 偏移开始，解析端一律按 headerLen 取，不能写死 27。
    """
    hdr = struct.pack("<HQIHBHHBBI", hlen, irp, status, function, info,
                      bus, dev, ep, xfer, len(payload))
    if hlen > 27:
        hdr += b"\x00" * (hlen - 27)
    return hdr + payload


def setup(bm: int, req: int, wvalue: int, windex: int, wlength: int) -> bytes:
    return struct.pack("<BBHHH", bm, req, wvalue, windex, wlength)


def get_descriptor(bus: int, dev: int, dtype: int, iface: int = 0,
                   length: int = 255, recipient_iface: bool = False,
                   irp: int = 1) -> bytes:
    """GET_DESCRIPTOR 请求阶段（control，function=0x0b，带 8 字节 setup）。"""
    bm = 0x81 if recipient_iface else 0x80
    return usbpcap_frame(bus, dev, 0x80, XFER_CONTROL, INFO_OUT,
                         setup(bm, 0x06, dtype << 8, iface, length),
                         function=0x0B, irp=irp, hlen=28)


def descriptor_response(bus: int, dev: int, data: bytes, irp: int = 1) -> bytes:
    """GET_DESCRIPTOR 完成阶段（function=0x08，数据在这里）。"""
    return usbpcap_frame(bus, dev, 0x80, XFER_CONTROL, INFO_IN, data,
                         function=0x08, irp=irp, hlen=28)


def hid_report(bus: int, dev: int, ep: int, data: bytes, irp: int = 0xABC) -> bytes:
    return usbpcap_frame(bus, dev, ep, XFER_INTERRUPT, INFO_IN, data,
                         function=0x09, irp=irp, hlen=27)


def write_pcap(path: str, frames: list[tuple[float, bytes]],
               linktype: int = _LINKTYPE_USBPCAP) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, data in frames:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)


# ------------------------------------------------------- usbmon（Linux）封装

LINK_USB_LINUX_MMAPPED = 220


def usbmon_frame(bus: int, dev: int, ep: int, xfer: int, etype: str,
                 data: bytes = b"", setup: bytes = b"", ts: float = 0.0) -> bytes:
    """usbmon mmapped 伪头（64 字节）+ 数据。etype: 'S' 提交 / 'C' 完成。"""
    hdr = bytearray(64)
    struct.pack_into("<Q", hdr, 0, 0)
    hdr[8] = ord(etype)
    hdr[9] = xfer
    hdr[10] = ep
    hdr[11] = dev
    struct.pack_into("<H", hdr, 12, bus)
    hdr[14] = ord("s") if setup else 0
    hdr[15] = ord("<") if data else ord("=")
    sec = int(ts)
    struct.pack_into("<Q", hdr, 16, sec)
    struct.pack_into("<I", hdr, 24, int((ts - sec) * 1_000_000))
    struct.pack_into("<i", hdr, 28, 0)
    struct.pack_into("<I", hdr, 32, len(data))
    struct.pack_into("<I", hdr, 36, len(data))
    if setup:
        hdr[40:48] = setup
    return bytes(hdr) + data


def build_keyboard_usbmon() -> list[tuple[float, bytes]]:
    """同一套键盘流量，改走 usbmon（Linux）编码。"""
    frames: list[tuple[float, bytes]] = []
    t = 300.0
    cfg = config_with_report_len(CONFIG_KEYBOARD, len(REPORT_KEYBOARD))

    def ctrl_get(dtype: int, iface: int, length: int, resp: bytes, ts: float) -> None:
        bm = 0x81 if dtype == 0x22 else 0x80
        frames.append((ts, usbmon_frame(1, 1, 0x80, XFER_CONTROL, "S",
                                        setup=setup(bm, 0x06, dtype << 8, iface, length), ts=ts)))
        frames.append((ts + 0.001, usbmon_frame(1, 1, 0x80, XFER_CONTROL, "C",
                                                data=resp, ts=ts + 0.001)))

    ctrl_get(0x01, 0, 18, DEVICE_DESC, t)
    ctrl_get(0x02, 0, len(cfg), cfg, t + 0.01)
    ctrl_get(0x22, 0, len(REPORT_KEYBOARD), REPORT_KEYBOARD, t + 0.02)
    for ts, rep in typing_reports("flag{usb_hid_ok}", t + 1.0):
        frames.append((ts, usbmon_frame(1, 1, 0x81, XFER_INTERRUPT, "C", data=rep, ts=ts)))
    return frames


# ------------------------------------------------------------------ 描述符常量

DEVICE_DESC = bytes.fromhex(
    "12 01 00 02 00 00 00 40"      # bLength bDescriptorType bcdUSB bClass bSub bProto bMaxPacket
    " 34 12 78 56 00 01"           # idVendor idProduct bcdDevice
    " 01 02 03 01"                 # iManufacturer iProduct iSerial bNumConfigurations
)

CONFIG_KEYBOARD = bytes.fromhex(
    "09 02 22 00 01 01 00 a0 32"   # config
    " 09 04 00 00 01 03 01 01 00"  # interface: class 3 (HID), proto 1 (keyboard)
    " 09 21 11 01 00 01 22 00 00"  # HID descriptor: 报告长度运行时回填
    " 07 05 81 03 08 00 0a"        # endpoint 0x81 interrupt 8 bytes / 10ms
)

CONFIG_MOUSE = bytes.fromhex(
    "09 02 22 00 01 01 00 a0 32"
    " 09 04 00 00 01 03 01 02 00"  # proto 2 (mouse)
    " 09 21 11 01 00 01 22 00 00"
    " 07 05 81 03 04 00 0a"
)


def config_with_report_len(cfg: bytes, report_len: int) -> bytes:
    """把 HID 描述符里声明的 0x22 长度改成实际报告描述符长度。"""
    marker = bytes([0x22, 0x00, 0x00])
    i = cfg.find(marker)
    if i < 0:
        return cfg
    return cfg[:i] + bytes([0x22, report_len & 0xFF, (report_len >> 8) & 0xFF]) + cfg[i + 3:]

# 标准 boot 键盘报告描述符（63 字节）
REPORT_KEYBOARD = bytes.fromhex(
    "05 01 09 06 a1 01 05 07 19 e0 29 e7 15 00 25 01 75 01 95 08 81 02"
    " 95 01 75 08 81 01"
    " 95 05 75 01 05 08 19 01 29 05 91 02"
    " 95 01 75 03 91 01"
    " 95 06 75 08 15 00 25 65 05 07 19 00 29 65 81 00"
    " c0"
)

# 5 键鼠标：buttons(3bit) + pad(5bit) + X(int8) + Y(int8) + wheel(int8)
REPORT_MOUSE = bytes.fromhex(
    "05 01 09 02 a1 01 09 01 a1 00"
    " 05 09 19 01 29 05 15 00 25 01 95 05 75 01 81 02"
    " 95 01 75 03 81 01"
    " 05 01 09 30 09 31 09 38 15 81 25 7f 75 08 95 03 81 06"
    " c0 c0"
)

# ------------------------------------------------------------------ 键码映射

# HID usage(0x04~0x38) → 不加 Shift 时的字符
USAGE_CHAR = {
    0x04: "a", 0x05: "b", 0x06: "c", 0x07: "d", 0x08: "e", 0x09: "f", 0x0A: "g",
    0x0B: "h", 0x0C: "i", 0x0D: "j", 0x0E: "k", 0x0F: "l", 0x10: "m", 0x11: "n",
    0x12: "o", 0x13: "p", 0x14: "q", 0x15: "r", 0x16: "s", 0x17: "t", 0x18: "u",
    0x19: "v", 0x1A: "w", 0x1B: "x", 0x1C: "y", 0x1D: "z",
    0x1E: "1", 0x1F: "2", 0x20: "3", 0x21: "4", 0x22: "5", 0x23: "6", 0x24: "7",
    0x25: "8", 0x26: "9", 0x27: "0",
    0x28: "\n", 0x2C: " ", 0x2D: "-", 0x2E: "=", 0x2F: "[", 0x30: "]", 0x31: "\\",
    0x33: ";", 0x34: "'", 0x35: "`", 0x36: ",", 0x37: ".", 0x38: "/",
}

SHIFT_CHAR = {
    "1": "!", "2": "@", "3": "#", "4": "$", "5": "%", "6": "^", "7": "&", "8": "*",
    "9": "(", "0": ")", "-": "_", "=": "+", "[": "{", "]": "}", "\\": "|",
    ";": ":", "'": '"', "`": "~", ",": "<", ".": ">", "/": "?",
}
_REV_SHIFT = {v: k for k, v in SHIFT_CHAR.items()}


def char_to_report(ch: str) -> bytes:
    """单个字符 → 8 字节键盘报告（含 Shift 位）。"""
    shift = 0x02
    if ch.isupper():
        base, shift = ch.lower(), 0x02
    elif ch in _REV_SHIFT:
        base, shift = _REV_SHIFT[ch], 0x02
    else:
        base, shift = ch, 0x00
    for usage, c in USAGE_CHAR.items():
        if c == base:
            return bytes([shift, 0x00, usage, 0, 0, 0, 0, 0])
    raise ValueError(f"不支持构造该字符：{ch!r}")


def typing_reports(text: str, t0: float) -> list[tuple[float, bytes]]:
    """按真实键盘节奏（按下 → 释放）生成 8 字节 HID 报告。"""
    out: list[tuple[float, bytes]] = []
    t = t0
    for ch in text:
        rep = char_to_report(ch)
        out.append((t, rep))
        t += 0.035
        out.append((t, bytes(8)))
        t += 0.035
    return out


def typing_frames(text: str, t0: float) -> list[tuple[float, bytes]]:
    return [(ts, hid_report(1, 1, 0x81, rep)) for ts, rep in typing_reports(text, t0)]


def mouse_frames(t0: float) -> list[tuple[float, bytes]]:
    """按住左键拖出一个方框轨迹。"""
    out: list[tuple[float, bytes]] = []
    t = t0
    x = y = 0
    out.append((t, hid_report(1, 2, 0x81, bytes([0x01, 0, 0, 0]))))
    t += 0.02
    for dx, dy in [(0, 10)] * 5 + [(10, 0)] * 5 + [(0, -10)] * 5 + [(-10, 0)] * 5:
        x += dx
        y += dy
        out.append((t, hid_report(1, 2, 0x81, bytes([0x01, dx & 0xFF, dy & 0xFF, 0]))))
        t += 0.02
    out.append((t, hid_report(1, 2, 0x81, bytes([0x00, 0, 0, 0]))))
    return out


# ------------------------------------------------------------------ 三个样本

def build_keyboard(with_report_desc: bool = True) -> list[tuple[float, bytes]]:
    frames: list[tuple[float, bytes]] = []
    t = 100.0
    cfg = config_with_report_len(CONFIG_KEYBOARD, len(REPORT_KEYBOARD))
    frames.append((t, get_descriptor(1, 1, 0x01, length=18)))
    frames.append((t + 0.001, descriptor_response(1, 1, DEVICE_DESC)))
    frames.append((t + 0.002, get_descriptor(1, 1, 0x02, length=len(cfg))))
    frames.append((t + 0.003, descriptor_response(1, 1, cfg)))
    if with_report_desc:
        frames.append((t + 0.004,
                       get_descriptor(1, 1, 0x22, iface=0, length=len(REPORT_KEYBOARD),
                                      recipient_iface=True)))
        frames.append((t + 0.005, descriptor_response(1, 1, REPORT_KEYBOARD)))
    frames.extend(typing_frames("flag{usb_hid_ok}", t + 1.0))
    return frames


def build_mouse() -> list[tuple[float, bytes]]:
    frames: list[tuple[float, bytes]] = []
    t = 200.0
    cfg = config_with_report_len(CONFIG_MOUSE, len(REPORT_MOUSE))
    frames.append((t, get_descriptor(1, 2, 0x01, length=18)))
    frames.append((t + 0.001, descriptor_response(1, 2, DEVICE_DESC)))
    frames.append((t + 0.002, get_descriptor(1, 2, 0x02, length=len(cfg))))
    frames.append((t + 0.003, descriptor_response(1, 2, cfg)))
    frames.append((t + 0.004,
                   get_descriptor(1, 2, 0x22, length=len(REPORT_MOUSE), recipient_iface=True)))
    frames.append((t + 0.005, descriptor_response(1, 2, REPORT_MOUSE)))
    frames.extend(mouse_frames(t + 1.0))
    return frames


def main(argv: list[str]) -> int:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    outdir = os.path.join(here, "samples", "usb", "synthetic")
    if len(argv) > 1:
        write_pcap(argv[1], build_keyboard())
        print("written", argv[1])
        return 0
    for name, frames in (
        ("usb-keyboard.pcap", build_keyboard()),
        ("usb-mouse.pcap", build_mouse()),
        ("usb-nodesc.pcap", build_keyboard(with_report_desc=False)),
    ):
        path = os.path.join(outdir, name)
        write_pcap(path, frames)
        print("written", path, len(frames), "frames")
    # Linux usbmon 编码（同一套键盘流量，验证 D2 的第二种数据源）
    path = os.path.join(outdir, "usb-keyboard-usbmon.pcap")
    frames = build_keyboard_usbmon()
    write_pcap(path, frames, linktype=LINK_USB_LINUX_MMAPPED)
    print("written", path, len(frames), "frames (usbmon)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
