# -*- coding: utf-8 -*-
"""D3 802.11 握手提取（M3）。

自己解析 pcap/pcapng（radiotap/802.11/EAPOL），不依赖 tshark 字段名：
- 收集 Beacon 的 SSID 与 RSN IE，判断 WPA2 / WPA3-SAE
- 四步握手 M1~M4：ANonce / SNonce / MIC / PMKID
- 导出 hc22000（hashcat -m 22000，PMKID 用 01、EAPOL 用 02）
- WPA3：识别 SAE（auth alg=3 或 RSN AKM 8），给明确文案，不假装能破

评审 P0-2 整改：pcap 大端/小端都支持；pcapng 按 SHB 的字节序标记解析；
未知格式/异常记入 warnings（上层转成低置信证据），不静默返回。
评审 P0-4 整改：EAPOL-Key 解析前校验长度与 key data 长度，变体不硬套偏移。
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from ..models import Artifact, Evidence, level_of
from .base import DetectContext, DetectResult

LINKTYPE_80211 = 105
LINKTYPE_RADIOTAP = 127
LINKTYPE_PRISM = 119   # PRISM 监控头（aircrack-ng test 集常用）

# magic -> (字节序, 时间小数单位)。纳秒版 magic 与微秒版互为字节序镜像
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

OUI_MICROSOFT = b"\x00\x50\xf2"
OUI_IEEE = b"\x00\x0f\xac"
SNAP = b"\xaa\xaa\x03\x00\x00\x00"


@dataclass
class Handshake:
    bssid: str = ""
    sta: str = ""
    ssid: str = ""
    anonce: bytes = b""
    snonce: bytes = b""
    mic: bytes = b""
    pmkid: bytes = b""
    eapol_m2: bytes = b""
    msgs: set = field(default_factory=set)
    issues: set = field(default_factory=set)
    sae: bool = False


def mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def read_pcap(path: str, warnings: list | None = None):
    """读 pcap / pcapng，返回 802.11 帧；异常写 warnings。"""
    warnings = warnings if warnings is not None else []
    with open(path, "rb") as f:
        head = f.read(4)
        if len(head) < 4:
            warnings.append("文件为空或过短")
            return
        if head == PCAPNG_MAGIC:
            yield from _read_pcapng(path, warnings)
            return
        if head not in PCAP_MAGICS:
            warnings.append(f"未知抓包格式 magic={head.hex()}")
            return
        endian, ts_unit = PCAP_MAGICS[head]
        f.seek(0)
        hdr = f.read(24)
        linktype = struct.unpack_from(endian + "I", hdr, 20)[0]
        if linktype not in (LINKTYPE_80211, LINKTYPE_RADIOTAP, LINKTYPE_PRISM):
            warnings.append(f"链路类型 {linktype} 不是 802.11（105/127/119）")
            return
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            ts_sec, ts_frac, caplen, _ = struct.unpack(endian + "IIII", rh)
            data = f.read(caplen)
            if len(data) < caplen:
                warnings.append("pcap 记录被截断")
                break
            yield ts_sec + ts_frac * ts_unit, data


def _read_pcapng(path: str, warnings: list):
    """pcapng：先看 SHB 的 BOM 定字节序，再解析后续块；支持多 Section。"""
    with open(path, "rb") as f:
        order = "little"
        linktypes: list[int] = []
        first = True
        while True:
            if first:
                head = f.read(12)
                if len(head) < 12:
                    break
                bom = head[8:12]
                if bom == b"\x4d\x3c\x2b\x1a":
                    order = "little"
                elif bom == b"\x1a\x2b\x3c\x4d":
                    order = "big"
                else:
                    warnings.append("pcapng 字节序标记未知")
                    break
                blen = int.from_bytes(head[4:8], order)
                if blen < 12 or blen > 64 * 1024 * 1024:
                    warnings.append("pcapng SHB 长度异常")
                    break
                body = f.read(blen - 12)
                if len(body) < blen - 12:
                    warnings.append("pcapng SHB 被截断")
                    break
                linktypes = []
                first = False
                continue

            bh = f.read(8)
            if len(bh) < 8:
                break
            btype = int.from_bytes(bh[0:4], order)
            blen = int.from_bytes(bh[4:8], order)
            if blen < 12 or blen > 64 * 1024 * 1024:
                warnings.append("pcapng 块长度异常")
                break
            body = f.read(blen - 8)
            if len(body) < blen - 8:
                warnings.append("pcapng 块被截断")
                break

            if bh[0:4] == PCAPNG_MAGIC:  # 新 Section
                bom = body[:4]
                if bom == b"\x4d\x3c\x2b\x1a":
                    order = "little"
                elif bom == b"\x1a\x2b\x3c\x4d":
                    order = "big"
                else:
                    warnings.append("pcapng 新 Section 字节序未知")
                    break
                linktypes = []
            elif btype == 0x00000001:  # IDB
                if len(body) >= 2:
                    linktypes.append(int.from_bytes(body[:2], order))
            elif btype == 0x00000006:  # EPB
                if len(body) >= 20:
                    iface = int.from_bytes(body[0:4], order)
                    ts_hi = int.from_bytes(body[4:8], order)
                    ts_lo = int.from_bytes(body[8:12], order)
                    caplen = int.from_bytes(body[12:16], order)
                    data = body[20:20 + caplen]
                    if iface < len(linktypes) and linktypes[iface] in (
                            LINKTYPE_80211, LINKTYPE_RADIOTAP, LINKTYPE_PRISM):
                        yield ((ts_hi << 32) | ts_lo) / 1_000_000, data


def strip_radiotap(data: bytes) -> bytes:
    if len(data) < 4:
        return b""
    rlen = struct.unpack_from("<H", data, 2)[0]
    return data[rlen:]


def strip_prism(data: bytes) -> bytes:
    """PRISM 监控头（linktype 119）：首条目 code=0x00000044，len 后跟 802.11。
    真题直链 aircrack test 集（wpa.cap 等）就是这个封装。"""
    if len(data) < 8:
        return data
    code, ln = struct.unpack_from("<II", data, 0)
    if code == 0x00000044 and 8 + ln <= len(data) and ln > 0:
        return data[8 + ln:]
    return data


def parse_ies(body: bytes, start: int, hs: Handshake) -> None:
    i = start
    while i + 2 <= len(body):
        tag, ln = body[i], body[i + 1]
        val = body[i + 2:i + 2 + ln]
        if tag == 0:
            hs.ssid = val.decode("utf-8", "ignore")
        elif tag == 48:  # RSN
            if len(val) >= 8 and OUI_IEEE in val:
                for j in range(len(val) - 4):
                    if val[j:j + 3] == OUI_IEEE and val[j + 3] == 8:
                        hs.sae = True
        i += 2 + ln


def parse_auth(body: bytes, hs: Handshake) -> None:
    if len(body) >= 2:
        alg = struct.unpack_from(">H", body, 0)[0]
        if alg == 3:
            hs.sae = True


def parse_key(frame: bytes, hs: Handshake) -> None:
    """EAPOL-Key 解析：frame 从 EAPOL version 开始。"""
    if len(frame) < 4:
        hs.issues.add("EAPOL 帧过短")
        return
    typ = frame[1]
    if typ != 3:
        return
    d = frame[4:]
    if len(d) < 95:
        hs.issues.add("EAPOL-Key 长度不足 95 字节，疑似变体")
        return
    if d[0] != 2:  # 只认 RSN descriptor
        hs.issues.add(f"EAPOL descriptor={d[0]}，非 RSN")
        return
    key_info = struct.unpack_from(">H", d, 1)[0]
    kd_len = struct.unpack_from(">H", d, 93)[0]
    if 95 + kd_len > len(d):
        hs.issues.add("key data 长度越界，按变体跳过")
        return
    nonce = d[13:45]
    mic = d[77:93]
    kd = d[95:95 + kd_len]

    ack = (key_info >> 7) & 1
    mic_present = (key_info >> 8) & 1
    secure = (key_info >> 9) & 1
    if ack and not mic_present:
        hs.msgs.add(1)
        if not hs.anonce:
            hs.anonce = nonce
        # PMKID KDE: dd 14 00 0f ac 04 + 16B
        for i in range(0, len(kd) - 21):
            if kd[i] == 0xdd and kd[i + 1] == 0x14 and kd[i + 2:i + 5] == OUI_IEEE and kd[i + 5] == 4:
                hs.pmkid = kd[i + 6:i + 22]
                break
    elif not ack and mic_present:
        if secure:
            hs.msgs.add(4)
        else:
            hs.msgs.add(2)
            if not hs.snonce:
                hs.snonce = nonce
                hs.mic = mic
                hs.eapol_m2 = frame
    elif ack and mic_present:
        hs.msgs.add(3)


def _strip_wifi(data: bytes) -> bytes:
    """按开头特征剥监控头：PRISM（0x44 开头）→ radiotap（0x00 开头且长度合理）
    → 原样。免得把 linktype 一路穿参。"""
    if len(data) >= 8:
        code, ln = struct.unpack_from("<II", data, 0)
        if code == 0x00000044 and 8 + ln <= len(data) and ln > 0:
            return data[8 + ln:]
    if len(data) >= 4 and data[0] == 0:
        rlen = struct.unpack_from("<H", data, 2)[0]
        if 4 <= rlen <= len(data):
            return data[rlen:]
    return data


def parse_frame(data: bytes, hs_by_ap: dict) -> None:
    frame = _strip_wifi(data)
    if len(frame) < 24:
        return
    fc0 = frame[0]
    ftype = (fc0 >> 2) & 0x3
    subtype = (fc0 >> 4) & 0xF
    a1, a2, a3 = frame[4:10], frame[10:16], frame[16:22]
    hs = hs_by_ap.setdefault(mac(a3), Handshake(bssid=mac(a3)))

    if ftype == 0 and subtype == 8:  # Beacon
        parse_ies(frame[24 + 12:], 0, hs)
    elif ftype == 0 and subtype == 11:  # Authentication
        parse_auth(frame[24:], hs)
        hs.sta = hs.sta or mac(a2)
    elif ftype == 2:  # Data
        body = frame[24:]
        if len(body) >= 8 and body[:6] == SNAP and body[6:8] == b"\x88\x8e":
            hs.sta = hs.sta or (mac(a1) if mac(a2) == hs.bssid else mac(a2))
            parse_key(body[8:], hs)


def build_hc22000(hs: Handshake) -> tuple[str, str]:
    essid = hs.ssid.encode().hex()
    sta = hs.sta.replace(":", "")
    bssid = hs.bssid.replace(":", "")
    if hs.eapol_m2 and hs.mic and hs.anonce:
        line = f"WPA*02*{hs.mic.hex()}*{bssid}*{sta}*{essid}*{hs.anonce.hex()}*{hs.eapol_m2.hex()}*00"
        return line, "EAPOL"
    if hs.pmkid:
        line = f"WPA*01*{hs.pmkid.hex()}*{bssid}*{sta}*{essid}***"
        return line, "PMKID"
    return "", ""


def detect(ctx: DetectContext) -> DetectResult:
    result = DetectResult()
    devices: dict[str, Handshake] = {}
    warnings: list[str] = []
    for _, data in read_pcap(ctx.pcap, warnings):
        parse_frame(data, devices)

    for w in warnings:
        result.evidence.append(Evidence(
            detector="d3_wifi", confidence=0.3, level=level_of(0.3),
            text=f"低置信：802.11 解析异常——{w}", tags=["parse_warning"],
        ))

    for hs in devices.values():
        complete = {1, 2, 3, 4} <= hs.msgs or bool(hs.pmkid)
        if not hs.msgs and not hs.sae and not hs.ssid:
            continue
        notes = []
        if hs.ssid:
            notes.append(f"SSID={hs.ssid}")
        if hs.msgs:
            notes.append(f"握手消息 {sorted(hs.msgs)}")
        if hs.pmkid:
            notes.append("含 PMKID")
        if hs.sae:
            notes.append("WPA3-SAE")
        if hs.issues:
            notes.append("；".join(sorted(hs.issues)))

        line, kind = build_hc22000(hs)
        score = 0.5
        if kind == "EAPOL":
            score = 0.8 if complete else 0.6
        elif kind == "PMKID":
            score = 0.75
        if hs.sae:
            score = 0.55
            result.evidence.append(Evidence(
                detector="d3_wifi", confidence=0.8, level=level_of(0.8),
                text=(f"{hs.bssid}（{hs.ssid or '未知 SSID'}）为 WPA3-SAE："
                      f"四次握手不可离线爆破，可尝试 PMKID 或改用在线/社工路径"),
                tags=["sae"],
            ))
        if line:
            import os
            out_dir = os.path.join(ctx.workdir, "wifi")
            os.makedirs(out_dir, exist_ok=True)
            out_path = os.path.join(out_dir, f"handshake_{hs.bssid.replace(':', '')}.hc22000")
            try:
                with open(out_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(line + "\n")
            except OSError:
                out_path = ""
            result.artifacts.append(Artifact(
                kind="hash", label=f"hashcat hc22000（{kind}）：{line[:70]}…",
                sha256="", path=out_path, score=score,
            ))
            result.evidence.append(Evidence(
                detector="d3_wifi", confidence=score, level=level_of(score),
                text=(f"{hs.bssid}：{', '.join(notes)}；已生成 {kind} 格式 hc22000 行"
                      + ("" if complete else "（握手不完整，标注需人工确认）")),
                tags=["handshake", kind.lower()],
            ))
        elif hs.msgs or hs.sae:
            result.evidence.append(Evidence(
                detector="d3_wifi", confidence=0.4, level=level_of(0.4),
                text=f"{hs.bssid}：{', '.join(notes)}，但缺少可导出的密钥材料（需完整 M1/M2 或 PMKID）",
                tags=["handshake_incomplete"],
            ))
    return result
