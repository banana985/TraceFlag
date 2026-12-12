# -*- coding: utf-8 -*-
"""生成 802.11 WPA2 四步握手测试 pcap（纯标准库）。

包含：radiotap + Beacon（SSID）+ M1/M2/M3/M4 EAPOL-Key 帧。
另可选 --sae 生成 SAE 认证帧（用于 WPA3 提示）。
"""
import struct
import sys
import time

RADIOTAP = b"\x00\x00\x08\x00\x00\x00\x00\x00"  # version0, pad, len=8, present=0

AP = bytes.fromhex("001122334455")
STA = bytes.fromhex("66778899aabb")
BCAST = b"\xff" * 6
SSID = b"TraceFlagTest"


def dot11(fc: bytes, a1: bytes, a2: bytes, a3: bytes, seq: int, body: bytes) -> bytes:
    return fc + b"\x00\x00" + a1 + a2 + a3 + struct.pack("<H", (seq & 0xFFF) << 4) + body


def beacon(seq: int) -> bytes:
    fixed = b"\x00" * 8 + struct.pack("<HH", 100, 0x0431)
    ssid_ie = bytes([0, len(SSID)]) + SSID
    rates = bytes([1, 4]) + bytes([0x82, 0x84, 0x8B, 0x96])
    # RSN IE：WPA2-PSK-CCMP
    rsn = bytes.fromhex("30140100000fac040100000fac040100000fac020000")
    return dot11(b"\x80\x00", BCAST, AP, AP, seq, fixed + ssid_ie + rates + rsn)


def eapol_key(key_info: int, nonce: bytes, mic: bytes, key_data: bytes = b"",
              replay: int = 1) -> bytes:
    """EAPOL-Key 帧（RSN descriptor）。"""
    desc = bytes([2])
    desc += struct.pack(">H", key_info)
    desc += struct.pack(">H", 16)          # key length
    desc += struct.pack(">Q", replay)      # replay counter
    desc += nonce
    desc += b"\x00" * 16                   # IV
    desc += b"\x00" * 8                    # RSC
    desc += b"\x00" * 8                    # key ID / reserved
    desc += mic
    desc += struct.pack(">H", len(key_data))
    desc += key_data
    eapol = bytes([2, 3]) + struct.pack(">H", len(desc)) + desc
    return b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + eapol


def pmkid_kde(pmkid: bytes) -> bytes:
    return bytes([0xdd, 0x14]) + bytes.fromhex("000fac04") + pmkid


def frame_data(seq: int, dst: bytes, src: bytes, bssid: bytes, body: bytes) -> bytes:
    return dot11(b"\x08\x01", dst, src, bssid, seq, body)


def sae_auth(seq: int) -> bytes:
    """SAE Commit 认证帧（算法 3）：algo, seq, status, group, scalar(32), element(32)。"""
    body = struct.pack(">HHHH", 3, 1, 0, 19) + b"\x13" * 32 + b"\x14" * 32
    return dot11(b"\xb0\x00", AP, STA, AP, seq, body)


def write_pcapng_be(out: str, frames) -> None:
    """写大端 pcapng（多 Section 回归用）。"""
    def block(btype: int, body: bytes) -> bytes:
        pad = (-len(body)) % 4
        ln = 12 + len(body) + pad
        return struct.pack(">II", btype, ln) + body + b"\x00" * pad + struct.pack(">I", ln)

    shb = struct.pack(">I", 0x1A2B3C4D) + struct.pack(">HHq", 1, 0, -1)
    idb = struct.pack(">HHI", 127, 0, 65535)
    buf = block(0x0A0D0D0A, shb) + block(1, idb)
    for ts, data in frames:
        sec = int(ts)
        frac = int((ts - sec) * 1_000_000)
        epb = struct.pack(">IIIII", 0, sec, frac, len(data), len(data)) + data
        buf += block(6, epb)
    with open(out, "wb") as f:
        f.write(buf)


def main(out: str, sae: bool = False, pcapng_be: bool = False):
    frames = []
    t = 3000.0

    def add(data, dt=0.01):
        nonlocal t
        frames.append((t, RADIOTAP + data))
        t += dt

    add(beacon(1))
    anonce = bytes(range(32))
    snonce = bytes(range(32, 64))
    mic = bytes.fromhex("11" * 16)
    pmkid = bytes.fromhex("22" * 16)

    # M1: AP→STA, ACK=1 MIC=0
    add(frame_data(2, STA, AP, AP, eapol_key(0x008A, anonce, b"\x00" * 16,
                                             pmkid_kde(pmkid), replay=1)))
    # M2: STA→AP, MIC=1
    add(frame_data(3, AP, STA, AP, eapol_key(0x010A, snonce, mic, b"", replay=1)))
    # M3: AP→STA, ACK=1 MIC=1 INSTALL=1 SECURE=1
    add(frame_data(4, STA, AP, AP, eapol_key(0x13CA, anonce, mic, b"", replay=2)))
    # M4: STA→AP, MIC=1 SECURE=1
    add(frame_data(5, AP, STA, AP, eapol_key(0x030A, b"\x00" * 32, mic, b"", replay=2)))

    if sae:
        add(sae_auth(6))

    if pcapng_be:
        write_pcapng_be(out, frames)
        print("written", out, len(frames), "frames (big-endian pcapng)")
        return

    with open(out, "wb") as f:
        # 链路类型 127 = IEEE802_11_RADIO（radiotap）
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for ts, data in frames:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)
    print("written", out, len(frames), "frames", "(SAE)" if sae else "")


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "wifi.pcap"
    main(out, sae="--sae" in sys.argv, pcapng_be="--pcapng-be" in sys.argv)
