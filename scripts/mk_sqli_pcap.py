# -*- coding: utf-8 -*-
"""生成 SQL 盲注测试 pcap（纯标准库，手写以太网/IP/TCP）。

场景：GET /blind.php?id=1 and substr(flag,N,1)='C'
真实字符 → 响应 "yes"；错误字符 → 响应 "no"。
"""
import struct
import sys


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def eth(src, dst, payload):
    return dst + src + b"\x08\x00" + payload


def ipv4(src, dst, payload, ident):
    total = 20 + len(payload)
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000, 64, 6, 0,
                      bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    hdr = hdr[:10] + struct.pack(">H", csum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(sport, dport, seq, ack, flags, payload, src, dst):
    hdr = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = bytes(map(int, src.split("."))) + bytes(map(int, dst.split("."))) + \
        struct.pack(">BBH", 0, 6, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload)
    hdr = hdr[:16] + struct.pack(">H", c) + hdr[18:]
    return hdr + payload


def frame(src_ip, dst_ip, sport, dport, seq, ack, flags, payload, ident, smac, dmac):
    t = tcp(sport, dport, seq, ack, flags, payload, src_ip, dst_ip)
    i = ipv4(src_ip, dst_ip, t, ident)
    return eth(smac, dmac, i)


def main(out, flag="flag{d4_blind_sqli_ok}", attempts_extra=12):
    CLIENT, SERVER = "10.0.0.1", "10.0.0.2"
    CMAC, SMAC = b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x02"
    frames = []
    ident = 1
    seq_c, seq_s = 1000, 5000
    t = 1000.0

    def add(payload, from_client=True, flags=0x18):
        nonlocal ident, seq_c, seq_s, t
        if from_client:
            f = frame(CLIENT, SERVER, 40000, 80, seq_c, seq_s, flags, payload, ident, CMAC, SMAC)
            seq_c += len(payload)
        else:
            f = frame(SERVER, CLIENT, 80, 40000, seq_s, seq_c, flags, payload, ident, SMAC, CMAC)
            seq_s += len(payload)
        ident += 1
        frames.append((t, f))
        t += 0.01

    # 3 次握手（简化）
    add(b"", True, 0x02)          # SYN
    add(b"", False, 0x12)         # SYN-ACK
    add(b"", True, 0x10)          # ACK

    n = 0
    for i, ch in enumerate(flag, 1):
        # 正确字符 → 真
        uri = f"/blind.php?id=1%20and%20substr(flag,{i},1)='{ch}'"
        req = f"GET {uri} HTTP/1.1\r\nHost: {SERVER}\r\nUser-Agent: sqlmap/1.7\r\n\r\n".encode()
        add(req, True)
        body = b"yes"
        resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\n" + body
        add(resp, False)
        n += 1
        # 错误字符 → 假（制造二值）
        bad = "zz"[(i % 2)]
        uri_b = f"/blind.php?id=1%20and%20substr(flag,{i},1)='{bad}'"
        req_b = f"GET {uri_b} HTTP/1.1\r\nHost: {SERVER}\r\nUser-Agent: sqlmap/1.7\r\n\r\n".encode()
        add(req_b, True)
        resp_b = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nno"
        add(resp_b, False)

    # padding：让请求数超过阈值
    for k in range(attempts_extra):
        cand = chr(ord("a") + k)
        uri = f"/blind.php?id=1%20and%20substr(flag,1,1)='{cand}'"
        req = f"GET {uri} HTTP/1.1\r\nHost: {SERVER}\r\n\r\n".encode()
        add(req, True)
        body = b"yes" if cand == "a" else b"no"
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
        add(resp, False)

    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in frames:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)
    print("written", out, len(frames), "frames; requests:", 2 * len(flag) + attempts_extra)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "sqli.pcap")
