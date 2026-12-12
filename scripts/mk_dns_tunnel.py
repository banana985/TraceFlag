# -*- coding: utf-8 -*-
"""生成 DNS 隧道测试 pcap（纯标准库）。

场景：恶意程序把数据 base32 编码后塞进子域名，形如
    00JBSWY3DPEB3W64TMMQ.tunnel.example.com
每段前 2 位是序号，后面是 base32 载荷。
"""
import base64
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


def pkt(seq: int, qname: str, src="10.0.0.5", dst="10.0.0.2") -> bytes:
    # DNS
    labels = qname.split(".")
    qname_bytes = b"".join(bytes([len(l)]) + l.encode() for l in labels) + b"\x00"
    dns = struct.pack(">HHHHHH", 0x1234 + seq, 0x0100, 1, 0, 0, 0) + qname_bytes + struct.pack(">HH", 1, 1)
    udp = struct.pack(">HHHH", 5353 + seq % 1000, 53, 8 + len(dns), 0) + dns
    total = 20 + len(udp)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, seq, 0x4000, 64, 17, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + udp


def main(out: str, flag: str = "flag{d5_dns_tunnel_ok}", parent: str = "tunnel.example.com"):
    # 分片调小到 4 字节：凑满正判定门槛 MIN_TUNNEL_QUERIES=30 段，
    # 保证自造样本也走真实隧道的判定路径
    # 分片 7 字节：flag 正好 21 字节 = 3 个整片，不会切在中间；
    # base32 去填充后 10 字符载荷，标签够长、序号正则不会回溯错位；
    # 凑满正判定门槛 MIN_TUNNEL_QUERIES=30 段
    filler = (bytes(range(65, 91)) + bytes(range(97, 123))) * 4
    raw = flag.encode() + b"\n" + filler
    chunks = [raw[i:i + 7] for i in range(0, len(raw), 7)]
    frames = []
    t = 2000.0
    for i, ch in enumerate(chunks):
        b32 = base64.b32encode(ch).decode().rstrip("=")
        q = f"{i:02d}{b32}.{parent}"
        data = pkt(i, q)
        frames.append((t, data))
        t += 0.5
    # 正常 DNS 干扰
    for i in range(3):
        data = pkt(100 + i, f"www.example{i}.com")
        frames.append((t, data))
        t += 0.1
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in frames:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)
    print("written", out, len(frames), "frames;", len(chunks), "chunks")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "dns-tunnel.pcap")
