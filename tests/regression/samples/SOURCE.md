# 样例来源说明（入库留档）

- 文件：`shiro.pcapng`
- 用途：M0 冒烟回归 + 4.4.2 golden 基线
- 性质：公开 CTF 样例（Shiro rememberMe 载荷，http/dns/tcp）
- 采集头元数据（capinfos 实读）：
  - Capture OS：Linux 6.3.0-kali1-amd64
  - Capture application：Dumpcap (Wireshark) 4.0.7
  - 时长：31.129460665 秒，25 包，单接口
- 入库日期：2026-12-10（审验结论：按公开样例入库）

## USB HID 样本（D2，2026-12-10 入库）

| 文件 | 来源 | 用途 |
|---|---|---|
| `usb-keyboard.pcap` | `scripts/mk_usb_pcap.py` 自造（USBPcap 伪头，linktype 249） | 键盘 + 完整 report descriptor(0x22)，断言还原 `flag{usb_hid_ok}` |
| `usb-mouse.pcap` | 同上 | 鼠标 + 报告描述符，断言位移 200px 与 SVG 轨迹落地 |
| `usb-nodesc.pcap` | 同上（缺 0x22 响应） | boot 协议降级路径，断言仍能还原且标注"未验证" |
| `usb-keyboard-usbmon.pcap` | 同上（usbmon / linktype 220 编码） | Linux 数据源回归，断言同一套流量仍能还原 |
| `usb-hid-7byte-nodesc.pcap` | 本机 USBPcapCMD 实抓（`samples/usb/mouse-1ea7-0064.pcap`） | 7 字节非标报告 + 无 descriptor，断言**只导 dump 不瞎猜** |

- USB 自造样本可用 `python scripts/mk_usb_pcap.py` 复现（纯标准库，结果确定）
- 真实抓包的环境与坑见 `samples/usb/README.md`

## 其余回归样本（均为脚本合成，无第三方素材）

| 文件 | 生成脚本 | 说明 | 许可 |
|---|---|---|---|
| `sqli-blind.pcap` | `scripts/mk_sqli_pcap.py` | 手写以太网/IP/TCP 构造的 SQL 盲注流量（56 请求 / 56 响应） | 合成素材，随项目 MIT |
| `dns-tunnel.pcap` | `scripts/mk_dns_tunnel.py` | 手写 DNS 查询，7 段 base32 藏 flag | 合成素材，随项目 MIT |
| `wifi-handshake.pcap` / `.pcapng` / `-be.pcapng` | `scripts/mk_wifi_pcap.py` | Beacon + M1~M4 EAPOL-Key + SAE 帧；pcap / 小端 pcapng / 大端 pcapng 三格式（评审 P0-2 回归） | 合成素材，随项目 MIT |

- 合成样本全部纯标准库生成、结果确定，可 `python scripts/mk_*.py` 复现
- `shiro.pcapng` 为公开 CTF 样例（Shiro rememberMe 载荷）；采集入库时未留档具体来源 URL，
  如需精确溯源请向维护者索取采集记录（capinfos 元数据见上文）

## 公开真题样本（2026-12-11 入库，公开直链下载）

| 文件 | 来源 | 许可 | 说明 |
|---|---|---|---|
| `ctf-regression/aircrack/*.cap`（wpa / wpa-psk-linksys / wpa2-psk-linksys / wpa3-psk） | github.com/aircrack-ng/aircrack-ng test 目录 | GPLv2（官方测试集） | D3 真题级；wpa2/wpa3 导出 hc22000 |
| `ctf-regression/dns-tunnel-iodine.pcap` | github.com/elastic/examples | Apache-2.0 | D5 真题级 iodine 隧道 |
| `ctf-regression/caidao-liuliang.pcapng` | 公开 CTF 练习场（维护者下载） | 平台公开练习素材 | D1 webshell：POST base64 命令 + 响应 zlib |

- 公开真题样本可用于回归，逐条来源与许可如上
- 未入库的赛事样本（UMDCTF「John's Return」等）请见赛事官方 writeup，仓库不再留档
## 形态矩阵样本（2026-12-13 入库）

| 文件 | 生成脚本 | 说明 |
|---|---|---|
| `samples/matrix/d4_*.pcap`（80 个） | `scripts/mk_matrix.py` | D4 盲注形态矩阵：func×op×quoted×inject×enc×target 组合，合成 MIT |
| `tests/regression/samples/dns-txt-exfil.pcap` | `scripts/mk_dns_tunnel.py` 衍生 | D5 TXT 记录外带（base64 分段） |