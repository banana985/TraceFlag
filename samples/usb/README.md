# USB 样例采集记录（本机实测，2026-12-10）

## 已采到的样本

| 文件 | 设备 | 内容 | 状态 |
|---|---|---|---|
| `mouse-1ea7-0064.pcap` | USB 鼠标 `VID_1EA7&PID_0064` | 756 包 / 369 条 HID 报告；含 config + HID(0x21) 描述符 | ⚠️ 缺 report descriptor(0x22) |

## 实测结论（对 D2 有价值）

1. **HID 数据字段**：tshark 4.4.2 里是 `usbhid.data`（不是 `usb.capdata`），
   中断帧的子层是 `usbhid`，`usb.bInterfaceClass==0x03` 可判 HID 设备。
2. **`--inject-descriptors` 有效**：能注入已连接设备的 device/config/interface/HID 描述符。
3. **report descriptor(0x22) 拿不到**：它只在设备「枚举那一刻」由主机 GET_DESCRIPTOR 请求，
   注入参数不覆盖它；重枚举（Disable/Enable-PnpDevice）在本机也没抓到该帧。
4. 该鼠标报告为 **7 字节**，首字节恒为 `0x02`（疑似 report ID），
   其余字节含位移/滚轮（合计 dx=206, dy=-125, wheel=-296，308 条非零位移）——
   没有 descriptor 时不能擅自假设偏移（正是评审说的"错的输出比没输出更伤"）。

## 本机无法采集的

- **USB 键盘**：本机键盘是 PS/2（`ACPI\MSFT0001`），USBPcap 抓不到；触摸板是 I2C HID。
- **Nano 键盘 / 无线接收器**：需物理插入对应设备。

## 补齐方式（二选一）

1. **物理插入**：先开抓包（`scripts/collect_usb_samples.ps1` 或 USBPcapCMD），
   再插拔目标设备，插上瞬间的 GET_DESCRIPTOR 就会带出 report descriptor；
2. **用现成 CTF 题包**：GitHub/BUUCTF 上的 USB 题 pcap 一般自带完整枚举过程，
   比自采更适合做回归样本。

## 复现命令

```powershell
# 抓 hub1 12 秒（需要 admin；-I 只需每台机跑一次）
& '%Wireshark%\extcap\USBPcapCMD.exe' -I
& '%Wireshark%\extcap\USBPcapCMD.exe' -d '\\.\USBPcap1' -o out.pcap -A --inject-descriptors -s 65535
# 统计
tshark -r out.pcap -Y 'usbhid.data' -T fields -e usbhid.data
```
