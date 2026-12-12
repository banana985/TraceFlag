# 回归测试与覆盖范围（公开版）

本文公开 TraceFlag 的回归口径与覆盖数据，便于使用者判断「这个东西能解哪些题」。

## 一、测试规模

- **56 项自动化测试**（需 tshark 环境；无 tshark 时为 17 passed + 39 skipped）
- 覆盖：五类检测器、跨协议关联、ZIP 安全防护、Web 白名单、中文路径、golden 快照

```bash
TRACEFLAG_ALLOW_MISMATCH=1 python -m pytest tests -q   # 56 passed
```

## 二、覆盖矩阵（公开样本）

| 题型 | 回归样本 | 检测器 | 结果 |
|---|---|---|---|
| D1 对象提取 | shiro.pcapng（HTTP 外传）、菜刀 webshell 流量 | d1_objects | 命中 0.65~0.9 |
| D2 USB HID | 键盘/鼠标/无描述符/usbmon（4 自造）+ 3 个负面样本 | d2_usb | 键盘击键还原 0.95；非标只导 dump |
| D3 802.11 | aircrack-ng test 集（wpa/wpa2/wpa3）+ 自造握手 | d3_wifi | wpa2 0.9 / wpa3 0.95，导出 hc22000 |
| D4 SQL 盲注 | 自造等值/比较/ASCII 三形态 | d4_blind_sqli | 0.95（自造）；真实多目标样本 0.8 |
| D5 DNS 隧道 | dnscap / dnscat2 / iodine ×2 | d5_tunnel | 全命中 0.7 |
| D5 ICMP 隧道 | 合成样本（固定长度高熵分片） | d5_tunnel | 命中 |
| 综合流量 | FTP+SMTP+ICMP 混合 | d1_cross | 关联链 0.8（flag 仍需人工） |
| **负面**（正常流量 / U 盘 / 枚举） | 7 个 | — | **0 误报** |

## 三、误报率

7 个负面样本全部判为 `unknown` 或诚实降级（raw-dump），**误报率 0%**（验收要求 ≤5%）。

## 四、性能

| 样本 | 包数 | 耗时 |
|---|---|---|
| shiro.pcapng | 25 | 1.3s |
| 菜刀 webshell | 499 | 1.3s |
| DDCTF2018 综合流量 | 10,183 | 5.5s |
| dnscat2 隧道 | 37,950 | 9.4s |
| 正常流量（负面） | 30,000 | 6.8s |

端到端全部 <10s（设计指标：首屏 ≤30s / 完整 ≤3min）。

## 五、已知不覆盖

- 跨协议关联 + 加密载荷解密（如 FTP 下载加密包 + RSA 邮件）——工具只给关联链，flag 需人工
- 非标 USB 设备私有协议（无 descriptor 且非 boot 布局）——只导原始 dump
- WPA3-SAE 离线爆破——不可行，工具会提示改用在线/社工路径
- 高级别多协议嵌套 / 恶意流量库——未系统验证
