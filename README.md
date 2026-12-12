# TraceFlag

> **免责声明**：本工具仅用于 CTF 竞赛、授权渗透测试与安全学习。使用它分析未授权的流量、还原他人凭据可能违反法律，后果自负。

**CTF 流量题自动候选排序**：把 pcap 拖进来，直接给"这题考什么 + flag 候选 + 证据链"。
解析交给 tshark，我们只做判题逻辑；**零第三方运行时依赖**，离线可用。

![status](https://img.shields.io/badge/tests-56%20passed-brightgreen)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![offline](https://img.shields.io/badge/offline-100%25-orange)
![license](https://img.shields.io/badge/license-MIT-green)

## 一眼看懂的指标

| 指标 | 当前值 |
|---|---|
| 检测器 | **五类齐**：D1 对象提取（含 webshell）/ D2 USB HID / D3 802.11 握手 / D4 SQL 盲注 / D5 DNS·ICMP 隧道 |
| 回归测试 | **56 项全绿**（需 tshark 环境；无 tshark 环境为 17 passed + 39 skipped，依赖 L2 的用例会跳过） |
| 实测置信度* | 盲注 0.95 / DNS 隧道 0.84 / 802.11 握手 0.95 / 键盘击键 0.95 / 菜刀 webshell 0.65 / D4 真题 0.8 |
| 运行时依赖 | 0（标准库 + 自带 tshark 4.4.2） |
| 体积 | 绿色包 53.9MB（含 tshark，2026-12-11 实测） |

\* 基于 11 个回归样本（含真题直链与 CTF² 直取），**不是全题型指标**——未见题型会如实报 unknown 或需人工确认。

## 下载哪个包？

| 你是 | 下这个 | 怎么用 |
|---|---|---|
| **普通用户**（只想做题） | GitHub **Release 附件**：`TraceFlag-v0.4.0-win64.zip` | 解压 → 双击 `TraceFlag.exe` → 拖 pcap。自带 tshark 4.4.2，零依赖 |
| **开发者**（想看代码/改） | 克隆本仓库 | `pip install -e .` 后直接 `traceflag analyze <pcap>`（或 `PYTHONPATH=src python -m traceflag analyze <pcap>`） |
| 只是想快速试一下 | 仓库源码 + 一次命令 | `python -m traceflag analyze <pcap> --json`（需本机有 tshark） |

> 绿色包是唯一「下载即用」的形态；仓库源码需要 Python 3.11+ 与 tshark。

## 10 分钟上手

**桌面版（推荐）**：解压绿色包 → 双击 `TraceFlag.exe` → 选 pcap → 开始分析。

**源码**：
```powershell
$env:PYTHONPATH = '...\traceflag\src'
$env:TRACEFLAG_HAVE_TSHARK = '1'
python -m traceflag analyze challenge.pcap --json
python -m traceflag self-check        # 自诊断：tshark/版本/工作目录/可用检测器
python -m traceflag gui               # 原生窗口
```

## 能检测什么

| 编号 | 题型 | 能力 |
|---|---|---|
| D1 | 通用对象提取 | HTTP/FTP/SMB/SMTP 对象、魔数嗅探、base64、嵌套 ZIP（弱口令 + 炸弹/穿越防护） |
| D2 | USB HID 还原 | 自解析 USBPcap/usbmon；report descriptor 驱动还原键盘击键、鼠标轨迹导出 SVG；无 descriptor 时按 boot 协议降级并标"未验证"，看不懂只导原始 dump |
| D3 | 802.11 握手 | 自解析 pcap/pcapng，四步握手、PMKID、导出 **hashcat hc22000**（`hashcat -m 22000`）、WPA3-SAE 提示 |
| D4 | SQL 盲注 | 三档二值化、函数内参对齐、双极性判定、逐位置信度 |
| D5 DNS / ICMP 隧道 | 同父域高频子域 + 熵剪枝 + 序号重排 + 逐段 base32/hex/base64 解码；**ICMP echo 载荷隧道**（固定长度高熵分片 + 多编码尝试解码） |

输出四件套：`hypothesis`（题型判定，分数接近时标 ambiguous）、`artifacts`（按可疑度排序）、
`evidence`（人话档：高 / 中 / 需人工确认）、`flag_candidates`（带来源与置信度）。

## 设计原则

- **不重造解析轮子**：tshark 做解析，我们只写判题与证据聚合
- **不许静默失败**：版本不符、tshark 部分失败、ZIP 异常、序号空洞都进 `parse_warnings` / 证据
- **结论可解释**：每条证据能定位到检测器与片段，flag 带来源

## 已知限制

- 已回归 11 个样本（2 个真实抓包 + 9 个自造），真题覆盖仍薄——这是当前最大缺口
- USB：非标报告（无 report descriptor 且不是 boot 布局）只导原始 dump，不自动还原
- 仅 Windows x64
- UI 为最小可用版（无时间轴/证据导出/混淆矩阵）

## 开源合规

- 本项目采用 **MIT 许可证**（全文见 `LICENSE`）。
- 运行时以独立进程调用 tshark（Wireshark 4.4.2，GNU GPL v2），**未修改其源码**，
  与本项目**分开分发、互不派生**；绿色包内附 `LICENSE-TSHARK-GPLv2.txt`，
  使用者可自由替换包内 tshark。详见 `LICENSE-NOTICE.md`。
- **tshark 源码获取**：https://www.wireshark.org/download/src/
