# TraceFlag v0.4.7 · Release Notes

## 这是什么

CTF 流量分析工具：把 pcap 拖进来，直接给「这题考什么 + flag 候选 + 证据链」。
解析交给 tshark，项目只做判题逻辑；**零第三方运行时依赖**，离线可用。

## 亮点

- **五类检测器**：D1 对象提取（含 webshell/菜刀）/ D2 USB HID / D3 802.11 握手
  （导出 hc22000）/ D4 SQL 盲注（等值/比较/ASCII 形态）/ D5 DNS·ICMP 隧道
- **跨协议关联**：FTP 凭证 ↔ SMTP 邮件的会话链证据
- **诚实降级**：看不懂就明说（unknown / 原始 dump），不硬猜
- **零误报**：7 个负面样本 0 误报；56 项回归测试

## 安装

```bash
python -m pip install -e .                       # 安装项目本身（获得 traceflag 命令）
python -m pip install -r requirements-dev.txt    # 测试依赖（pytest）
# 运行时需要 tshark 4.4.2（其他版本设 TRACEFLAG_ALLOW_MISMATCH=1）
traceflag analyze challenge.pcap --json
traceflag self-check
traceflag gui      # 桌面窗口
traceflag serve    # Web UI（仅本机）
```

Windows 免安装绿色包见 GitHub Release 附件（自带 tshark 4.4.2）。

## 验收

```bash
TRACEFLAG_ALLOW_MISMATCH=1 python -m pytest tests -q   # 56 passed
```

## 已知限制

见 `04-说明` 对应的「已知限制与路线图」；简版：
- 综合流量题（跨协议+加密载荷）只给关联链，flag 仍需人工
- 非标 USB 设备只导原始 dump
- 仅验证 Windows x64；CLI 逻辑跨平台

## 许可

MIT（见 `LICENSE`）；随包 tshark 为 GPLv2，独立进程调用、分开分发。
