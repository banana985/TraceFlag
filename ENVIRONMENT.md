# 环境即代码

> 目标：任何一台 Windows 机器照本文档 5 分钟跑通测试，不再出现「沙箱缺 tshark 导致 skipped」。

## 1 运行时

| 组件 | 版本 | 说明 |
|---|---|---|
| Python | 3.11+（实测 3.12.14） | 运行时零第三方依赖 |
| tshark | **4.4.2**（写死） | `PINNED_TSHARK`；版本不符直接报错，不静默降级 |
| editcap / capinfos | 随 Wireshark 4.4.2 | 分片与元数据（可选，缺了降级） |
| USBPcapCMD.exe | 随 Wireshark 安装勾选 | USB 样例采集用 |

安装：装 Wireshark 4.4.2 时勾选 **USBPcap**，确保 `tshark` 在 PATH。

## 2 环境变量

| 变量 | 作用 |
|---|---|
| `PYTHONPATH` | 指向 `<repo>\src`（未 `pip install -e .` 时必需） |
| `TRACEFLAG_HAVE_TSHARK=1` | 开启 golden 真比对（需 tshark 4.4.2；无 tshark 环境保持关闭） |
| `TRACEFLAG_TSHARK` | 可选，显式指定 tshark 路径（优先于随包目录与 PATH） |

PowerShell：

```powershell
$env:PYTHONPATH = '<repo>\src'
$env:TRACEFLAG_HAVE_TSHARK = '1'
```

## 3 自检（30 秒）

```powershell
tshark -v | Select-Object -First 1          # 应显示 4.4.2
python -m pytest tests -q                    # 期望 53 passed（有 tshark 环境）
python -m traceflag self-check               # 环境/版本/工作目录/可用检测器
python -m traceflag analyze <任一 pcap>      # 期望输出摘要或 --json
```

无 tshark 的沙箱里：golden 真比对与依赖 L2 的用例会 skip，
`python -m traceflag self-check` 会明确显示降级模式与仍可用的检测器。

## 4 复现记录

- 2026-12-10 实测：`53 passed`（Python 3.12.14 / tshark 4.4.2 / Windows 11）
- 早期 M0 基线：`8 passed in 1.22s`（pytest 9.2.0），用于对照字段漂移
