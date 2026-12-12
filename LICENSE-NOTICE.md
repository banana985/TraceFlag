# 许可说明（LICENSE-NOTICE）

**TraceFlag 0.4.2 采用 MIT 许可证**（见 `LICENSE` 全文）。

## 与 tshark 的分发关系

本仓库自身不含 tshark。Windows 绿色包（Release 附件）内置 tshark 4.4.2（GNU GPL v2），
以**独立进程**调用、**未修改其源码**，与本项目分开分发、互不派生。
使用者可自由替换绿色包内的 tshark。

## 第三方组件

| 组件 | 版本 | 许可 | 分发方式 |
|---|---|---|---|
| tshark / Wireshark | 4.4.2 | GNU GPL v2 | 独立进程调用，未修改源码；仅绿色包内置，附 `LICENSE-TSHARK-GPLv2.txt` |

**安全维护提示**：随包分发的 tshark 版本以发布时点为准，请关注 Wireshark 上游安全公告。

tshark 源码获取：https://www.wireshark.org/download/source/
