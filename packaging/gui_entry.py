# -*- coding: utf-8 -*-
"""PyInstaller 桌面版入口（无控制台窗口）。"""
import sys

from traceflag.gui import run_gui

if __name__ == "__main__":
    pcap = sys.argv[1] if len(sys.argv) > 1 else None
    run_gui(pcap)
