# -*- coding: utf-8 -*-
"""子进程统一封装：Windows 下不弹控制台窗口。

GUI 版每次调 tshark 都会闪一个黑色 cmd 窗口——因为 PyInstaller 的 windowed
程序启动控制台子进程时没有 CREATE_NO_WINDOW。所有子进程调用走这里。
"""
from __future__ import annotations

import subprocess
import sys

NO_WINDOW = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0


def run(cmd, **kwargs):
    kwargs.setdefault("creationflags", NO_WINDOW)
    return subprocess.run(cmd, **kwargs)


def popen(cmd, **kwargs):
    kwargs.setdefault("creationflags", NO_WINDOW)
    return subprocess.Popen(cmd, **kwargs)
