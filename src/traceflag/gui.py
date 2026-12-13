# -*- coding: utf-8 -*-
"""TraceFlag 桌面版（tkinter 原生窗口，零第三方依赖）。

双击 exe 直接开窗口：
- 把 pcap 拖进窗口（或点「选择文件」）→ 分析 → 概览 / 协议分布 / 对象 / 证据 / Flag
- 分析中可点「取消」；子进程调用不弹控制台窗口
"""
from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .pipeline import analyze

BG = "#0f1420"
PANEL = "#171e2e"
LINE = "#26324a"
TEXT = "#e6ecf7"
DIM = "#8ea0bd"
ACCENT = "#4da3ff"
GREEN = "#4cd08a"
RED = "#ff6b6b"
AMBER = "#ffb347"


class App(tk.Tk):
    def __init__(self, pcap: str | None = None):
        super().__init__()
        self.title(f"TraceFlag {__version__} · CTF 流量分析")
        self.geometry("1220x780")
        self.minsize(1000, 660)
        self.configure(bg=BG)
        self.q: queue.Queue = queue.Queue()
        self._busy = False
        self._cancel = threading.Event()
        self._started_at = 0.0
        self._last_dir = os.path.expanduser("~")

        self._build_style()
        self._dark_titlebar()
        self._build_ui()
        if pcap and os.path.isfile(pcap):
            self.path_var.set(pcap)
            self.start()
        self.after(100, self._poll)

    # ---------- 样式 ----------
    def _build_style(self):
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL)
        st.configure("TFrame", background=BG)
        st.configure("Card.TFrame", background=PANEL, relief="flat")
        st.configure("TLabel", background=BG, foreground=TEXT, font=("Microsoft YaHei", 9))
        st.configure("Card.TLabel", background=PANEL, foreground=TEXT, font=("Microsoft YaHei", 9))
        st.configure("Dim.TLabel", background=PANEL, foreground=DIM, font=("Microsoft YaHei", 8))
        st.configure("Hint.TLabel", background=BG, foreground=DIM, font=("Microsoft YaHei", 8))
        st.configure("Title.TLabel", background=PANEL, foreground=DIM,
                     font=("Microsoft YaHei", 9, "bold"))
        st.configure("Big.TLabel", background=PANEL, foreground=TEXT,
                     font=("Microsoft YaHei", 13, "bold"))
        st.configure("Flag.TLabel", background=PANEL, foreground=GREEN,
                     font=("Consolas", 14, "bold"))
        st.configure("TButton", background=ACCENT, foreground="#08101c",
                     font=("Microsoft YaHei", 9, "bold"), borderwidth=0, padding=(14, 7))
        st.map("TButton", background=[("active", "#6fb6ff"), ("disabled", "#37506f")])
        st.configure("Ghost.TButton", background=PANEL, foreground=DIM,
                     font=("Microsoft YaHei", 8), padding=(8, 5))
        st.map("Ghost.TButton", background=[("active", LINE)], foreground=[("active", TEXT)])
        st.configure("Treeview", background="#0d1526", fieldbackground="#0d1526",
                     foreground=TEXT, rowheight=24, borderwidth=0,
                     font=("Microsoft YaHei", 9))
        st.configure("Treeview.Heading", background=PANEL, foreground=DIM,
                     font=("Microsoft YaHei", 8, "bold"), relief="flat")
        st.map("Treeview", background=[("selected", "#1d3352")])
        st.configure("TProgressbar", background=ACCENT, troughcolor="#0d1526",
                     bordercolor=PANEL, lightcolor=ACCENT, darkcolor=ACCENT)

    def _dark_titlebar(self):
        """把系统标题栏切成深色（Windows 10 20H1+ / 11），失败无所谓。"""
        if os.name != "nt":
            return
        try:
            import ctypes
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())
            value = ctypes.c_int(1)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 20, ctypes.byref(value), ctypes.sizeof(value))
        except Exception:
            pass

    # ---------- 布局 ----------
    def _card(self, parent, title, row, col, rowspan=1, colspan=1, sticky="nsew"):
        f = ttk.Frame(parent, style="Card.TFrame", padding=14)
        f.grid(row=row, column=col, rowspan=rowspan, columnspan=colspan,
               sticky=sticky, padx=8, pady=8)
        ttk.Label(f, text=title, style="Title.TLabel").pack(anchor="w", pady=(0, 8))
        return f

    def _build_ui(self):
        top = ttk.Frame(self, padding=(14, 12, 14, 2))
        top.pack(fill="x")
        self.path_var = tk.StringVar()
        entry = tk.Entry(top, textvariable=self.path_var, bg=PANEL, fg=TEXT,
                         insertbackground=TEXT, relief="flat", font=("Consolas", 9))
        entry.pack(side="left", fill="x", expand=True, ipady=8, padx=(0, 8))
        ttk.Button(top, text="选择文件", command=self.pick).pack(side="left", padx=4)
        self.run_btn = ttk.Button(top, text="开始分析", command=self.start)
        self.run_btn.pack(side="left", padx=4)
        self.cancel_btn = ttk.Button(top, text="取消", command=self.cancel,
                                     style="Ghost.TButton")
        self.cancel_btn.pack(side="left", padx=2)
        self.cancel_btn.state(["disabled"])

        bar = ttk.Frame(self, padding=(18, 0, 18, 4))
        bar.pack(fill="x")
        self.status = tk.StringVar(value="点「选择文件」选中 pcap（或把路径粘到输入框），然后点「开始分析」")
        ttk.Label(bar, textvariable=self.status, style="Hint.TLabel").pack(side="left")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=160)
        self.progress.pack(side="right", padx=(8, 0))

        body = ttk.Frame(self)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=2)
        body.columnconfigure(2, weight=2)
        body.rowconfigure(0, weight=1)
        body.rowconfigure(1, weight=2)

        # 概览
        c1 = self._card(body, "概览", 0, 0)
        self.meta = {}
        grid = ttk.Frame(c1, style="Card.TFrame")
        grid.pack(fill="both", expand=True)
        keys = ["包数", "时长(秒)", "格式", "tshark", "无线头", "耗时(秒)", "内存(MB)", "文件"]
        for i, k in enumerate(keys):
            r, c = divmod(i, 2)
            cell = ttk.Frame(grid, style="Card.TFrame")
            cell.grid(row=r, column=c, sticky="w", padx=6, pady=6)
            v = ttk.Label(cell, text="-", style="Big.TLabel")
            v.pack(anchor="w")
            ttk.Label(cell, text=k, style="Dim.TLabel").pack(anchor="w")
            self.meta[k] = v
        self.hyp_label = ttk.Label(c1, text="题型：-", style="Card.TLabel",
                                   wraplength=360, justify="left")
        self.hyp_label.pack(anchor="w", pady=(10, 0))

        # 协议分布
        c2 = self._card(body, "协议分布", 0, 1)
        self.proto_box = ttk.Frame(c2, style="Card.TFrame")
        self.proto_box.pack(fill="both", expand=True)

        # Flag 候选
        c3 = self._card(body, "Flag 候选", 0, 2)
        flag_row = ttk.Frame(c3, style="Card.TFrame")
        flag_row.pack(fill="both", expand=True)
        self.flag_text = tk.Text(flag_row, bg=PANEL, fg=GREEN, relief="flat", wrap="char",
                                 font=("Consolas", 13, "bold"), height=6, width=30,
                                 insertbackground=PANEL, highlightthickness=0)
        self.flag_text.pack(side="left", fill="both", expand=True)
        self.flag_text.configure(state="disabled")
        btn_col = ttk.Frame(flag_row, style="Card.TFrame")
        btn_col.pack(side="right", fill="y", padx=(6, 0))
        ttk.Button(btn_col, text="复制", style="Ghost.TButton",
                   command=self.copy_flag).pack(fill="x", pady=2)
        ttk.Button(btn_col, text="清空", style="Ghost.TButton",
                   command=self.clear).pack(fill="x", pady=2)

        # 对象
        c4 = self._card(body, "对象（按可疑度）", 1, 0)
        self.art_tree = ttk.Treeview(c4, columns=("score", "kind", "label"),
                                     show="headings", height=10)
        art_hbar = ttk.Scrollbar(c4, orient="horizontal", command=self.art_tree.xview)
        self.art_tree.configure(xscrollcommand=art_hbar.set)
        for col, txt, w, anchor in (("score", "分数", 60, "center"),
                                    ("kind", "类型", 90, "center"),
                                    ("label", "对象", 520, "w")):
            self.art_tree.heading(col, text=txt)
            self.art_tree.column(col, width=w, anchor=anchor)
        art_hbar.pack(side="bottom", fill="x")
        self.art_tree.pack(fill="both", expand=True)

        # 证据
        c5 = self._card(body, "证据", 1, 1, colspan=2)
        self.ev_tree = ttk.Treeview(c5, columns=("level", "conf", "text"),
                                    show="headings", height=10)
        ev_hbar = ttk.Scrollbar(c5, orient="horizontal", command=self.ev_tree.xview)
        self.ev_tree.configure(xscrollcommand=ev_hbar.set)
        for col, txt, w, anchor in (("level", "档位", 70, "center"),
                                    ("conf", "置信度", 70, "center"),
                                    ("text", "说明", 560, "w")):
            self.ev_tree.heading(col, text=txt)
            self.ev_tree.column(col, width=w, anchor=anchor, stretch=(col == "text"))
        self.ev_tree.tag_configure("hi", foreground=GREEN)
        self.ev_tree.tag_configure("mid", foreground=AMBER)
        self.ev_tree.tag_configure("low", foreground=DIM)
        ev_hbar.pack(side="bottom", fill="x")
        self.ev_tree.pack(fill="both", expand=True)

    # ---------- 行为 ----------
    def pick(self):
        p = filedialog.askopenfilename(
            title="选择抓包文件", initialdir=self._last_dir,
            filetypes=[("抓包文件", "*.pcap *.pcapng *.cap"), ("所有文件", "*.*")])
        if p:
            self.path_var.set(p)
            self._last_dir = os.path.dirname(p)

    def clear(self):
        self.path_var.set("")
        for w in self.proto_box.winfo_children():
            w.destroy()
        self.art_tree.delete(*self.art_tree.get_children())
        self.ev_tree.delete(*self.ev_tree.get_children())
        self.flag_text.configure(state="normal")
        self.flag_text.delete("1.0", "end")
        self.flag_text.configure(state="disabled")
        for v in self.meta.values():
            v.configure(text="-")
        self.hyp_label.configure(text="题型：-")
        self.status.set("点「选择文件」选中 pcap（或把路径粘到输入框），然后点「开始分析」")

    def copy_flag(self):
        txt = self.flag_text.get("1.0", "end").strip()
        if not txt or txt == "无":
            self.status.set("没有可复制的 flag")
            return
        self.clipboard_clear()
        self.clipboard_append(txt)
        self.status.set("flag 已复制到剪贴板")

    def start(self):
        if self._busy:
            return
        path = self.path_var.get().strip().strip('"')
        if not path or not os.path.isfile(path):
            messagebox.showwarning("TraceFlag", "文件不存在，请重新选择")
            return
        self._last_dir = os.path.dirname(path)
        self._busy = True
        self._cancel.clear()
        self._started_at = time.time()
        self.run_btn.state(["disabled"])
        self.cancel_btn.state(["!disabled"])
        self.progress.start(12)
        self.status.set("分析中… 0s")
        threading.Thread(target=self._work, args=(path,), daemon=True).start()

    def cancel(self):
        self._cancel.set()
        self.cancel_btn.state(["disabled"])
        self.status.set("正在取消（当前阶段结束后停止）…")

    def _work(self, path):
        try:
            r = analyze(path)
            if self._cancel.is_set():
                self.q.put(("cancelled", None))
            else:
                self.q.put(("ok", r))
        except Exception as exc:  # 错误要在窗口里看到
            self.q.put(("err", f"{type(exc).__name__}: {exc}"))

    def _poll(self):
        if self._busy:
            self.status.set(f"分析中… {int(time.time() - self._started_at)}s")
        try:
            kind, payload = self.q.get_nowait()
        except queue.Empty:
            self.after(150, self._poll)
            return
        self._busy = False
        self.progress.stop()
        self.run_btn.state(["!disabled"])
        self.cancel_btn.state(["disabled"])
        if kind == "err":
            self.status.set("分析失败：" + payload)
            messagebox.showerror("TraceFlag", payload)
        elif kind == "cancelled":
            self.status.set("已取消")
        else:
            self.render(payload)
            self.status.set(f"完成，用时 {payload['meta']['elapsed_s']} 秒")
        self.after(150, self._poll)

    def render(self, d):
        m, s = d["meta"], d["summary"]
        vals = {"包数": m["packets"], "时长(秒)": m["duration_s"], "格式": m["format"],
                "tshark": m["tshark_version"], "无线头": "有" if m["wireless"] else "无",
                "耗时(秒)": m["elapsed_s"], "内存(MB)": m["peak_mem_mb"],
                "文件": os.path.basename(m["file"]) if m.get("file") else "-"}
        for k, v in vals.items():
            self.meta[k].configure(text=str(v if v is not None else "-"))

        for w in self.proto_box.winfo_children():
            w.destroy()
        protos = s.get("protocols") or {}
        total = sum(protos.values()) or 1
        for name, cnt in protos.items():
            row = ttk.Frame(self.proto_box, style="Card.TFrame")
            row.pack(fill="x", pady=3)
            ttk.Label(row, text=name, width=14, style="Card.TLabel").pack(side="left")
            bar = ttk.Progressbar(row, maximum=100, value=cnt / total * 100, length=220)
            bar.pack(side="left", padx=6)
            ttk.Label(row, text=str(cnt), style="Dim.TLabel").pack(side="left")

        self.art_tree.delete(*self.art_tree.get_children())
        for a in s.get("top_artifacts") or []:
            self.art_tree.insert("", "end", values=(a["score"], a["kind"], a["label"]))

        self.ev_tree.delete(*self.ev_tree.get_children())
        for e in d.get("evidence") or []:
            tag = "hi" if e["level"] == "高" else ("mid" if e["level"] == "中" else "low")
            self.ev_tree.insert("", "end", values=(e["level"], e["confidence"], e["text"]), tags=(tag,))

        flags = s.get("flag_candidates") or []
        self.flag_text.configure(state="normal")
        self.flag_text.delete("1.0", "end")
        self.flag_text.insert("1.0", "\n".join(flags) if flags else "无")
        self.flag_text.configure(state="disabled")

        hyps = s.get("hypotheses") or []
        self.hyp_label.configure(
            text="题型：" + ("；".join(f"{h['name']}（{h['score']}）" for h in hyps) if hyps else "未识别"))


def run_gui(pcap: str | None = None):
    App(pcap).mainloop()


if __name__ == "__main__":
    run_gui()
