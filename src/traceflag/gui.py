# -*- coding: utf-8 -*-
"""TraceFlag 桌面版（tkinter 原生窗口，零第三方依赖）。

双击 exe 直接开窗口：选 pcap → 分析 → 概览 / 协议分布 / 对象 / 证据 / Flag 候选。
"""
from __future__ import annotations

import os
import queue
import threading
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
        self.geometry("1180x760")
        self.minsize(980, 640)
        self.configure(bg=BG)
        self.q: queue.Queue = queue.Queue()
        self._build_style()
        self._build_ui()
        if pcap and os.path.isfile(pcap):
            self.path_var.set(pcap)
            self.start()
        self.after(120, self._poll)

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
        st.configure("Title.TLabel", background=PANEL, foreground=DIM,
                     font=("Microsoft YaHei", 9, "bold"))
        st.configure("Big.TLabel", background=PANEL, foreground=TEXT,
                     font=("Microsoft YaHei", 13, "bold"))
        st.configure("Flag.TLabel", background=PANEL, foreground=GREEN,
                     font=("Consolas", 13, "bold"))
        st.configure("TButton", background=ACCENT, foreground="#08101c",
                     font=("Microsoft YaHei", 9, "bold"), borderwidth=0, padding=(14, 7))
        st.map("TButton", background=[("active", "#6fb6ff"), ("disabled", "#37506f")])
        st.configure("Treeview", background="#0d1526", fieldbackground="#0d1526",
                     foreground=TEXT, rowheight=24, borderwidth=0,
                     font=("Microsoft YaHei", 9))
        st.configure("Treeview.Heading", background=PANEL, foreground=DIM,
                     font=("Microsoft YaHei", 8, "bold"), relief="flat")
        st.map("Treeview", background=[("selected", "#1d3352")])
        st.configure("TProgressbar", background=ACCENT, troughcolor="#0d1526",
                     bordercolor=PANEL, lightcolor=ACCENT, darkcolor=ACCENT)

    # ---------- 布局 ----------
    def _card(self, parent, title, row, col, rowspan=1, colspan=1, sticky="nsew"):
        f = ttk.Frame(parent, style="Card.TFrame", padding=14)
        f.grid(row=row, column=col, rowspan=rowspan, columnspan=colspan,
               sticky=sticky, padx=8, pady=8)
        ttk.Label(f, text=title, style="Title.TLabel").pack(anchor="w", pady=(0, 8))
        return f

    def _build_ui(self):
        top = ttk.Frame(self, padding=(14, 12, 14, 4))
        top.pack(fill="x")
        self.path_var = tk.StringVar()
        entry = tk.Entry(top, textvariable=self.path_var, bg=PANEL, fg=TEXT,
                         insertbackground=TEXT, relief="flat", font=("Consolas", 9))
        entry.pack(side="left", fill="x", expand=True, ipady=7, padx=(0, 8))
        ttk.Button(top, text="选择文件", command=self.pick).pack(side="left", padx=4)
        self.run_btn = ttk.Button(top, text="开始分析", command=self.start)
        self.run_btn.pack(side="left", padx=4)
        self.status = tk.StringVar(value="选择 pcap 文件后点「开始分析」")
        ttk.Label(self, textvariable=self.status, style="Dim.TLabel").pack(anchor="w", padx=18)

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
        self.flag_text = tk.Text(c3, bg=PANEL, fg=GREEN, relief="flat", wrap="char",
                                 font=("Consolas", 12, "bold"), height=4, width=24,
                                 insertbackground=PANEL, highlightthickness=0)
        self.flag_text.pack(fill="both", expand=True)
        self.flag_text.configure(state="disabled")

        # 对象
        c4 = self._card(body, "对象（按可疑度）", 1, 0)
        self.art_tree = ttk.Treeview(c4, columns=("score", "kind", "label"),
                                     show="headings", height=10)
        for col, txt, w, anchor in (("score", "分数", 60, "center"),
                                    ("kind", "类型", 90, "center"),
                                    ("label", "对象", 520, "w")):
            self.art_tree.heading(col, text=txt)
            self.art_tree.column(col, width=w, anchor=anchor)
        self.art_tree.pack(fill="both", expand=True)

        # 证据
        c5 = self._card(body, "证据", 1, 1, colspan=2)
        self.ev_tree = ttk.Treeview(c5, columns=("level", "conf", "text"),
                                    show="headings", height=10)
        for col, txt, w, anchor in (("level", "档位", 70, "center"),
                                    ("conf", "置信度", 70, "center"),
                                    ("text", "说明", 560, "w")):
            self.ev_tree.heading(col, text=txt)
            self.ev_tree.column(col, width=w, anchor=anchor, stretch=(col == "text"))
        self.ev_tree.tag_configure("hi", foreground=RED)
        self.ev_tree.tag_configure("mid", foreground=AMBER)
        self.ev_tree.tag_configure("low", foreground=DIM)
        self.ev_tree.pack(fill="both", expand=True)

    # ---------- 行为 ----------
    def pick(self):
        p = filedialog.askopenfilename(
            title="选择抓包文件",
            filetypes=[("抓包文件", "*.pcap *.pcapng *.cap"), ("所有文件", "*.*")])
        if p:
            self.path_var.set(p)

    def start(self):
        path = self.path_var.get().strip().strip('"')
        if not path or not os.path.isfile(path):
            messagebox.showwarning("TraceFlag", "文件不存在，请重新选择")
            return
        self.run_btn.state(["disabled"])
        self.status.set("分析中…")
        threading.Thread(target=self._work, args=(path,), daemon=True).start()

    def _work(self, path):
        try:
            self.q.put(("ok", analyze(path)))
        except Exception as exc:  # 错误要在窗口里看到
            self.q.put(("err", f"{type(exc).__name__}: {exc}"))

    def _poll(self):
        try:
            kind, payload = self.q.get_nowait()
        except queue.Empty:
            self.after(120, self._poll)
            return
        if kind == "err":
            self.status.set("分析失败：" + payload)
            messagebox.showerror("TraceFlag", payload)
        else:
            self.render(payload)
            self.status.set(f"完成，用时 {payload['meta']['elapsed_s']} 秒")
        self.run_btn.state(["!disabled"])
        self.after(120, self._poll)

    def render(self, d):
        m, s = d["meta"], d["summary"]
        vals = {"包数": m["packets"], "时长(秒)": m["duration_s"], "格式": m["format"],
                "tshark": m["tshark_version"], "无线头": "有" if m["wireless"] else "无",
                "耗时(秒)": m["elapsed_s"], "内存(MB)": m["peak_mem_mb"], "文件": m["file"]}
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
