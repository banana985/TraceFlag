# -*- coding: utf-8 -*-
"""最小 Web UI：本地单页，展示 analyze 结果（零第三方依赖）。

用法：
    python -m traceflag serve --port 8790
    浏览器打开 http://127.0.0.1:8790/

接口：
    GET /                     页面
    GET /api/analyze?path=... 跑分析，返回 JSON
    GET /api/health           健康检查

说明：设计文档写的是 FastAPI + Vue3，M2 先用标准库把「页面能看结果」跑通，
M4 打包阶段再换 FastAPI（接口契约不变）。
"""
from __future__ import annotations

import json
import os
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..pipeline import analyze

ALLOWED_EXT = {".pcap", ".pcapng", ".cap"}

HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TraceFlag</title>
<style>
:root{--bg:#0f1420;--panel:#171e2e;--line:#26324a;--text:#e6ecf7;--dim:#8ea0bd;
--accent:#4da3ff;--hi:#ff6b6b;--mid:#ffb347;--low:#8ea0bd;--ok:#4cd08a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.6 "Microsoft YaHei",system-ui,sans-serif}
header{padding:18px 24px;border-bottom:1px solid var(--line);display:flex;gap:12px;align-items:center;flex-wrap:wrap}
h1{font-size:18px;margin:0;font-weight:600;letter-spacing:.5px}
h1 span{color:var(--accent)}
input[type=text]{flex:1;min-width:280px;background:var(--panel);border:1px solid var(--line);
color:var(--text);padding:9px 12px;border-radius:8px;outline:none}
input[type=text]:focus{border-color:var(--accent)}
button{background:var(--accent);color:#08101c;border:0;padding:9px 18px;border-radius:8px;
font-weight:600;cursor:pointer}button:disabled{opacity:.5;cursor:wait}
main{padding:20px 24px;display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(340px,1fr))}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}
.card h2{font-size:13px;margin:0 0 12px;color:var(--dim);font-weight:600;letter-spacing:1px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px}
.meta div b{display:block;font-size:16px;color:var(--text)}
.meta div{font-size:12px;color:var(--dim)}
.bar{height:24px;background:#0d1526;border-radius:6px;overflow:hidden;margin:6px 0;position:relative}
.bar i{display:block;height:100%;background:linear-gradient(90deg,#2b6cb0,#4da3ff)}
.bar span{position:absolute;left:10px;top:0;line-height:24px;font-size:12px}
.bar em{position:absolute;right:10px;top:0;line-height:24px;font-size:12px;color:var(--dim);font-style:normal}
.row{display:flex;gap:10px;align-items:flex-start;padding:8px 0;border-bottom:1px dashed var(--line)}
.row:last-child{border:0}
.badge{font-size:11px;padding:2px 8px;border-radius:20px;white-space:nowrap;flex:0 0 auto}
.b-hi{background:rgba(255,107,107,.15);color:var(--hi)}
.b-mid{background:rgba(255,179,71,.15);color:var(--mid)}
.b-low{background:rgba(142,160,189,.15);color:var(--low)}
.txt{word-break:break-all;color:#c7d4ea}
.flag{font-family:Consolas,monospace;color:var(--ok);font-size:15px;word-break:break-all}
.empty{color:var(--dim);padding:8px 0}
#status{color:var(--dim);font-size:12px}
</style></head><body>
<header>
  <h1>Trace<span>Flag</span></h1>
  <input id="path" type="text" placeholder="pcap 路径，例如 C:\\path\\to\\challenge.pcap">
  <button id="go">分析</button>
  <span id="status"></span>
</header>
<main>
  <section class="card"><h2>概览</h2><div class="meta" id="meta"></div></section>
  <section class="card"><h2>协议分布</h2><div id="proto"></div></section>
  <section class="card"><h2>对象（按可疑度）</h2><div id="arts"></div></section>
  <section class="card"><h2>证据</h2><div id="evs"></div></section>
  <section class="card"><h2>Flag 候选</h2><div id="flags"></div></section>
</main>
<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function levelClass(l){return l==='高'?'b-hi':l==='中'?'b-mid':'b-low'}
async function run(){
  const path=$('#path').value.trim(); if(!path) return;
  $('#go').disabled=true; $('#status').textContent='分析中…';
  try{
    const r=await fetch('/api/analyze?path='+encodeURIComponent(path));
    const d=await r.json();
    if(d.error){$('#status').textContent='错误：'+d.error;return}
    render(d); $('#status').textContent='完成，用时 '+d.meta.elapsed_s+' 秒';
  }catch(e){$('#status').textContent='请求失败：'+e}
  finally{$('#go').disabled=false}
}
function render(d){
  const m=d.meta,s=d.summary;
  $('#meta').innerHTML=[
    ['包数',m.packets],['时长(秒)',m.duration_s??'-'],['格式',m.format],
    ['tshark',m.tshark_version],['无线头',m.wireless?'有':'无'],
    ['耗时(秒)',m.elapsed_s],['内存(MB)',m.peak_mem_mb??'-'],['文件',m.file]
  ].map(([k,v])=>`<div><b>${esc(v)}</b>${esc(k)}</div>`).join('');
  const total=Object.values(s.protocols||{}).reduce((a,b)=>a+b,0)||1;
  $('#proto').innerHTML=Object.entries(s.protocols||{}).map(([k,v])=>
    `<div class="bar"><i style="width:${(v/total*100).toFixed(1)}%"></i><span>${esc(k)}</span><em>${v}</em></div>`
  ).join('')||'<div class="empty">无</div>';
  $('#arts').innerHTML=(s.top_artifacts||[]).map(a=>
    `<div class="row"><span class="badge ${a.score>=.8?'b-hi':a.score>=.5?'b-mid':'b-low'}">${a.score}</span>
     <span class="txt">${esc(a.label)}</span></div>`
  ).join('')||'<div class="empty">无对象</div>';
  $('#evs').innerHTML=(d.evidence||[]).slice(0,30).map(e=>
    `<div class="row"><span class="badge ${levelClass(e.level)}">${esc(e.level)}</span>
     <span class="txt">${esc(e.text)}</span></div>`
  ).join('')||'<div class="empty">无证据</div>';
  const f=s.flag_candidates||[];
  $('#flags').innerHTML=f.length?f.map(x=>`<div class="flag">${esc(x)}</div>`).join(''):'<div class="empty">无</div>';
}
$('#go').onclick=run;
$('#path').addEventListener('keydown',e=>{if(e.key==='Enter')run()});
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    workdir: str = ""
    # 评审 P1：ThreadingHTTPServer 会并发起多个 analyze（每个都拉 tshark），
    # 加全局单任务锁，正在分析时直接拒绝，避免本地被并发请求拖爆
    _analyze_lock = threading.Lock()

    def log_message(self, fmt, *args):  # 静默默认日志
        pass

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send(200, HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        if parsed.path == "/api/health":
            self._json({"ok": True})
            return
        if parsed.path == "/api/analyze":
            qs = urllib.parse.parse_qs(parsed.query)
            pcap = (qs.get("path") or [""])[0]
            if not pcap or not os.path.isfile(pcap):
                self._json({"error": "文件不存在"}, 400)
                return
            # 评审 P0-5：只允许抓包后缀，防任意路径分析
            if os.path.splitext(pcap)[1].lower() not in ALLOWED_EXT:
                self._json({"error": "只支持 .pcap / .pcapng / .cap 文件"}, 400)
                return
            try:
                if not Handler._analyze_lock.acquire(blocking=False):
                    self._json({"error": "已有分析任务在跑，请稍后再试"}, 429)
                    return
                try:
                    result = analyze(pcap, workdir=self.workdir or None)
                finally:
                    Handler._analyze_lock.release()
            except Exception as exc:  # 详情只进服务端日志，不回显给客户端
                import sys
                import traceback
                traceback.print_exc(file=sys.stderr)
                self._json({"error": f"{type(exc).__name__}: 分析失败（详情见服务端日志）"}, 500)
                return
            self._json(result)
            return
        self._json({"error": "not found"}, 404)


def serve(host: str = "127.0.0.1", port: int = 8790, workdir: str = "",
          open_browser: bool = False) -> None:
    Handler.workdir = workdir
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"[警告] 当前绑定 {host}，本工具仅供本机使用，请勿绑定 0.0.0.0 暴露到网络")
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}/"
    print(f"TraceFlag UI: {url}")
    if open_browser:
        import webbrowser
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
