# -*- coding: utf-8 -*-
"""M0 冒烟测试 + golden 真比对 + 安全守护。

运行：
    $env:PYTHONPATH = '...\\traceflag\\src'
    python -m unittest discover -s tests -v

golden 真比对需要 tshark 4.4.2 环境，用开关显式开启：
    $env:TRACEFLAG_HAVE_TSHARK = '1'
"""
from __future__ import annotations

import json
import os
import shutil
import unittest

from traceflag.pipeline import analyze

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "regression", "samples", "shiro.pcapng")
FIXTURE_SQLI = os.path.join(HERE, "regression", "samples", "sqli-blind.pcap")
FIXTURE_DNS = os.path.join(HERE, "regression", "samples", "dns-tunnel.pcap")
FIXTURE_WIFI = os.path.join(HERE, "regression", "samples", "wifi-handshake.pcap")
FIXTURE_WIFI_NG = os.path.join(HERE, "regression", "samples", "wifi-handshake.pcapng")
FIXTURE_WIFI_BE = os.path.join(HERE, "regression", "samples", "wifi-handshake-be.pcapng")
FIXTURE_USB_KB = os.path.join(HERE, "regression", "samples", "usb-keyboard.pcap")
# 大样本（DDCTF2018 24MB / 盲注 23MB）不入库，放 samples-external/，存在才跑
FIXTURE_DDCTF = os.path.join(HERE, "..", "samples-external", "ddctf2018.pcap")
FIXTURE_USB_MOUSE = os.path.join(HERE, "regression", "samples", "usb-mouse.pcap")
FIXTURE_USB_NODESC = os.path.join(HERE, "regression", "samples", "usb-nodesc.pcap")
FIXTURE_USB_7BYTE = os.path.join(HERE, "regression", "samples", "usb-hid-7byte-nodesc.pcap")
FIXTURE_USB_USBMON = os.path.join(HERE, "regression", "samples", "usb-keyboard-usbmon.pcap")
GOLDEN = os.path.join(HERE, "golden", "shiro_v442.json")
HAVE_TSHARK_ENV = os.environ.get("TRACEFLAG_HAVE_TSHARK") == "1"


def load_golden() -> dict:
    with open(GOLDEN, encoding="utf-8") as f:
        return json.load(f)


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE),
                     "需要 tshark 与 samples/shiro.pcapng")
class SmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyze(FIXTURE)

    def test_packet_count(self):
        self.assertEqual(self.result["meta"]["packets"], 25)

    def test_duration(self):
        d = self.result["meta"]["duration_s"]
        self.assertIsNotNone(d)
        self.assertAlmostEqual(d, 31.129, places=2)

    def test_protocol_distribution(self):
        protos = self.result["summary"]["protocols"]
        self.assertEqual(protos.get("http"), 4)
        self.assertEqual(protos.get("dns"), 8)
        self.assertEqual(protos.get("tcp"), 11)

    def test_top_stream(self):
        self.assertEqual(self.result["summary"]["top_streams"].get("0"), 17)


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE),
                     "需要 tshark 与 samples/shiro.pcapng")
class D1ObjectTest(unittest.TestCase):
    """D1 通用对象提取：样本是 Shiro 题，HTTP 体里有 $$$base64$$$ 分块外传。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.workdir = tempfile.mkdtemp(prefix="traceflag-test-")
        cls.result = analyze(FIXTURE, workdir=cls.workdir)

    def test_artifacts_extracted(self):
        # 2 个 HTTP 对象 + 2 段解码产物
        self.assertGreaterEqual(len(self.result["artifacts"]), 4)

    def test_base64_payload_decoded(self):
        texts = " ".join(e["text"] for e in self.result["evidence"])
        self.assertIn("bin", texts)      # ls 输出
        self.assertIn("root", texts)     # $$$cm9vdAo=$$$ → root

    def test_no_garbage_in_evidence(self):
        for e in self.result["evidence"]:
            self.assertNotIn("\ufffd", e["text"])

    def test_evidence_has_level(self):
        for e in self.result["evidence"]:
            self.assertIn(e["level"], ("高", "中", "需人工确认"))


@unittest.skipUnless(HAVE_TSHARK_ENV and shutil.which("tshark"),
                     "golden 真比对需 TRACEFLAG_HAVE_TSHARK=1 与 tshark 4.4.2")
class GoldenCompareTest(unittest.TestCase):
    """真比对：实跑输出必须与 golden 快照一致（字段漂移即红）。"""

    @classmethod
    def setUpClass(cls):
        cls.result = analyze(FIXTURE)
        cls.gold = load_golden()

    def test_meta_fields(self):
        for key in ("packets", "format", "tshark_version", "size_bytes"):
            self.assertEqual(self.result["meta"][key], self.gold["meta"][key], key)

    def test_protocol_snapshot(self):
        self.assertEqual(self.result["summary"]["protocols"],
                         self.gold["summary"]["protocols"])


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_SQLI),
                     "需要 tshark 与 sqli-blind.pcap")
class D4BlindTest(unittest.TestCase):
    """D4 盲注：手造 pcap 里藏 flag{d4_blind_sqli_ok}，必须原样还原。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.result = analyze(FIXTURE_SQLI, workdir=tempfile.mkdtemp(prefix="tf-d4-"))

    def test_recovers_flag(self):
        self.assertIn("flag{d4_blind_sqli_ok}", self.result["summary"]["flag_candidates"])

    def test_artifact_has_confidence(self):
        arts = [a for a in self.result["artifacts"] if "盲注还原" in a["label"]]
        self.assertTrue(arts)
        self.assertGreaterEqual(arts[0]["score"], 0.8)

    def test_hypothesis_ranks_d4_first(self):
        hyps = self.result["summary"]["hypotheses"]
        self.assertEqual(hyps[0]["kind"], "d4_blind_sqli")
        self.assertGreaterEqual(hyps[0]["score"], 0.8)


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_SQLI),
                     "需要 tshark 与 sqli-blind.pcap")
class WebUITest(unittest.TestCase):
    """Web UI 骨架：服务能起、页面能开、接口能跑分析。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        import threading
        from http.server import ThreadingHTTPServer

        from traceflag.web.server import Handler

        Handler.workdir = tempfile.mkdtemp(prefix="tf-web-")
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_page(self):
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=10) as r:
            html = r.read().decode("utf-8")
        self.assertIn("TraceFlag", html)
        self.assertIn("Flag 候选", html)

    def test_reject_non_pcap_path(self):
        """评审 P0-5：只允许抓包后缀，防任意路径读取。"""
        import urllib.parse
        import urllib.request
        q = urllib.parse.urlencode({"path": os.path.abspath(__file__)})
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/analyze?{q}", timeout=10)
            self.fail("应返回 400")
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 400)

    def test_analyze_api(self):
        import json
        import urllib.parse
        import urllib.request
        q = urllib.parse.urlencode({"path": FIXTURE_SQLI})
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/analyze?{q}", timeout=120) as r:
            data = json.loads(r.read().decode("utf-8"))
        self.assertEqual(data["meta"]["packets"], 115)
        self.assertIn("flag{d4_blind_sqli_ok}", data["summary"]["flag_candidates"])


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_DNS),
                     "需要 tshark 与 dns-tunnel.pcap")
class D5TunnelTest(unittest.TestCase):
    """D5 DNS 隧道：手造 pcap 里用 base32 分包藏 flag{d5_dns_tunnel_ok}。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.result = analyze(FIXTURE_DNS, workdir=tempfile.mkdtemp(prefix="tf-d5-"))

    def test_recovers_flag(self):
        self.assertIn("flag{d5_dns_tunnel_ok}", self.result["summary"]["flag_candidates"])

    def test_evidence_from_d5(self):
        dets = {e["detector"] for e in self.result["evidence"]}
        self.assertIn("d5_tunnel", dets)

    def test_hypothesis_ranks_d5_first(self):
        hyps = self.result["summary"]["hypotheses"]
        self.assertEqual(hyps[0]["kind"], "d5_tunnel")


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_WIFI),
                     "需要 tshark 与 wifi-handshake.pcap")
class D3WifiTest(unittest.TestCase):
    """D3 802.11：手造 WPA2 四步握手 + SAE 帧。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.workdir = tempfile.mkdtemp(prefix="tf-d3-")
        cls.result = analyze(FIXTURE_WIFI, workdir=cls.workdir)

    def test_wireless_detected(self):
        self.assertTrue(self.result["meta"]["wireless"])

    def test_hc22000_generated(self):
        arts = [a for a in self.result["artifacts"] if a["kind"] == "hash"]
        self.assertTrue(arts)
        label = arts[0]["label"]
        self.assertIn("WPA*02*", label)

    def test_sae_message(self):
        texts = " ".join(e["text"] for e in self.result["evidence"] if e["detector"] == "d3_wifi")
        self.assertIn("WPA3-SAE", texts)
        self.assertIn("不可离线爆破", texts)

    @unittest.skipUnless(os.path.exists(FIXTURE_WIFI_NG), "缺少 pcapng 样本")
    def test_pcapng_supported(self):
        import tempfile
        res = analyze(FIXTURE_WIFI_NG, workdir=tempfile.mkdtemp(prefix="tf-d3ng-"))
        self.assertTrue(res["meta"]["wireless"])
        self.assertTrue([a for a in res["artifacts"] if a["kind"] == "hash"])

    @unittest.skipUnless(os.path.exists(FIXTURE_WIFI_BE), "缺少大端 pcapng 样本")
    def test_big_endian_pcapng(self):
        """评审 P0-2：大端 pcapng 不能静默失败。"""
        import tempfile
        res = analyze(FIXTURE_WIFI_BE, workdir=tempfile.mkdtemp(prefix="tf-d3be-"))
        self.assertTrue([a for a in res["artifacts"] if a["kind"] == "hash"])
        hyps = {h["kind"]: h for h in res["summary"]["hypotheses"]}
        self.assertIn("d3_wifi", hyps)
        self.assertGreaterEqual(hyps["d3_wifi"]["score"], 0.8)


class D2UsbParserUnitTest(unittest.TestCase):
    """D2 纯解析单测：不需要 tshark，锁住报告描述符与键码表。"""

    KB_DESC = bytes.fromhex(
        "05 01 09 06 a1 01 05 07 19 e0 29 e7 15 00 25 01 75 01 95 08 81 02"
        " 95 01 75 08 81 01"
        " 95 05 75 01 05 08 19 01 29 05 91 02"
        " 95 01 75 03 91 01"
        " 95 06 75 08 15 00 25 65 05 07 19 00 29 65 81 00"
        " c0"
    )

    def test_parse_keyboard_descriptor(self):
        from traceflag.detectors import d2_usb
        fields, uses_id = d2_usb.parse_report_descriptor(self.KB_DESC)
        self.assertFalse(uses_id)
        mods, keys = d2_usb._key_layout(fields)
        self.assertEqual(len(mods), 1)
        self.assertEqual(mods[0].offset, 0)
        self.assertIn(0xE1, mods[0].usages)      # 左 Shift
        self.assertEqual(len(keys), 1)
        self.assertEqual((keys[0].offset, keys[0].size, keys[0].count), (16, 8, 6))

    def test_decode_boot_reports(self):
        from traceflag.detectors import d2_usb
        # f l a g { _ }  → 0x09 0x0F 0x04 0x0A 0x2F(shift) 0x2D(shift) 0x30(shift)
        reports = [
            bytes([0, 0, 0x09, 0, 0, 0, 0, 0]), bytes(8),
            bytes([0, 0, 0x0F, 0, 0, 0, 0, 0]), bytes(8),
            bytes([0x02, 0, 0x2F, 0, 0, 0, 0, 0]), bytes(8),
        ]
        text, presses, _notes = d2_usb.decode_keyboard(reports, [], False, boot=True)
        self.assertEqual(text, "fl{")
        self.assertEqual(presses, 3)

    def test_unknown_layout_is_not_guessed(self):
        """评审口径：拿不准就明说，不许按偏移瞎猜。"""
        from traceflag.detectors import d2_usb
        reports = [bytes.fromhex("020000e0ff0000")] * 5
        points, _moved, _wheel, notes = d2_usb.decode_mouse(reports, [], False, boot=False)
        self.assertEqual(points, [])
        self.assertIn("布局未知", notes)

    def test_svg_trace_written(self):
        import tempfile
        from traceflag.detectors import d2_usb
        out = os.path.join(tempfile.mkdtemp(prefix="tf-svg-"), "t.svg")
        pts = [(0, 0, 1), (10, 0, 1), (10, 10, 1), (0, 10, 1), (0, 0, 1)]
        self.assertTrue(d2_usb.write_trace_svg(out, pts))
        with open(out, encoding="utf-8") as f:
            svg = f.read()
        self.assertIn("<polyline", svg)


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_USB_KB),
                     "需要 tshark 与 usb-keyboard.pcap")
class D2UsbKeyboardTest(unittest.TestCase):
    """D2 键盘：descriptor 驱动还原 flag{usb_hid_ok}。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.workdir = tempfile.mkdtemp(prefix="tf-d2kb-")
        cls.result = analyze(FIXTURE_USB_KB, workdir=cls.workdir)

    def test_recovers_flag(self):
        self.assertIn("flag{usb_hid_ok}", self.result["summary"]["flag_candidates"])

    def test_keystroke_artifact(self):
        arts = [a for a in self.result["artifacts"] if a["kind"] == "keystroke"]
        self.assertTrue(arts)
        self.assertGreaterEqual(arts[0]["score"], 0.9)

    def test_hypothesis_ranks_d2_first(self):
        hyps = self.result["summary"]["hypotheses"]
        self.assertEqual(hyps[0]["kind"], "d2_usb")
        self.assertGreaterEqual(hyps[0]["score"], 0.9)

    def test_evidence_tagged_descriptor(self):
        tags = {t for e in self.result["evidence"] if e["detector"] == "d2_usb"
                for t in e["tags"]}
        self.assertIn("descriptor", tags)


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_USB_MOUSE),
                     "需要 tshark 与 usb-mouse.pcap")
class D2UsbMouseTest(unittest.TestCase):
    """D2 鼠标：descriptor 驱动累积位移，笔画落 SVG。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.workdir = tempfile.mkdtemp(prefix="tf-d2ms-")
        cls.result = analyze(FIXTURE_USB_MOUSE, workdir=cls.workdir)

    def test_trajectory_artifact(self):
        arts = [a for a in self.result["artifacts"] if a["kind"] == "trajectory"]
        self.assertTrue(arts)
        self.assertIn("usb_mouse_", arts[0]["label"])

    def test_svg_written(self):
        self.assertTrue(any(n.startswith("usb_mouse_") and n.endswith(".svg")
                            for n in os.listdir(self.workdir)))

    def test_movement_decoded(self):
        texts = " ".join(e["text"] for e in self.result["evidence"] if e["detector"] == "d2_usb")
        self.assertIn("总位移 200px", texts)


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_USB_NODESC),
                     "需要 tshark 与 usb-nodesc.pcap")
class D2UsbDegradeTest(unittest.TestCase):
    """D2 降级：缺 report descriptor 时走 boot 协议，且必须标注未验证。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.result = analyze(FIXTURE_USB_NODESC, workdir=tempfile.mkdtemp(prefix="tf-d2nd-"))

    def test_boot_fallback_recovers_flag(self):
        self.assertIn("flag{usb_hid_ok}", self.result["summary"]["flag_candidates"])

    def test_marks_boot_protocol(self):
        ev = [e for e in self.result["evidence"] if e["detector"] == "d2_usb"]
        self.assertTrue(ev)
        self.assertIn("boot_protocol", ev[0]["tags"])
        self.assertIn("未验证", ev[0]["text"])

    def test_confidence_capped_below_descriptor_path(self):
        arts = [a for a in self.result["artifacts"] if a["kind"] == "keystroke"]
        self.assertTrue(arts)
        self.assertLess(arts[0]["score"], 0.9)


@unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_USB_7BYTE),
                     "需要 tshark 与 usb-hid-7byte-nodesc.pcap")
class D2UsbHonestFallbackTest(unittest.TestCase):
    """D2 诚实降级：7 字节非标报告 + 无 descriptor → 只导原始 dump，不瞎猜。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.workdir = tempfile.mkdtemp(prefix="tf-d2raw-")
        cls.result = analyze(FIXTURE_USB_7BYTE, workdir=cls.workdir)

    def test_raw_dump_artifact(self):
        arts = [a for a in self.result["artifacts"] if a["kind"] == "raw-dump"]
        self.assertTrue(arts)
        self.assertIn("布局未知", arts[0]["label"])

    def test_no_keystroke_or_trajectory_guess(self):
        kinds = {a["kind"] for a in self.result["artifacts"]}
        self.assertNotIn("keystroke", kinds)
        self.assertNotIn("trajectory", kinds)

    def test_dump_file_written(self):
        self.assertTrue(any(n.startswith("usb_raw_") for n in os.listdir(self.workdir)))

    def test_confidence_stays_low(self):
        ev = [e for e in self.result["evidence"] if e["detector"] == "d2_usb"]
        self.assertTrue(ev)
        self.assertLessEqual(max(e["confidence"] for e in ev), 0.35)


@unittest.skipUnless(os.path.exists(FIXTURE_USB_USBMON),
                     "需要 usb-keyboard-usbmon.pcap")
class D2UsbmonSourceTest(unittest.TestCase):
    """D2 第二种数据源：Linux usbmon（linktype 220），不经过 tshark 也能跑。"""

    def test_keyboard_from_usbmon(self):
        import tempfile
        from traceflag.detectors import d2_usb
        from traceflag.detectors.base import DetectContext
        ctx = DetectContext(pcap=FIXTURE_USB_USBMON,
                            workdir=tempfile.mkdtemp(prefix="tf-usbmon-"))
        res = d2_usb.detect(ctx)
        labels = " ".join(a.label for a in res.artifacts)
        self.assertIn("flag{usb_hid_ok}", labels)
        self.assertTrue(any(a.kind == "keystroke" for a in res.artifacts))
        self.assertTrue(res.evidence)


class PathEncodingTest(unittest.TestCase):
    """回归：抓包路径带中文时不能崩（曾因 subprocess 默认 GBK 解码炸过）。"""

    @unittest.skipUnless(shutil.which("tshark") and os.path.exists(FIXTURE_SQLI),
                         "需要 tshark 与 sqli-blind.pcap")
    def test_chinese_path_analyzes(self):
        import shutil as _shutil
        import tempfile
        workdir = tempfile.mkdtemp(prefix="tf-cn-")
        cn_dir = os.path.join(workdir, "中文目录 测试")
        os.makedirs(cn_dir, exist_ok=True)
        target = os.path.join(cn_dir, "盲注样本.pcap")
        _shutil.copy2(FIXTURE_SQLI, target)
        result = analyze(target, workdir=os.path.join(workdir, "out"))
        self.assertEqual(result["meta"]["file"], "盲注样本.pcap")
        self.assertIn("flag{d4_blind_sqli_ok}", result["summary"]["flag_candidates"])


@unittest.skipUnless(os.path.exists(FIXTURE_DDCTF),
                     "需要 DDCTF2018 样本")
class CrossProtocolTest(unittest.TestCase):
    """跨协议关联：FTP+SMTP 综合流量题串成会话链。"""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.workdir = tempfile.mkdtemp(prefix="tf-cross-")
        cls.result = analyze(FIXTURE_DDCTF, workdir=cls.workdir)

    def test_session_chain_artifact(self):
        arts = [a for a in self.result["artifacts"] if a["kind"] == "session-chain"]
        self.assertTrue(arts)

    def test_ftp_smtp_correlation(self):
        ev = [e for e in self.result["evidence"] if "cross_protocol" in e["tags"]]
        self.assertTrue(ev)
        self.assertIn("FTP", ev[0]["text"])
        self.assertIn("SMTP", ev[0]["text"])


class SelfCheckTest(unittest.TestCase):
    """评审 P1-11：--self-check 能在无/有 tshark 环境下自诊断。"""

    def test_self_check_runs(self):
        import contextlib
        import io
        from traceflag.cli import main
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["self-check"])
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("TraceFlag", out)
        self.assertIn("tshark", out)
        self.assertIn("检测器", out)


class ArchiveTest(unittest.TestCase):
    """D1 嵌套 ZIP：弱口令、zip slip、zip bomb、嵌套递归。"""

    def make_zip(self, entries) -> bytes:
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in entries:
                zf.writestr(name, data)
        return buf.getvalue()

    def test_extract_text_entry(self):
        from traceflag.detectors import archive
        data = self.make_zip([("readme.txt", b"flag{zip_in_zip}")])
        entries, failures = archive.extract_entries(data)
        self.assertEqual(entries[0][0], "readme.txt")
        self.assertIn(b"flag{zip_in_zip}", entries[0][1])
        self.assertEqual(failures, [])

    def test_zip_slip_blocked(self):
        from traceflag.detectors import archive
        data = self.make_zip([("../evil.txt", b"pwned"), ("ok.txt", b"fine")])
        entries, _ = archive.extract_entries(data)
        names = [n for n, _ in entries]
        self.assertNotIn("evil.txt", names)
        self.assertIn("ok.txt", names)

    def test_ads_entry_blocked(self):
        """NTFS 备用数据流写法（a.txt:b）必须拦掉，这是 safe_name 里 ':' 的作用。"""
        from traceflag.detectors import archive
        data = self.make_zip([("payload.txt:hidden", b"ads"), ("plain.txt", b"ok")])
        entries, _ = archive.extract_entries(data)
        names = [n for n, _ in entries]
        self.assertNotIn("payload.txt:hidden", names)
        self.assertIn("plain.txt", names)

    def test_zip_bomb_rejected(self):
        from traceflag.detectors import archive
        # 10MB 零字节 → 压缩后极小，压缩比远超阈值（声明值这一层）
        data = self.make_zip([("boom.bin", b"\x00" * (10 * 1024 * 1024))])
        with self.assertRaises(archive.ZipSkip):
            archive.extract_entries(data)

    def test_zip_total_budget_shared(self):
        """嵌套各层共享累计预算：预算耗尽必须停止并上报。"""
        from traceflag.detectors import d1_objects
        inner = self.make_zip([("secret.txt", b"A" * 4096)])
        outer = self.make_zip([("inner.zip", inner)])
        notes = [n for _, payload, _, n in d1_objects.walk_zip(outer, budget={"left": 1}) if n]
        self.assertTrue(any("预算" in n or "上限" in n for n in notes))

    def test_nested_zip_walk(self):
        from traceflag.detectors import d1_objects
        inner = self.make_zip([("secret.txt", b"flag{nested}")])
        outer = self.make_zip([("inner.zip", inner)])
        chains = [c for c, payload, depth, note in d1_objects.walk_zip(outer) if payload]
        self.assertGreaterEqual(len(chains), 2)  # inner.zip + 里面的 secret.txt
        self.assertTrue(any("secret.txt" in c for c in chains))

    def test_declared_size_spoof_aborted(self):
        """评审 P1：不信任 ZIP 声明的 file_size——流式读必须按实际字节中止。"""
        from traceflag.detectors import archive
        data = self.make_zip([("big.txt", b"A" * (2 * 1024 * 1024))])
        with self.assertRaises(archive.ZipSkip):
            archive.extract_entries(data, max_total=1024 * 1024)


class SecurityTest(unittest.TestCase):
    """M0 审验整改守护：输出与 golden 里不得出现本机绝对路径。"""

    def test_golden_has_no_absolute_path(self):
        if not os.path.exists(GOLDEN):
            self.skipTest("尚未生成 golden 快照")
        with open(GOLDEN, encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn("\\\\Users\\\\", raw)
        self.assertNotIn("C:\\\\", raw)

    def test_result_meta_is_basename_only(self):
        if not os.path.exists(GOLDEN):
            self.skipTest("尚未生成 golden 快照")
        name = load_golden()["meta"]["file"]
        self.assertNotIn("\\", name)
        self.assertNotIn("/", name)
        self.assertNotIn(":", name)


if __name__ == "__main__":
    unittest.main()
