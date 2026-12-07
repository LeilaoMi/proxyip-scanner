#!/usr/bin/env python3
"""候选格式、多端口、复验、纯文本输出、邻段清单的单测（标准库，不联网）。

跑法：python3 -m unittest discover -v
"""
import asyncio
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "proxyip_verify", os.path.join(_HERE, "proxyip-verify.py"))
pv = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pv)


def _write(d, name, text):
    p = os.path.join(d, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    return p


def _row(ip, port=443, ok=True, loc="US", ms=10):
    return {"ip": ip, "port": port, "ok": ok, "exit_ip": ip,
            "exit_colo": "SJC", "exit_loc": loc if ok else None,
            "us": (loc == "US") if ok else None, "probe_ms": ms if ok else None,
            "elapsed_ms": 1, "attempts": 1, "error": None if ok else "x"}


class TestPublicListFormats(unittest.TestCase):
    """常见公开列表写法都能读：ip:port#CC、ip#备注、CSV、空白分隔。
    旧版把 ip:port#CC 整行判成非法端口，公开列表喂进来待验=0。"""

    def _load(self, text, ports=443):
        with tempfile.TemporaryDirectory() as d:
            return pv.load_candidates(_write(d, "c.txt", text), ports)

    def test_port_with_country_tag(self):
        t, s = self._load("45.33.1.1:8443#US\n45.33.1.2:443#JP 东京\n")
        self.assertEqual(t, [("45.33.1.1", 8443), ("45.33.1.2", 443)])
        self.assertEqual(s["skip"], 0)

    def test_ip_with_tag_no_port(self):
        t, _ = self._load("45.33.1.1#US\n")
        self.assertEqual(t, [("45.33.1.1", 443)])

    def test_csv_and_whitespace(self):
        t, _ = self._load("45.33.1.1,2053,US,AS123\n45.33.1.2 8443\n45.33.1.3\tUS\n")
        self.assertEqual(t, [("45.33.1.1", 2053), ("45.33.1.2", 8443),
                             ("45.33.1.3", 443)])

    def test_ipv6_with_tag(self):
        t, _ = self._load("[2600::1]:2096#US\n")
        self.assertEqual(t, [("2600::1", 2096)])

    def test_domain_skipped_with_reason(self):
        t, s = self._load("proxy.example.com:443#US\n")
        self.assertEqual(t, [])
        self.assertEqual(s["skip"], 1)

    def test_comment_lines(self):
        t, _ = self._load("# 注释\n// 也是注释\n\n45.33.1.1\n")
        self.assertEqual(t, [("45.33.1.1", 443)])


class TestMultiPort(unittest.TestCase):
    """--ports：没写端口的行按每个端口各展开；写了端口的只验它自己的。"""

    def test_parse_ports(self):
        self.assertEqual(pv.parse_ports("443,8443"), [443, 8443])
        self.assertEqual(pv.parse_ports("common"), pv.COMMON_PORTS)
        self.assertEqual(pv.parse_ports("443,common"), pv.COMMON_PORTS)
        for bad in ("", "0", "70000", "abc"):
            with self.assertRaises(ValueError):
                pv.parse_ports(bad)

    def test_expand_only_portless_lines(self):
        with tempfile.TemporaryDirectory() as d:
            t, s = pv.load_candidates(_write(d, "c.txt", "45.33.1.1\n45.33.1.2:2053\n"),
                                      [443, 8443])
        self.assertEqual(t, [("45.33.1.1", 443), ("45.33.1.1", 8443),
                             ("45.33.1.2", 2053)])

    def test_dedup_across_ports(self):
        with tempfile.TemporaryDirectory() as d:
            t, s = pv.load_candidates(
                _write(d, "c.txt", "45.33.1.1\n45.33.1.1:8443\n"), [443, 8443])
        self.assertEqual(t, [("45.33.1.1", 443), ("45.33.1.1", 8443)])
        self.assertEqual(s["dup"], 1)

    def _targets(self, argv_extra, text="45.33.1.1\n"):
        captured = {}

        async def fake_scan(*args, **kwargs):
            captured["targets"] = list(args[0])

        with tempfile.TemporaryDirectory() as d:
            cand = _write(d, "c.txt", text)
            argv = ["proxyip-verify.py", "--candidates", cand,
                    "--out", os.path.join(d, "o.json"),
                    "--no-preflight", "--quiet"] + argv_extra
            with mock.patch.object(pv, "_scan", fake_scan), \
                    mock.patch.object(sys, "argv", argv):
                pv.main()
        return captured["targets"]

    def test_cli_ports_common(self):
        t = self._targets(["--ports", "common"])
        self.assertEqual([p for _, p in t], pv.COMMON_PORTS)

    def test_cli_port_legacy(self):
        self.assertEqual(self._targets(["--port", "2053"]), [("45.33.1.1", 2053)])

    def test_cli_port_and_ports_conflict(self):
        with self.assertRaises(SystemExit):
            self._targets(["--port", "443", "--ports", "8443"])

    def test_multiple_sources(self):
        captured = {}

        async def fake_scan(*args, **kwargs):
            captured["targets"] = list(args[0])

        with tempfile.TemporaryDirectory() as d:
            a = _write(d, "a.txt", "45.33.1.1\n")
            b = _write(d, "b.txt", "45.33.1.2:8443#US\n45.33.1.1\n")
            argv = ["proxyip-verify.py", "--candidates", a, "--candidates", b,
                    "--out", os.path.join(d, "o.json"), "--no-preflight", "--quiet"]
            with mock.patch.object(pv, "_scan", fake_scan), \
                    mock.patch.object(sys, "argv", argv):
                pv.main()
        self.assertEqual(captured["targets"], [("45.33.1.1", 443), ("45.33.1.2", 8443)])

    def test_scan_cap_counts_ports(self):
        # 一个 /16 本来刚好在上限内，乘上 2 个端口就超了
        with tempfile.TemporaryDirectory() as d:
            argv = ["proxyip-verify.py", "--scan-cidr", "45.32.0.0/16",
                    "--ports", "443,8443", "--out", os.path.join(d, "o.json"),
                    "--no-preflight", "--quiet"]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(pv.main(), 2)


class TestOutputs(unittest.TestCase):
    """纯文本输出、出口国家过滤、按国家/端口计数、邻段清单。"""

    def _run(self, rows, extra=None):
        async def fake_scan(*args, **kwargs):
            kwargs["results"].extend(rows)

        d = tempfile.mkdtemp()
        cand = _write(d, "c.txt", "45.33.1.1\n")
        out = os.path.join(d, "o.json")
        argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                "--no-preflight", "--quiet"] + (extra or [])
        with mock.patch.object(pv, "_scan", fake_scan), \
                mock.patch.object(sys, "argv", argv):
            rc = pv.main()
        return rc, d, out

    def test_txt_round_trips(self):
        rows = [_row("45.33.1.1", 8443, ms=5), _row("45.33.1.2", 443, loc="JP", ms=9),
                _row("2600::1", 2053, ms=7), _row("45.33.1.3", ok=False)]
        rc, d, out = self._run(rows)
        self.assertEqual(rc, 0)
        with open(os.path.join(d, "o.txt"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual(lines, ["45.33.1.1:8443#US", "[2600::1]:2053#US",
                                 "45.33.1.2:443#JP"])
        # 再喂回去能原样读出
        t, s = pv.load_candidates(os.path.join(d, "o.txt"), 443)
        self.assertEqual(t, [("45.33.1.1", 8443), ("2600::1", 2053), ("45.33.1.2", 443)])
        with open(out, encoding="utf-8") as f:
            summary = json.load(f)
        self.assertEqual(summary["passed_by_loc"], {"US": 2, "JP": 1})
        self.assertEqual(summary["passed_by_port"], {"8443": 1, "2053": 1, "443": 1})

    def test_country_filter_only_txt(self):
        rows = [_row("45.33.1.1"), _row("45.33.1.2", loc="JP")]
        rc, d, out = self._run(rows, ["--country", "us"])
        with open(os.path.join(d, "o.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read().splitlines(), ["45.33.1.1:443#US"])
        with open(out, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["passed"], 2)

    def test_expand24(self):
        rows = [_row("45.33.1.1"), _row("45.33.1.200", 8443), _row("45.34.2.3"),
                _row("2600::1"), _row("45.35.0.1", ok=False)]
        rc, d, out = self._run(rows, ["--expand24", "n.txt"])
        self.assertEqual(rc, 0)
        # 相对路径落在 --out 所在目录
        with open(os.path.join(d, "n.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read().splitlines(), ["45.33.1.0/24", "45.34.2.0/24"])

    def test_expand24_cannot_escape_out_dir(self):
        rc, d, out = self._run([_row("45.33.1.1")], ["--expand24", "../escape.txt"])
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(d), "escape.txt")))
        self.assertTrue(os.path.exists(os.path.join(d, "escape.txt")))

    def test_cidr_file_accepts_expand24_output(self):
        captured = {}

        async def fake_scan(*args, **kwargs):
            captured["n"] = len(args[0])

        with tempfile.TemporaryDirectory() as d:
            nets = _write(d, "n.txt", "45.33.1.0/24\n# 注释\n45.34.2.0/30\n")
            argv = ["proxyip-verify.py", "--cidr-file", nets, "--out",
                    os.path.join(d, "o.json"), "--no-preflight", "--quiet"]
            with mock.patch.object(pv, "_scan", fake_scan), \
                    mock.patch.object(sys, "argv", argv):
                pv.main()
        self.assertEqual(captured["n"], 254 + 2)


class TestConfirm(unittest.TestCase):
    """--confirm N：通过的再探 N 轮，全过才算 stable，只有 stable 进 passed。"""

    def test_confirm_marks_flaky(self):
        calls = {}

        async def fake_probe(host, port, timeout):
            calls[host] = calls.get(host, 0) + 1
            if host == "45.33.1.2" and calls[host] == 2:
                return False, None, True, "TimeoutError"
            return True, {"fields": {"colo": "SJC"}, "probe_ms": 20}, False, None

        rows = [_row("45.33.1.1", ms=10), _row("45.33.1.2", ms=10),
                _row("45.33.1.3", ok=False)]
        with mock.patch.object(pv, "_probe_once", fake_probe):
            asyncio.run(pv._confirm(rows, 3, 3, 5, 0))
        a, b, c = rows
        self.assertEqual((a["confirm_ok"], a["confirm_total"], a["stable"]), (3, 3, True))
        self.assertEqual((b["confirm_ok"], b["stable"]), (2, False))
        self.assertNotIn("stable", c)
        self.assertEqual(calls.get("45.33.1.3"), None)  # 失败的不复验
        self.assertEqual(a["probe_ms"], 20)  # 中位数 [10,20,20,20]

    def test_confirm_filters_passed(self):
        async def fake_scan(*args, **kwargs):
            kwargs["results"].extend([_row("45.33.1.1"), _row("45.33.1.2")])

        async def fake_probe(host, port, timeout):
            if host == "45.33.1.2":
                return False, None, True, "TimeoutError"
            return True, {"fields": {"colo": "SJC"}, "probe_ms": 5}, False, None

        with tempfile.TemporaryDirectory() as d:
            cand = _write(d, "c.txt", "45.33.1.1\n")
            out = os.path.join(d, "o.json")
            argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                    "--no-preflight", "--quiet", "--confirm", "2",
                    "--confirm-interval", "0"]
            with mock.patch.object(pv, "_scan", fake_scan), \
                    mock.patch.object(pv, "_probe_once", fake_probe), \
                    mock.patch.object(sys, "argv", argv):
                self.assertEqual(pv.main(), 0)
            with open(out, encoding="utf-8") as f:
                summary = json.load(f)
        self.assertEqual(summary["passed_ips"], ["45.33.1.1"])
        self.assertEqual(summary["confirm_rounds"], 2)


class TestReviewFixes(unittest.TestCase):
    """CodeRabbit 审出来的问题：输出互相覆盖、覆盖输入、复验被中断、偶数中位数、
    重复段计数、排序口径。"""

    def _main(self, d, argv_tail, fake_scan=None, cand_name="c.txt"):
        cand = _write(d, cand_name, "45.33.1.1\n")

        async def default_scan(*args, **kwargs):
            kwargs["results"].extend([_row("45.33.1.1")])

        argv = ["proxyip-verify.py", "--candidates", cand,
                "--no-preflight", "--quiet"] + argv_tail
        with mock.patch.object(pv, "_scan", fake_scan or default_scan), \
                mock.patch.object(sys, "argv", argv):
            return pv.main()

    def test_expand24_same_as_jsonl_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "run.json")
            self.assertEqual(self._main(d, ["--out", out, "--expand24", "run.jsonl"]), 2)
            self.assertFalse(os.path.exists(out))

    def test_txt_output_would_clobber_input(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "seeds.json")
            rc = self._main(d, ["--out", out], cand_name="seeds.txt")
            self.assertEqual(rc, 2)
            with open(os.path.join(d, "seeds.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "45.33.1.1\n")

    def test_existing_txt_needs_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o.json")
            _write(d, "o.txt", "old\n")
            self.assertEqual(self._main(d, ["--out", out]), 2)
            self.assertEqual(self._main(d, ["--out", out, "--overwrite"]), 0)

    def test_confirm_interrupted_scan_passes_nothing(self):
        async def scan_then_interrupt(*args, **kwargs):
            kwargs["results"].extend([_row("45.33.1.1")])
            raise KeyboardInterrupt

        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o.json")
            rc = self._main(d, ["--out", out, "--confirm", "2"], scan_then_interrupt)
            self.assertEqual(rc, 130)
            with open(out, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["passed_ips"], [])
            with open(os.path.join(d, "o.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "")

    def test_even_median(self):
        async def probe(host, port, timeout):
            return True, {"fields": {}, "probe_ms": 30}, False, None

        rows = [_row("45.33.1.1", ms=10)]
        with mock.patch.object(pv, "_probe_once", probe):
            asyncio.run(pv._confirm(rows, 3, 1, 5, 0))
        self.assertEqual(rows[0]["probe_ms"], 20)

    def test_duplicate_cidr_counted_once(self):
        captured = {}

        async def fake_scan(*args, **kwargs):
            captured["n"] = len(args[0])

        with tempfile.TemporaryDirectory() as d:
            argv = ["proxyip-verify.py", "--scan-cidr", "45.33.1.0/30",
                    "--scan-cidr", "45.33.1.0/30", "--ports", "443,8443",
                    "--out", os.path.join(d, "o.json"), "--no-preflight", "--quiet"]
            with mock.patch.object(pv, "_scan", fake_scan), \
                    mock.patch.object(sys, "argv", argv):
                pv.main()
            out = io.StringIO()
            argv[-2:] = ["--dry-run"]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(sys, "stdout", out):
                pv.main()
        self.assertEqual(captured["n"], 4)
        self.assertIn("待验=4", out.getvalue())

    def test_adjacent_cidrs_keep_every_host(self):
        # 相邻段合并后 hosts() 会丢掉 /31 的两端地址：每段各自展开再去重
        captured = {}

        async def fake_scan(*args, **kwargs):
            captured["t"] = sorted(args[0])

        with tempfile.TemporaryDirectory() as d:
            argv = ["proxyip-verify.py", "--scan-cidr", "45.33.1.0/31",
                    "--scan-cidr", "45.33.1.2/31", "--port", "443",
                    "--out", os.path.join(d, "o.json"), "--no-preflight", "--quiet"]
            with mock.patch.object(pv, "_scan", fake_scan), \
                    mock.patch.object(sys, "argv", argv):
                pv.main()
            out = io.StringIO()
            argv[-2:] = ["--dry-run"]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(sys, "stdout", out):
                pv.main()
        self.assertEqual([ip for ip, _ in captured["t"]],
                         ["45.33.1.0", "45.33.1.1", "45.33.1.2", "45.33.1.3"])
        self.assertIn("待验=4", out.getvalue())

    def test_duplicate_big_cidr_not_refused(self):
        with tempfile.TemporaryDirectory() as d:
            argv = ["proxyip-verify.py", "--scan-cidr", "45.32.0.0/16",
                    "--scan-cidr", "45.32.0.0/16", "--dry-run"]
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(pv.main(), 0)

    def test_unstable_sorted_after_stable(self):
        async def fake_scan(*args, **kwargs):
            kwargs["results"].extend([_row("45.33.1.1", ms=1), _row("45.33.1.2", ms=50)])

        async def probe(host, port, timeout):
            if host == "45.33.1.1":
                return False, None, True, "TimeoutError"
            return True, {"fields": {}, "probe_ms": 50}, False, None

        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o.json")
            with mock.patch.object(pv, "_probe_once", probe):
                self._main(d, ["--out", out, "--confirm", "1"], fake_scan)
            with open(out, encoding="utf-8") as f:
                res = json.load(f)["results"]
        self.assertEqual([r["ip"] for r in res], ["45.33.1.2", "45.33.1.1"])


if __name__ == "__main__":
    unittest.main()
