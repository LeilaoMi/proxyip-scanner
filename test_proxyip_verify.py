#!/usr/bin/env python3
"""proxyip-verify.py 的单测（只用标准库 unittest）。

跑法：python3 -m unittest discover -v
加载方式：用 importlib 从同目录读 proxyip-verify.py（单文件脚本，非包）。
不联网：探测类测试都用假的 _probe_once；trace 解析是纯函数。
"""
import asyncio
import importlib.util
import io
import ipaddress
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


def _fake_probe(fields=None, error=None):
    """造一个 _probe_once：成功时回给定的 trace fields，失败时回 error。
    签名 (host, port, timeout)，与 _probe_once 一致。"""
    async def fake(host, port, timeout):
        if error is not None:
            return False, None, True, error
        return True, {"fields": fields or {}, "probe_ms": 1}, False, None
    return fake


class TestExitLoc(unittest.TestCase):
    """美国按出口 exit_loc 算：loc= 是 US 为 true，否则 false；没有 loc= 为 null。
    ip-api 不再调：调了就炸。"""

    def setUp(self):
        self._orig_probe = pv._probe_once
        self._orig_geo = getattr(pv, "_geo_lookup", None)

    def tearDown(self):
        pv._probe_once = self._orig_probe
        if self._orig_geo is not None:
            pv._geo_lookup = self._orig_geo
        elif hasattr(pv, "_geo_lookup"):
            delattr(pv, "_geo_lookup")

    def _run_check(self, fields):
        pv._probe_once = _fake_probe(fields)
        pv._geo_lookup = lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("不该调 ip-api"))
        return asyncio.run(pv.check_one("203.0.113.7", 443, 3, 0))

    def test_loc_us_is_us(self):
        row = self._run_check({"ip": "203.0.113.7", "colo": "SJC", "loc": "US"})
        self.assertTrue(row["ok"])
        self.assertEqual(row["exit_loc"], "US")
        self.assertIs(row["us"], True)

    def test_loc_jp_is_not_us(self):
        row = self._run_check({"ip": "203.0.113.7", "colo": "NRT", "loc": "JP"})
        self.assertIs(row["us"], False)

    def test_loc_missing_is_null(self):
        row = self._run_check({"ip": "203.0.113.7", "colo": "SJC"})
        self.assertIsNone(row["us"])

    def test_no_geo_lookup_function(self):
        self.assertFalse(hasattr(pv, "_geo_lookup"), "ip-api 定位函数应已删掉")


class TestInterruptKeepsRows(unittest.TestCase):
    """Ctrl-C 后汇总不为空：_scan 把已验完的行写进共享列表，取消后列表还在。"""

    def setUp(self):
        self._orig_probe = pv._probe_once

    def tearDown(self):
        pv._probe_once = self._orig_probe

    def test_cancel_keeps_completed_rows(self):
        async def fake_probe(host, port, timeout):
            if host in ("203.0.113.1", "203.0.113.2"):
                return True, {"fields": {"ip": host, "colo": "SJC",
                                         "loc": "US"}, "probe_ms": 1}, False, None
            await asyncio.sleep(30)
            return False, None, True, "timeout"
        pv._probe_once = fake_probe
        results = []
        jfp = io.StringIO()

        async def run():
            task = asyncio.create_task(pv._scan(
                [("203.0.113.1", 443), ("203.0.113.2", 443),
                 ("203.0.113.3", 443), ("203.0.113.4", 443)],
                3, 0, 2, True, jfp, results=results))
            for _ in range(200):
                if len(results) >= 2:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(len(results), 2, "先等两个快的完成")
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        asyncio.run(run())
        self.assertEqual(len(results), 2, "取消后共享列表里仍有已验完的两行")
        self.assertTrue(all(r["ok"] for r in results))

    def test_interrupt_writes_partial_summary(self):
        """main() 被 Ctrl-C 中断时，汇总 JSON 里有已验完的行，不是空的。"""
        async def fake_scan(*args, **kwargs):
            results = kwargs.get("results")
            if results is None and len(args) > 6 and isinstance(args[6], list):
                results = args[6]
            if results is None:
                raise AssertionError("main 没有把共享 results 传给 _scan")
            for ip in ("45.33.1.1", "45.33.1.2"):
                results.append({"ip": ip, "ok": True, "exit_ip": ip,
                                "exit_colo": "SJC", "exit_loc": "US", "us": True,
                                "probe_ms": 1, "elapsed_ms": 1, "attempts": 1,
                                "error": None})
            raise KeyboardInterrupt

        with tempfile.TemporaryDirectory() as d:
            cand = os.path.join(d, "c.txt")
            with open(cand, "w", encoding="utf-8") as f:
                f.write("45.33.1.1\n45.33.1.2\n45.33.1.3\n")
            out = os.path.join(d, "out.json")
            argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                    "--no-preflight", "--quiet"]
            with mock.patch.object(pv, "_scan", fake_scan):
                with mock.patch.object(sys, "argv", argv):
                    rc = pv.main()
            self.assertEqual(rc, 130)
            with open(out, encoding="utf-8") as f:
                summary = json.load(f)
            self.assertTrue(summary["interrupted"])
            self.assertEqual(summary["checked"], 2)
            self.assertEqual(len(summary["results"]), 2)
            self.assertEqual(summary["passed"], 2)
            self.assertEqual(summary["us_passed"], 2)


class TestNoGeoFlag(unittest.TestCase):
    """--no-geo 已随 ip-api 一起去掉：传它应被 argparse 拒绝。"""

    def test_no_geo_flag_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            cand = os.path.join(d, "c.txt")
            with open(cand, "w", encoding="utf-8") as f:
                f.write("45.33.1.1\n")
            argv = ["proxyip-verify.py", "--candidates", cand, "--no-geo",
                    "--out", os.path.join(d, "o.json"), "--no-preflight"]
            with mock.patch.object(sys, "argv", argv):
                with self.assertRaises(SystemExit):
                    pv.main()


class TestCandidatePort(unittest.TestCase):
    """候选行支持 ip:port；IPv6 带端口用 [::1]:8443；没写端口用默认端口。"""

    def _load(self, text, default_port=443):
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False, encoding="utf-8") as f:
            f.write(text)
            path = f.name
        try:
            return pv.load_candidates(path, default_port)
        finally:
            os.unlink(path)

    def test_plain_ip_uses_default_port(self):
        targets, stats = self._load("1.2.3.4\n")
        self.assertEqual(targets, [("1.2.3.4", 443)])
        self.assertEqual(stats, {"dup": 0, "skip": 0})

    def test_ip_port(self):
        targets, stats = self._load("1.2.3.4:8443\n")
        self.assertEqual(targets, [("1.2.3.4", 8443)])

    def test_ipv6_bracket_port(self):
        targets, stats = self._load("[2600::1]:8443\n")
        self.assertEqual(targets, [("2600::1", 8443)])

    def test_bare_ipv6_uses_default_port(self):
        targets, stats = self._load("2600::1\n")
        self.assertEqual(targets, [("2600::1", 443)])

    def test_custom_default_port(self):
        targets, stats = self._load("1.2.3.4\n", default_port=2053)
        self.assertEqual(targets, [("1.2.3.4", 2053)])

    def test_bad_port_skipped(self):
        targets, stats = self._load("1.2.3.4:99999\n1.2.3.4:abc\n1.2.3.4:0\n")
        self.assertEqual(targets, [])
        self.assertEqual(stats["skip"], 3)

    def test_cf_and_private_still_skipped(self):
        targets, stats = self._load("104.16.0.1\n192.168.1.1\n")
        self.assertEqual(targets, [])
        self.assertEqual(stats["skip"], 2)


class TestTraceStatus(unittest.TestCase):
    """_parse_trace 验 HTTP 状态码：非 200 判失败。"""

    def test_200_ok(self):
        fields, err = pv._parse_trace(
            b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n"
            b"fl=1\nip=203.0.113.7\ncolo=SJC\nloc=US\n")
        self.assertIsNone(err)
        self.assertEqual(fields["colo"], "SJC")
        self.assertEqual(fields["loc"], "US")

    def test_404_fails(self):
        fields, err = pv._parse_trace(
            b"HTTP/1.1 404 Not Found\r\n\r\nfl=1\ncolo=SJC\nloc=US\n")
        self.assertIsNone(fields)
        self.assertIsNotNone(err)

    def test_500_fails(self):
        fields, err = pv._parse_trace(
            b"HTTP/1.1 500 Internal Server Error\r\n\r\nfl=1\ncolo=SJC\n")
        self.assertIsNone(fields)
        self.assertIsNotNone(err)

    def test_no_status_line_fails(self):
        fields, err = pv._parse_trace(b"\r\n\r\nfl=1\ncolo=SJC\n")
        self.assertIsNone(fields)
        self.assertIsNotNone(err)


class TestScanQueue(unittest.TestCase):
    """_scan 用固定 worker 池消费队列：2000 个目标也不应同时建 2000 个 Task。"""

    def setUp(self):
        self._orig_probe = pv._probe_once

    def tearDown(self):
        pv._probe_once = self._orig_probe

    def test_task_count_stays_bounded(self):
        async def fake_probe(host, *args):
            await asyncio.sleep(0.01)
            return False, None, True, "timeout"
        pv._probe_once = fake_probe
        results = []
        jfp = io.StringIO()
        peak = [0]
        stop = [False]

        async def monitor():
            while not stop[0]:
                peak[0] = max(peak[0], len(asyncio.all_tasks()))
                await asyncio.sleep(0.001)

        async def run():
            mon = asyncio.create_task(monitor())
            try:
                targets = [("198.51.%d.%d" % (i // 256, i % 256), 443)
                           for i in range(2000)]
                await pv._scan(targets, 3, 0, 50, True, jfp, results)
            finally:
                stop[0] = True
                await mon

        asyncio.run(run())
        self.assertEqual(len(results), 2000)
        self.assertLess(peak[0], 100, f"峰值 Task 数 {peak[0]}，应 < 100")


class TestRetriesDefault(unittest.TestCase):
    """--retries 默认：盲扫 0，候选模式 1；显式传参优先。"""

    def _capture(self, mode, extra=None):
        captured = {}

        async def fake_scan(*args, **kwargs):
            captured["retries"] = args[2]
            captured["targets"] = args[0]

        with tempfile.TemporaryDirectory() as d:
            cand = os.path.join(d, "c.txt")
            with open(cand, "w", encoding="utf-8") as f:
                f.write("45.33.1.1\n")
            out = os.path.join(d, "out.json")
            if mode == "scan":
                argv = ["proxyip-verify.py", "--scan-cidr", "192.0.2.0/30",
                        "--out", out, "--no-preflight", "--quiet"]
            else:
                argv = ["proxyip-verify.py", "--candidates", cand,
                        "--out", out, "--no-preflight", "--quiet"]
            argv += (extra or [])
            with mock.patch.object(pv, "_scan", fake_scan):
                with mock.patch.object(sys, "argv", argv):
                    pv.main()
        return captured

    def test_scan_cidr_default_retries_0(self):
        self.assertEqual(self._capture("scan")["retries"], 0)

    def test_candidates_default_retries_1(self):
        self.assertEqual(self._capture("candidates")["retries"], 1)

    def test_explicit_retries_wins(self):
        self.assertEqual(
            self._capture("scan", ["--retries", "2"])["retries"], 2)
        self.assertEqual(
            self._capture("candidates", ["--retries", "2"])["retries"], 2)


class TestFmtTarget(unittest.TestCase):
    """passed_ips 里非 443 记 ip:port，IPv6 记 [ip]:port；行里有 port 字段。"""

    def setUp(self):
        self._orig_probe = pv._probe_once

    def tearDown(self):
        pv._probe_once = self._orig_probe

    def test_fmt(self):
        self.assertEqual(pv._fmt_target("1.2.3.4", 443), "1.2.3.4")
        self.assertEqual(pv._fmt_target("1.2.3.4", 8443), "1.2.3.4:8443")
        self.assertEqual(pv._fmt_target("::1", 443), "::1")
        self.assertEqual(pv._fmt_target("::1", 8443), "[::1]:8443")

    def test_check_one_row_has_port(self):
        pv._probe_once = _fake_probe(
            {"ip": "203.0.113.7", "colo": "SJC", "loc": "US"})
        row = asyncio.run(pv.check_one("203.0.113.7", 8443, 3, 0))
        self.assertEqual(row["port"], 8443)
        self.assertEqual(row["ip"], "203.0.113.7")


class TestPassedIpsFormat(unittest.TestCase):
    """汇总里 passed_ips / us_passed_ips：443 记裸 IP，非 443 记 ip:port。"""

    def test_passed_ips_use_port(self):
        async def fake_scan(*args, **kwargs):
            results = kwargs.get("results")
            if results is None and len(args) > 6 and isinstance(args[6], list):
                results = args[6]
            if results is None:
                raise AssertionError("main 没有把共享 results 传给 _scan")
            for ip, port in (("1.2.3.4", 443), ("1.2.3.4", 8443),
                             ("::1", 8443)):
                results.append({"ip": ip, "ok": True, "exit_ip": ip,
                                "exit_colo": "SJC", "exit_loc": "US",
                                "us": True, "port": port, "probe_ms": 1,
                                "elapsed_ms": 1, "attempts": 1, "error": None})

        with tempfile.TemporaryDirectory() as d:
            cand = os.path.join(d, "c.txt")
            with open(cand, "w", encoding="utf-8") as f:
                f.write("45.33.1.1\n")
            out = os.path.join(d, "out.json")
            argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                    "--no-preflight", "--quiet"]
            with mock.patch.object(pv, "_scan", fake_scan):
                with mock.patch.object(sys, "argv", argv):
                    rc = pv.main()
            self.assertEqual(rc, 0)
            with open(out, encoding="utf-8") as f:
                summary = json.load(f)
            self.assertEqual(summary["passed"], 3)
            self.assertEqual(summary["us_passed"], 3)
            self.assertEqual(summary["passed_ips"],
                             ["1.2.3.4", "1.2.3.4:8443", "[::1]:8443"])
            self.assertEqual(summary["us_passed_ips"],
                             ["1.2.3.4", "1.2.3.4:8443", "[::1]:8443"])


class TestTimeoutFloat(unittest.TestCase):
    """--timeout 接受小数（如 2.5 秒）。"""

    def _capture_timeout(self, timeout_arg):
        captured = {}

        async def fake_scan(*args, **kwargs):
            captured["timeout"] = args[1]

        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "out.json")
            argv = ["proxyip-verify.py", "--scan-cidr", "192.0.2.0/30",
                    "--timeout", timeout_arg, "--out", out,
                    "--no-preflight", "--quiet"]
            with mock.patch.object(pv, "_scan", fake_scan):
                with mock.patch.object(sys, "argv", argv):
                    pv.main()
        return captured.get("timeout")

    def test_float_timeout_accepted(self):
        self.assertEqual(self._capture_timeout("2.5"), 2.5)

    def test_int_timeout_still_works(self):
        self.assertEqual(self._capture_timeout("3"), 3)


class TestCfIpv6Skip(unittest.TestCase):
    """CF 公布的 IPv6 段进跳过表（以 cloudflare.com/ips-v6 官方页为准，2026-12-05 核实）。"""

    CF_V6_SAMPLES = [
        "2400:cb00::1", "2606:4700::1", "2803:f800::1", "2405:b500::1",
        "2405:8100::1", "2a06:98c0::1", "2c0f:f248::1",
    ]

    def test_cf_ipv6_ranges_skipped(self):
        for sample in self.CF_V6_SAMPLES:
            with self.subTest(ip=sample):
                self.assertEqual(
                    pv.skip_reason(ipaddress.ip_address(sample)), "CF 自家段")

    def test_cf_dns_v6_covered_by_2606_4700(self):
        # 2606:4700:4700::/48 在 2606:4700::/32 里面，不用单列
        self.assertEqual(
            pv.skip_reason(ipaddress.ip_address("2606:4700:4700::1111")),
            "CF 自家段")

    def test_non_cf_ipv6_not_skipped(self):
        self.assertIsNone(pv.skip_reason(ipaddress.ip_address("2600::1")))

    def test_cf_ipv4_still_skipped(self):
        self.assertEqual(
            pv.skip_reason(ipaddress.ip_address("104.16.0.1")), "CF 自家段")
        self.assertIsNone(pv.skip_reason(ipaddress.ip_address("8.8.8.8")))


class TestControlIp(unittest.TestCase):
    """--control-ip 让预检的对照 IP 可覆盖（默认 107.148.118.151）。"""
    def _run_main(self, extra):
        recorded = {}

        async def fake_preflight(timeout, control_ip=None):
            recorded["timeout"] = timeout
            recorded["control_ip"] = control_ip
            return ("ok", "fake")

        async def fake_scan(*args, **kwargs):
            return None

        with tempfile.TemporaryDirectory() as d:
            cand = os.path.join(d, "c.txt")
            with open(cand, "w", encoding="utf-8") as f:
                f.write("45.33.1.1\n")
            out = os.path.join(d, "out.json")
            argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                    "--quiet"] + extra
            with mock.patch.object(pv, "preflight", fake_preflight):
                with mock.patch.object(pv, "_scan", fake_scan):
                    with mock.patch.object(sys, "argv", argv):
                        pv.main()
        return recorded

    def test_control_ip_passed_to_preflight(self):
        rec = self._run_main(["--control-ip", "203.0.113.99"])
        self.assertEqual(rec["control_ip"], "203.0.113.99")

    def test_control_ip_default(self):
        rec = self._run_main([])
        self.assertEqual(rec["control_ip"], pv.CONTROL_IP)

    def test_preflight_probes_control_ip(self):
        calls = []

        async def fake_probe(host, port, timeout):
            calls.append(host)
            return True, {"fields": {"ip": host, "colo": "SJC", "loc": "US"},
                          "probe_ms": 1}, False, None

        with mock.patch.object(pv, "_probe_once", fake_probe):
            status, _detail = asyncio.run(
                pv.preflight(3, control_ip="203.0.113.99"))
        self.assertEqual(status, "ok")
        self.assertEqual(calls, [pv.CLOUDFLARE_HOST, "203.0.113.99"])


if __name__ == "__main__":
    unittest.main()


class TestResume(unittest.TestCase):
    """--resume 断点续跑：读已有 .jsonl 跳过已验目标，追加写，汇总按新旧合并。"""

    def _row(self, ip, port=443, ok=True, us=True):
        return {"ip": ip, "port": port, "ok": ok, "exit_ip": ip,
                "exit_colo": "SJC", "exit_loc": "US" if us else "JP",
                "us": us if ok else None, "probe_ms": 1, "elapsed_ms": 1,
                "attempts": 1, "error": None}

    def _write_jsonl(self, path, rows):
        with open(path, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")

    def _run_main_resume(self, d, cand_text, jsonl_rows=None, jsonl_raw=None,
                         extra=None, make_rows=None):
        """跑一次 main()：候选文件 + 可选已有 .jsonl，_scan 用假的（按目标造行并写 jfp）。
        返回 (rc, captured_targets, out_json, out_jsonl)。"""
        cand = os.path.join(d, "c.txt")
        with open(cand, "w", encoding="utf-8") as f:
            f.write(cand_text)
        out = os.path.join(d, "out.json")
        out_jsonl = os.path.join(d, "out.jsonl")
        if jsonl_rows is not None:
            self._write_jsonl(out_jsonl, jsonl_rows)
        if jsonl_raw is not None:
            with open(out_jsonl, "w", encoding="utf-8") as f:
                f.write(jsonl_raw)
        captured = {}

        async def fake_scan(*args, **kwargs):
            targets = args[0]
            jfp = args[5]
            results = kwargs.get("results")
            captured["targets"] = list(targets)
            for host, port in targets:
                row = (make_rows or {}).get((host, port)) or self._row(host, port)
                results.append(row)
                jfp.write(json.dumps(row, ensure_ascii=False) + "\n")
                jfp.flush()

        argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                "--no-preflight", "--quiet", "--resume"] + (extra or [])
        with mock.patch.object(pv, "_scan", fake_scan):
            with mock.patch.object(sys, "argv", argv):
                rc = pv.main()
        return rc, captured.get("targets"), out, out_jsonl

    def test_load_resume_rows(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.jsonl")
            rows = [self._row("45.33.1.1"), self._row("45.33.1.2", port=8443)]
            self._write_jsonl(p, rows)
            got_rows, seen = pv._load_resume_rows(p)
            self.assertEqual(len(got_rows), 2)
            self.assertEqual(seen, {("45.33.1.1", 443), ("45.33.1.2", 8443)})

    def test_load_resume_rows_empty_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "empty.jsonl")
            open(p, "w", encoding="utf-8").close()
            rows, seen = pv._load_resume_rows(p)
            self.assertEqual((rows, seen), ([], set()))
            rows, seen = pv._load_resume_rows(os.path.join(d, "nope.jsonl"))
            self.assertEqual((rows, seen), ([], set()))

    def test_load_resume_rows_skips_corrupt_lines(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write("not json at all\n")
                f.write('{"no_ip": 1}\n')
                f.write(json.dumps(self._row("45.33.1.1")) + "\n")
                f.write('{"ip": 1}\n')
                f.write("\n")
            rows, seen = pv._load_resume_rows(p)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["ip"], "45.33.1.1")
            self.assertEqual(seen, {("45.33.1.1", 443)})

    def test_resume_skips_verified_and_appends(self):
        with tempfile.TemporaryDirectory() as d:
            old = [self._row("45.33.1.1"), self._row("45.33.1.2")]
            rc, targets, out, out_jsonl = self._run_main_resume(
                d, "45.33.1.1\n45.33.1.2\n45.33.1.3\n", jsonl_rows=old)
            self.assertEqual(rc, 0)
            # 只验没验过的那一个
            self.assertEqual(targets, [("45.33.1.3", 443)])
            # .jsonl：旧两行原样保留，再追加一行新的
            with open(out_jsonl, encoding="utf-8") as f:
                lines = f.read().splitlines()
            self.assertEqual(len(lines), 3)
            self.assertEqual([json.loads(x)["ip"] for x in lines],
                             ["45.33.1.1", "45.33.1.2", "45.33.1.3"])

    def test_resume_summary_merges_old_and_new(self):
        with tempfile.TemporaryDirectory() as d:
            old = [self._row("45.33.1.1", ok=True, us=True),
                   self._row("45.33.1.2", ok=False, us=False)]
            rc, _t, out, _j = self._run_main_resume(
                d, "45.33.1.1\n45.33.1.2\n45.33.1.3\n", jsonl_rows=old,
                make_rows={("45.33.1.3", 443): self._row("45.33.1.3", ok=True, us=True)})
            self.assertEqual(rc, 0)
            with open(out, encoding="utf-8") as f:
                summary = json.load(f)
            self.assertEqual(summary["checked"], 3)
            self.assertEqual(summary["passed"], 2)
            self.assertEqual(summary["us_passed"], 2)
            self.assertEqual(summary["passed_ips"], ["45.33.1.1", "45.33.1.3"])
            self.assertEqual(len(summary["results"]), 3)

    def test_resume_ignores_non_target_rows(self):
        with tempfile.TemporaryDirectory() as d:
            old = [self._row("9.9.9.9"), self._row("45.33.1.1")]
            rc, targets, out, out_jsonl = self._run_main_resume(
                d, "45.33.1.1\n45.33.1.2\n", jsonl_rows=old)
            self.assertEqual(rc, 0)
            # 9.9.9.9 不在本次目标里，不应导致 45.33.1.2 被误跳
            self.assertEqual(targets, [("45.33.1.2", 443)])
            # 汇总只算本次目标：9.9.9.9 不进汇总；.jsonl 本身只追加不删，那行还在
            with open(out, encoding="utf-8") as f:
                summary = json.load(f)
            self.assertEqual(summary["checked"], 2)
            self.assertNotIn("9.9.9.9", summary["passed_ips"])
            with open(out_jsonl, encoding="utf-8") as f:
                self.assertEqual(len(f.read().splitlines()), 3)

    def test_resume_retry_failed_reverifies_failed(self):
        with tempfile.TemporaryDirectory() as d:
            old = [self._row("45.33.1.1", ok=True, us=True),
                   self._row("45.33.1.2", ok=False, us=False)]
            # 45.33.1.1 通过（跳过），45.33.1.2 失败（重验，这次通过），45.33.1.3 新的
            rc, targets, out, out_jsonl = self._run_main_resume(
                d, "45.33.1.1\n45.33.1.2\n45.33.1.3\n", jsonl_rows=old,
                extra=["--retry-failed"],
                make_rows={("45.33.1.2", 443): self._row("45.33.1.2", ok=True, us=True),
                          ("45.33.1.3", 443): self._row("45.33.1.3", ok=True, us=False)})
            self.assertEqual(rc, 0)
            # 只跳过通过的 45.33.1.1，失败的 45.33.1.2 重验
            self.assertEqual(targets, [("45.33.1.2", 443), ("45.33.1.3", 443)])
            # .jsonl 只追加：旧 2 行 + 新 2 行 = 4 行（旧失败行还在文件里）
            with open(out_jsonl, encoding="utf-8") as f:
                self.assertEqual(len(f.read().splitlines()), 4)
            # 汇总：同一个 (ip, port) 以最新一行为准，45.33.1.2 只算一次、且是新通过的那行
            with open(out, encoding="utf-8") as f:
                summary = json.load(f)
            self.assertEqual(summary["checked"], 3)
            self.assertEqual(summary["passed"], 3)
            self.assertEqual(summary["passed_ips"],
                             ["45.33.1.1", "45.33.1.2", "45.33.1.3"])

    def test_resume_without_retry_failed_still_skips_failed(self):
        # 不加 --retry-failed 时，失败行照样跳过（行为不变）
        with tempfile.TemporaryDirectory() as d:
            old = [self._row("45.33.1.1", ok=False, us=False)]
            rc, targets, _o, _j = self._run_main_resume(
                d, "45.33.1.1\n45.33.1.2\n", jsonl_rows=old)
            self.assertEqual(rc, 0)
            self.assertEqual(targets, [("45.33.1.2", 443)])

    def test_retry_failed_without_resume_rejected(self):
        # --retry-failed 须与 --resume 一起用，单用报错
        with tempfile.TemporaryDirectory() as d:
            cand = os.path.join(d, "c.txt")
            with open(cand, "w", encoding="utf-8") as f:
                f.write("45.33.1.1\n")
            out = os.path.join(d, "out.json")
            argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                    "--no-preflight", "--quiet", "--retry-failed"]
            with mock.patch.object(sys, "argv", argv):
                with self.assertRaises(SystemExit):
                    pv.main()

    def test_resume_empty_and_corrupt_jsonl_does_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            # 空文件
            rc, targets, _o, _j = self._run_main_resume(
                d, "45.33.1.1\n45.33.1.2\n", jsonl_raw="")
            self.assertEqual(rc, 0)
            self.assertEqual(targets, [("45.33.1.1", 443), ("45.33.1.2", 443)])
        with tempfile.TemporaryDirectory() as d:
            # 损坏行混在里面：坏行跳过，合法行照常用来跳过
            raw = ("not json\n{\"no_ip\": 1}\n"
                   + json.dumps(self._row("45.33.1.1")) + "\n")
            rc, targets, _o, _j = self._run_main_resume(
                d, "45.33.1.1\n45.33.1.2\n", jsonl_raw=raw)
            self.assertEqual(rc, 0)
            self.assertEqual(targets, [("45.33.1.2", 443)])

    def test_resume_bypasses_overwrite_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            # out.json 已存在；--resume 不应被拒绝覆盖
            cand = os.path.join(d, "c.txt")
            with open(cand, "w", encoding="utf-8") as f:
                f.write("45.33.1.1\n")
            out = os.path.join(d, "out.json")
            with open(out, "w", encoding="utf-8") as f:
                f.write("{}")
            out_jsonl = os.path.join(d, "out.jsonl")
            self._write_jsonl(out_jsonl, [self._row("45.33.1.1")])

            async def fake_scan(*args, **kwargs):
                return None

            argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                    "--no-preflight", "--quiet", "--resume"]
            with mock.patch.object(pv, "_scan", fake_scan):
                with mock.patch.object(sys, "argv", argv):
                    self.assertEqual(pv.main(), 0)
            # 不用 --resume 时，原有拒绝覆盖行为不变
            argv = ["proxyip-verify.py", "--candidates", cand, "--out", out,
                    "--no-preflight", "--quiet"]
            with mock.patch.object(pv, "_scan", fake_scan):
                with mock.patch.object(sys, "argv", argv):
                    self.assertEqual(pv.main(), 2)


if __name__ == "__main__":
    unittest.main()
