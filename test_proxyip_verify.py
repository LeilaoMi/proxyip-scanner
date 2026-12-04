#!/usr/bin/env python3
"""proxyip-verify.py 的单测（只用标准库 unittest）。

跑法：python3 -m unittest discover -v
加载方式：用 importlib 从同目录读 proxyip-verify.py（单文件脚本，非包）。
不联网：探测类测试都用假的 _probe_once；trace 解析是纯函数。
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


def _fake_probe(fields=None, error=None):
    """造一个 _probe_once：成功时回给定的 trace fields，失败时回 error。"""
    async def fake(host, timeout):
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
        return asyncio.run(pv.check_one("203.0.113.7", 3, 0))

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
        async def fake_probe(host, timeout):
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
                ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"],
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


if __name__ == "__main__":
    unittest.main()
