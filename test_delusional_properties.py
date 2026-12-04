#!/usr/bin/env python3
"""proxyip-verify.py 的 property test（只用标准库 random/unittest，不联网）。

覆盖旧 bug 修出来的不变量：trace 解析（200/非 200、有无 colo）、
_parse_trace 对随机字节绝不抛异常、CF 自家段永远跳过、候选 ip:port
往返解析、us 当且仅当 loc=US、通过行永远排在失败行前面。
随机种子固定（20261205），跑法：python3 -m unittest discover -v
"""
import asyncio
import importlib.util
import ipaddress
import os
import random
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "proxyip_verify", os.path.join(_HERE, "proxyip-verify.py"))
pv = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pv)
R = random.Random(20261205)


def _fake_probe(fields):
    async def fake(host, port, timeout):
        return True, {"fields": fields, "probe_ms": 1}, False, None
    return fake


class TestPropertyTrace(unittest.TestCase):
    def test_random_trace_status_and_colo(self):
        # 不变量：200+有colo => 通过；否则失败，绝不抛异常
        for _ in range(200):
            status = R.choice([200, 200, 404, 500, 301])
            colo = R.choice(["SJC", "NRT", None])
            body = "fl=1\n"
            if colo:
                body += f"colo={colo}\nloc={R.choice(['US', 'JP', 'DE'])}\n"
            data = f"HTTP/1.1 {status} X\r\n\r\n".encode() + body.encode()
            fields, err = pv._parse_trace(data)
            if status == 200 and colo:
                self.assertIsNone(err, data)
                self.assertEqual(fields["colo"], colo)
            else:
                self.assertIsNone(fields, data)
                self.assertIsNotNone(err)

    def test_random_bytes_never_raises(self):
        for _ in range(500):
            data = bytes(R.randrange(256) for _ in range(R.randrange(0, 200)))
            try:
                fields, err = pv._parse_trace(data)
            except Exception as e:
                self.fail(f"_parse_trace 抛异常，反例: {data!r} -> {e}")
            # _parse_trace 的约定：成功回 (fields, None)，失败回 (None, err)，二者恰好一个是 None
            self.assertTrue((fields is None) ^ (err is None), data)


class TestPropertySkipAndParse(unittest.TestCase):
    def test_random_cf_ip_always_skipped(self):
        for net in pv._CF_NETS:
            for _ in range(20):
                if net.version == 4:
                    n = R.randrange(int(net.network_address),
                                    int(net.broadcast_address) + 1)
                else:
                    n = int(net.network_address) + R.randrange(1000)
                ip = ipaddress.ip_address(n)
                self.assertIsNotNone(pv.skip_reason(ip), str(ip))

    def test_random_candidate_roundtrip(self):
        for _ in range(200):
            ip = ".".join(str(R.randrange(1, 223)) for _ in range(4))
            port = R.choice([443, 8443, 2053])
            host, p = pv._parse_candidate_line(f"{ip}:{port}", 443)
            self.assertEqual((host, p), (ip, port))

    def test_us_invariant_over_random_loc(self):
        orig = pv._probe_once
        try:
            for _ in range(50):
                loc = R.choice(["US", "JP", "DE", "GB", None])
                fields = {"ip": "203.0.113.7", "colo": "SJC"}
                if loc:
                    fields["loc"] = loc
                pv._probe_once = _fake_probe(fields)
                row = asyncio.run(pv.check_one("203.0.113.7", 443, 3, 0))
                expected = (loc == "US") if loc else None
                self.assertIs(row["us"], expected, f"loc={loc}")
                self.assertTrue(row["ok"])
        finally:
            pv._probe_once = orig


class TestPropertySort(unittest.TestCase):
    def test_passed_always_first(self):
        for _ in range(100):
            rows = [{"ok": R.choice([True, False]), "probe_ms": R.choice([None, 1, 100])} for _ in range(20)]
            s = sorted(rows, key=pv._sort_key)
            seen_fail = False
            for r in s:
                if not r["ok"]:
                    seen_fail = True
                if r["ok"] and seen_fail:
                    self.fail("通过的行排在失败行之后，反例")


if __name__ == "__main__":
    unittest.main()
