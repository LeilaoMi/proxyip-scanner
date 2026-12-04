#!/usr/bin/env python3
"""proxyip-verify.py 的 property test（只用标准库 random/unittest，不联网）。

覆盖旧 bug 修出来的不变量：trace 解析（200/非 200、有无 colo）、
_parse_trace 对随机字节绝不抛异常、CF 自家段永远跳过、非 CF 段永远
不误跳、候选 ip:port 往返解析（含 IPv6 [addr]:port）、us 当且仅当
loc=US、通过行永远排在失败行前面。
CF 段用独立写死的官方清单（cloudflare.com/ips-v4、ips-v6，2026-12-04
核实），不读被测模块自己的 _CF_NETS，这样缺段的 bug 才测得出来。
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

# Cloudflare 官方公布的段（独立清单，不读被测模块的 _CF_NETS）。
_CF_V4 = [
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
]
_CF_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
]
_CF_NETS_OFFICIAL = [ipaddress.ip_network(c) for c in _CF_V4 + _CF_V6]
# 模块还会跳过 CF DNS 段（1.0.0.0/24、1.1.1.0/24）；反向测试也要排除它们。
_CF_DNS_NETS = [ipaddress.ip_network(c) for c in
                ["1.0.0.0/24", "1.1.1.0/24"]]


def _in_any(ip, nets):
    return any(ip in net for net in nets)


def _fake_probe(fields):
    async def fake(host, port, timeout):
        return True, {"fields": fields, "probe_ms": 1}, False, None
    return fake


def _random_full_range(net):
    """在整段里均匀取一个地址（network_address 到 broadcast_address）。"""
    return ipaddress.ip_address(
        R.randrange(int(net.network_address), int(net.broadcast_address) + 1))


def _random_non_cf_ip(version):
    """随机取一个不该被跳过的 IP：不在 CF/DNS 段里，也不是保留/私有/回环/组播。"""
    for _ in range(1000):
        if version == 4:
            ip = ipaddress.ip_address(R.randrange(0, 2 ** 32))
        else:
            ip = ipaddress.ip_address(R.randrange(0, 2 ** 128))
        if ip.is_private or ip.is_reserved or ip.is_loopback or ip.is_multicast:
            continue
        if _in_any(ip, _CF_NETS_OFFICIAL) or _in_any(ip, _CF_DNS_NETS):
            continue
        return ip
    raise AssertionError("1000 次都没取到不该跳过的 IP")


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
        # 对官方清单里的每一段，在整段里随机取 20 个，全都要被跳过。
        for net in _CF_NETS_OFFICIAL:
            for _ in range(20):
                ip = _random_full_range(net)
                self.assertIsNotNone(pv.skip_reason(ip), str(ip))

    def test_random_non_cf_ip_never_skipped(self):
        # 反向：不在 CF/DNS 段里、也不是保留/私有/回环/组播的 IP，绝不能被误跳。
        for version in (4, 6):
            for _ in range(100):
                ip = _random_non_cf_ip(version)
                self.assertIsNone(pv.skip_reason(ip), str(ip))

    def test_random_candidate_roundtrip(self):
        for _ in range(200):
            ip = ".".join(str(R.randrange(1, 223)) for _ in range(4))
            port = R.choice([443, 8443, 2053])
            host, p = pv._parse_candidate_line(f"{ip}:{port}", 443)
            self.assertEqual((host, p), (ip, port))

    def test_ipv6_candidate_roundtrip(self):
        # IPv6 带端口用 [addr]:port 记法，往返解析要还原。
        for _ in range(100):
            ip = ipaddress.ip_address(R.randrange(0, 2 ** 128))
            port = R.choice([443, 8443, 2053])
            host, p = pv._parse_candidate_line(f"[{ip}]:{port}", 443)
            self.assertEqual((host, p), (str(ip), port))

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
