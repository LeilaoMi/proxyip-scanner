#!/usr/bin/env python3
"""ProxyIP 验证脚本（独立实现，不依赖任何 checker Worker）。

用法（在一次性海外小鸡 / 任何能上网的机器上跑，Python 3.10+，零依赖）：
  # 只验证现成候选 IP（FOFA 网页前几页 / GitHub 列表 / IPDB / TG 来源抄来的）
  python3 proxyip-verify.py --candidates us-candidates.txt --out us-verified.json
  # 小范围试跑：只验前 200 个候选
  python3 proxyip-verify.py --candidates us-candidates.txt --limit 200
  # 盲扫一个 CIDR（须显式给 --scan-cidr；一个 /16 = 65534 个主机地址，单次默认上限 65536）
  python3 proxyip-verify.py --scan-cidr 45.32.0.0/16 --limit 1000 --out trial.json
  # 只算数、不联网
  python3 proxyip-verify.py --scan-cidr 45.32.0.0/16 --dry-run

验证方法（独立探测，不调任何外部 checker）：
  对每个候选 IP 直连 443 做 TLS 握手（SNI=speed.cloudflare.com），再发
  GET /cdn-cgi/trace，解析返回里的 ip=/colo=/loc=。返回里有 colo= 行，
  说明该 IP 真把流量中转到了 Cloudflare 边缘、拿到了真实的 CF 响应，
  这样的 IP 才是 ProxyIP。只看端口开、只看证书、只看 server 头都不够。
  判定口径对齐 cmliu CF-Workers-CheckProxyIP 的 /check（它做的是同一件事：
  TCP→TLS→HTTP→验响应），只是探测点从 Workers 换成了本机直连。

通过的 IP 就是第三方反代优选 IP（进订阅生成器当 Worker 上游）；通过的里面
按探测耗时排，快的更优。单次通过是快照，长期稳不稳要多测几次。

美国口径（2026-12-04 Leo 定：按地理位置算，日本不能算美国）：
  通过的 IP 再查一次定位（ip-api，只查通过的，极少），countryCode==US 才算
  美国 ProxyIP，记在 us_passed_ips 里；定位查不到的 us=null，不算也不否认。
  --no-geo 可跳过定位查询（那时 us 全为 null，只看通过与否）。

容错与续跑：
- 超时/连接类失败默认重试 1 次（--retries 可调，0=不重试；只重试超时与连接
  错误，不重试明确失败——比如证书对不上、响应不是 CF trace）。
- 每验完一个 IP 就追加一行到 <out>.jsonl（逐行落盘，中途被杀也不丢已验完的）；
  正常跑完再写汇总 JSON；Ctrl-C 也会把已验完的写进汇总 JSON（interrupted=true）。
- 跑之前先预检探测链路是否通（--no-preflight 可跳过）：先直连
  speed.cloudflare.com 拿一次 trace（验本机网络+TLS+解析），再用已知通过的
  对照 IP 107.148.118.151 走一遍候选探测（验端到端）；直连 trace 不通直接
  退出（exit 3），不产出一份看着正常的 0/N；对照未通过只警告、不拦。
- 单次盲扫上限在展开地址之前就按算术数好，超大 CIDR 不会先吃光内存才被拒绝；
  --limit 不大于上限时只看前 N 个主机地址，超大 CIDR 也能小步试跑。

安全红线（写死在脚本里，改参数也绕不过）：
- 跳过保留/私有/组播地址段与 CF 自家段（CF 段是 ProxyIP 不能要的反向目标，
  探它既无意义、也容易招惹滥用投诉）；两条输入路径（候选文件 / --scan-cidr）
  都接同一套过滤，不自己扩大范围。
- 默认并发 50、每 IP 超时 3 秒；不要把并发调到几百、超时拉太长，免费/小鸡
  会被盯上。一次只扫一个段，跑完拉回结果再下一个。
- 不要在圣何塞 Oracle 机、家里宽带、国内云上跑；只跑在独立的一次性海外机器上，
  用完删机。跑之前先看那家服务商的使用条款（很多禁扫）。

输出：
- <out>.json：汇总 JSON（mode / checked / passed / us_passed / passed_ips
  / us_passed_ips / results / interrupted）。results 按“通过在前、探测耗时
  从小到大”排；无探测耗时的行排在同组最后。
  每行字段：ip / ok / exit_ip（trace 里 CF 看到的出口 IP）/ exit_colo
  （CF 边缘节点）/ exit_loc（trace 里 loc= 的国家码）/ us（该候选 IP 定位
  是不是美国：true/false/null）/ geo_country（ip-api 给的国家码）
  / probe_ms（本次探测耗时，成功才有）/ elapsed_ms（该 IP 验证总耗时，
  含重试与退避等待）/ attempts（实际试了几次）/ error（未通过的原因）。
- <out>.jsonl：逐行 JSON，完成顺序，每验完一个追加一行；汇总 JSON 是它的排序版。

退出码：0 正常；2 输入/用法错误（文件不存在、CIDR 非法、参数非法、输出文件已存在）；
3 探测链路不通（预检失败，本轮未开始）；130 被 Ctrl-C 中断（汇总已写已验完的部分）。
"""
import argparse
import asyncio
import ipaddress
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from itertools import islice

# TLS SNI 与 HTTP Host：只用 Cloudflare 自己的域名当探针目标，不依赖第三方
CLOUDFLARE_HOST = "speed.cloudflare.com"
CLOUDFLARE_PORT = 443
DEFAULT_TIMEOUT = 3          # 每 IP 每次探测超时（秒，含连接+TLS+读响应）
DEFAULT_RETRIES = 1
DEFAULT_WORKERS = 50         # asyncio 并发数；别调到几百
CONTROL_IP = "107.148.118.151"  # 阳性对照：此前经 cmliu checker 验通过（定位日本，仅作探测链路对照）
# 单次盲扫地址数上限（不含 --force）；一个 /16 = 65534 个主机地址，免费机已吃力
SCAN_CAP = 65536
# CF 官方公布的 IPv4 段（https://www.cloudflare.com/ips-v4/，2026-11-30 核对）
CF_RANGES = [
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
]
# CF 的 DNS 段（1.1.1.1 / 1.0.0.1 实测也被 checker 拒绝，一并跳过）
CF_DNS_RANGES = ["1.0.0.0/24", "1.1.1.0/24"]
_CF_NETS = [ipaddress.ip_network(c) for c in CF_RANGES + CF_DNS_RANGES]
# 读 trace 响应时最多读的字节数（trace 只有几百字节，设上限防慢速 drip）
READ_LIMIT = 65536
READ_CHUNK = 4096

_ssl_ctx = ssl.create_default_context()
_ssl_ctx.check_hostname = True


def _is_cf_range(ip):
    return ip.version == 4 and any(ip in net for net in _CF_NETS)


def skip_reason(ip):
    """输入 IP 不该验的原因；能验返回 None。两条输入路径共用同一套过滤。"""
    if ip.is_private or ip.is_reserved or ip.is_multicast or ip.is_loopback:
        return "保留/私有"
    if _is_cf_range(ip):
        return "CF 自家段"
    return None


def _is_retryable_text(text):
    """超时/连接类错误文本：这类失败可能是网络当时抖了一下，值得重试。"""
    t = (text or "").lower()
    return ("timeout" in t or "timed out" in t or "connection" in t
            or "reset" in t or "eof" in t)


def _blank_row(ip, t0):
    return {"ip": ip, "ok": False, "exit_ip": None, "exit_colo": None,
            "exit_loc": None, "us": None, "geo_country": None,
            "probe_ms": None,
            "elapsed_ms": round((time.time() - t0) * 1000), "error": None}


def _parse_trace(data):
    """解析 /cdn-cgi/trace 响应。返回 (fields, error)：fields 有 colo= 才算拿到 trace。"""
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001 - 解析失败即判未通过
        return None, f"响应解码失败：{e}"
    sep = text.find("\r\n\r\n")
    if sep == -1:
        return None, "响应里没有找到 header/body 分隔"
    body = text[sep + 4:]
    fields = {}
    for line in body.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            fields[k.strip()] = v.strip()
    if "colo" not in fields:
        return None, "响应不是 CF trace（无 colo= 行）"
    return fields, None


async def _probe_once(host, timeout):
    """一次独立探测：连 host:443（SNI=speed.cloudflare.com），GET /cdn-cgi/trace。
    返回 (ok, fields, retryable, error)。fields 仅 ok 时有值。"""
    t0 = time.time()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, CLOUDFLARE_PORT, ssl=_ssl_ctx,
                                    server_hostname=CLOUDFLARE_HOST),
            timeout=timeout)
        req = (f"GET /cdn-cgi/trace HTTP/1.1\r\n"
               f"Host: {CLOUDFLARE_HOST}\r\n"
               f"Connection: close\r\n\r\n")
        writer.write(req.encode())
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        data = b""
        while True:
            chunk = await asyncio.wait_for(reader.read(READ_CHUNK),
                                           timeout=timeout)
            if not chunk:
                break
            data += chunk
            if len(data) > READ_LIMIT:
                break
    except (asyncio.TimeoutError, TimeoutError) as e:
        return False, None, True, f"TimeoutError: {e}"
    except (ConnectionRefusedError, ConnectionResetError,
            ConnectionAbortedError, BrokenPipeError) as e:
        return False, None, True, f"{type(e).__name__}: {e}"
    except ssl.SSLError as e:
        # 证书对不上 SNI（比如候选 IP 上是个路由器后台）：明确失败，不重试
        return False, None, False, f"SSLError（证书与 {CLOUDFLARE_HOST} 不匹配或握手失败）: {e}"
    except (OSError, ValueError) as e:
        retryable = _is_retryable_text(str(e))
        return False, None, retryable, f"{type(e).__name__}: {e}"
    except Exception as e:  # noqa: BLE001 - 逐个记错，不让一个 IP 炸掉整批
        return False, None, _is_retryable_text(str(e)), f"{type(e).__name__}: {e}"
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - 关闭失败不影响判定
                pass
    probe_ms = round((time.time() - t0) * 1000)
    fields, err = _parse_trace(data)
    if err:
        return False, None, False, err
    return True, {"fields": fields, "probe_ms": probe_ms}, False, None


def _geo_lookup(ip, timeout=5):
    """查候选 IP 的定位国家码（ip-api，免费、无 key）。失败返回 None，不报错。"""
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,countryCode"
        req = urllib.request.Request(url, headers={"User-Agent": "proxyip-verify"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.load(r)
    except Exception:  # noqa: BLE001 - 定位查不到只记 unknown，不让它炸掉整行
        return None
    if not isinstance(d, dict) or d.get("status") != "success":
        return None
    return d.get("countryCode")


async def check_one(ip, timeout, retries, want_geo):
    """独立探测验一个 IP；超时/连接类失败按 retries 重试，返回一行结果。
    elapsed_ms 是该 IP 验证的总耗时（含重试与退避等待）。
    通过的 IP 若要定位，在通过后查一次 ip-api（只查通过的）。"""
    t0 = time.time()
    attempts = 0
    row = None
    while True:
        attempts += 1
        ok, res, retryable, err = await _probe_once(ip, timeout)
        if ok:
            fields = res["fields"]
            row = _blank_row(ip, t0)
            row.update({
                "ok": True,
                "exit_ip": fields.get("ip"),
                "exit_colo": fields.get("colo"),
                "exit_loc": fields.get("loc"),
                "probe_ms": res["probe_ms"],
                "error": None,
            })
            break
        if not retryable or attempts > retries:
            row = _blank_row(ip, t0)
            row["error"] = err or "未通过（无详情）"
            break
        await asyncio.sleep(0.5 * attempts)
    if row["ok"] and want_geo:
        # 只查通过的；to_thread 避免阻塞事件循环
        country = await asyncio.to_thread(_geo_lookup, ip)
        row["geo_country"] = country
        row["us"] = (country == "US") if country else None
    row["attempts"] = attempts
    row["elapsed_ms"] = round((time.time() - t0) * 1000)
    return row


async def preflight(timeout):
    """预检探测链路。返回 (status, detail)：
    ok=链路通、对照片过；warn=直连 trace 通但对照未通过；down=直连 trace 不通。"""
    ok, _res, _retry, err = await _probe_once(CLOUDFLARE_HOST, timeout)
    if not ok:
        return "down", f"直连 {CLOUDFLARE_HOST} 的 trace 不通：{err}。本机网络或探测链路有问题"
    ok2, _res2, _retry2, err2 = await _probe_once(CONTROL_IP, timeout)
    if ok2:
        return "ok", f"对照 {CONTROL_IP} 通过（探测链路正常）"
    return "warn", (f"对照 {CONTROL_IP} 未通过（{err2}），"
                    "直连 trace 正常，可能是对照 IP 已失效；继续跑，结果需谨慎解读")


def count_hosts(net):
    """算术数主机地址数，不展开（/16=65534；/31=2、/32=1；IPv6=总数-1）。"""
    if net.version == 6:
        return net.num_addresses - 1
    if net.prefixlen >= 31:
        return net.num_addresses
    return net.num_addresses - 2


def load_candidates(path):
    """读候选文件：去重、跳过保留/私有与 CF 自家段。返回 (ips, stats)。"""
    ips, seen, stats = [], set(), {"dup": 0, "skip": 0}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            ip = ipaddress.ip_address(line.split()[0])
        except ValueError:
            print(f"跳过非法行: {line}", file=sys.stderr)
            continue
        reason = skip_reason(ip)
        if reason:
            print(f"跳过{reason}地址: {ip}", file=sys.stderr)
            stats["skip"] += 1
            continue
        s = str(ip)
        if s in seen:
            stats["dup"] += 1
            continue
        seen.add(s)
        ips.append(s)
    if stats["dup"]:
        print(f"去重：去掉 {stats['dup']} 个重复行", file=sys.stderr)
    return ips, stats


def expand_cidr(net, limit=0):
    """展开已解析的网络：同一套过滤；limit>0 只看前 N 个主机地址。
    返回 (ips, skipped)。"""
    skipped = 0
    ips = []
    hosts = net.hosts()
    if limit:
        hosts = islice(hosts, limit)
    for ip in hosts:
        if skip_reason(ip):
            skipped += 1
            continue
        ips.append(str(ip))
    return ips, skipped


def _sort_key(r):
    # 通过在前；同组内按探测耗时从小到大；无探测耗时的排在同组最后（未知≠最快）
    ms = r.get("probe_ms")
    return (not r["ok"], ms is None, ms if ms is not None else 0)


async def _scan(ips, timeout, retries, workers, want_geo, quiet, jfp):
    """asyncio 并发扫完 ips；每完成一个写一行 jsonl。返回 results 列表。"""
    sem = asyncio.Semaphore(workers)
    results = []

    async def one(ip):
        async with sem:
            row = await check_one(ip, timeout, retries, want_geo)
        results.append(row)
        jfp.write(json.dumps(row, ensure_ascii=False) + "\n")
        jfp.flush()
        if not quiet:
            print(json.dumps(row, ensure_ascii=False), flush=True)
        return row

    await asyncio.gather(*(one(ip) for ip in ips))
    return results


def main():
    ap = argparse.ArgumentParser(description="ProxyIP 验证（独立探测，不依赖 checker）")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--candidates", help="候选 IP 文件，每行一个 IP")
    g.add_argument("--scan-cidr", help="要盲扫的 CIDR，如 45.32.0.0/16（须先圈好范围）")
    ap.add_argument("--out", default="proxyip-verified.json", help="结果 JSON 输出路径")
    ap.add_argument("--limit", type=int, default=0, help="只验前 N 个（0=全部；--scan-cidr 时指前 N 个主机地址）")
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="并发数，默认 50，别调太高")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="每 IP 每次探测超时秒数，默认 3")
    ap.add_argument("--force", action="store_true", help="允许单次盲扫超过 65536 个地址")
    ap.add_argument("--dry-run", action="store_true", help="只算地址数，不联网")
    ap.add_argument("--retries", type=int, default=DEFAULT_RETRIES, help="超时/连接类失败重试次数，默认 1，0=不重试")
    ap.add_argument("--quiet", action="store_true", help="不逐行打印结果，只打汇总")
    ap.add_argument("--no-preflight", action="store_true", help="跳过跑前的探测链路预检")
    ap.add_argument("--no-geo", action="store_true", help="跳过通过 IP 的定位查询（us 全为 null）")
    ap.add_argument("--overwrite", action="store_true", help="允许覆盖已存在的输出文件")
    args = ap.parse_args()
    if args.workers < 1:
        ap.error("--workers 至少为 1")
    if args.timeout < 1:
        ap.error("--timeout 至少为 1 秒")
    if args.limit < 0:
        ap.error("--limit 不能为负数")
    if args.retries < 0:
        ap.error("--retries 不能为负数")

    if args.candidates:
        try:
            ips, _stats = load_candidates(args.candidates)
        except OSError as e:
            print(f"错误：读不到候选文件 {args.candidates}：{e}", file=sys.stderr)
            return 2
        mode = "candidates"
    else:
        try:
            net = ipaddress.ip_network(args.scan_cidr, strict=False)
        except ValueError as e:
            print(f"错误：CIDR 非法 {args.scan_cidr}：{e}", file=sys.stderr)
            return 2
        total = count_hosts(net)
        if total > SCAN_CAP and not args.force and not (args.limit and args.limit <= SCAN_CAP):
            print(f"拒绝：{args.scan_cidr} 共 {total} 个主机地址，超过单次上限 {SCAN_CAP}。"
                  f"先切小范围（一个 /16 起步试跑），或确认后加 --force。",
                  file=sys.stderr)
            return 2
        mode = "scan-cidr"
        ips, skipped = expand_cidr(net, limit=args.limit)
        if skipped:
            print(f"跳过保留/私有/CF 自家段地址：{skipped} 个", file=sys.stderr)

    if args.limit and mode == "candidates":
        ips = ips[:args.limit]
    print(f"模式={mode} 待验={len(ips)} 并发={args.workers} 超时={args.timeout}s", flush=True)
    if args.dry_run:
        print("dry-run：不联网，只算数。", flush=True)
        return 0

    out_json = args.out
    out_jsonl = (out_json[:-5] + ".jsonl") if out_json.endswith(".json") else (out_json + ".jsonl")
    if os.path.exists(out_json) and not args.overwrite:
        print(f"错误：输出文件已存在 {out_json}，不会静默覆盖。"
              f"换一个 --out，或确认后加 --overwrite。", file=sys.stderr)
        return 2

    if not args.no_preflight:
        status, detail = asyncio.run(preflight(args.timeout))
        if status == "down":
            print(f"错误：预检失败，{detail}。本轮未开始。", file=sys.stderr)
            return 3
        if status == "warn":
            print(f"警告：{detail}。继续跑，结果需谨慎解读。", file=sys.stderr)
        else:
            print(f"预检通过：{detail}", flush=True)

    try:
        jfp = open(out_jsonl, "w", encoding="utf-8")
    except OSError as e:
        print(f"错误：写不到 {out_jsonl}：{e}", file=sys.stderr)
        return 2

    results = []
    interrupted = False
    try:
        results = asyncio.run(_scan(ips, args.timeout, args.retries,
                                    args.workers, not args.no_geo,
                                    args.quiet, jfp))
    except KeyboardInterrupt:
        interrupted = True
        print("\n收到中断（Ctrl-C），把已验完的写入汇总。", file=sys.stderr)
    finally:
        jfp.close()

    results.sort(key=_sort_key)
    passed = [r for r in results if r["ok"]]
    us_passed = [r for r in passed if r.get("us") is True]
    summary = {"mode": mode, "checked": len(results),
               "passed": len(passed), "us_passed": len(us_passed),
               "passed_ips": [r["ip"] for r in passed],
               "us_passed_ips": [r["ip"] for r in us_passed],
               "results": results, "interrupted": interrupted}
    try:
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
    except OSError as e:
        print(f"错误：写不到 {out_json}：{e}（逐行结果仍在 {out_jsonl}）", file=sys.stderr)
        return 2
    print(f"\n通过 {len(passed)}/{len(results)}，其中美国 {len(us_passed)}"
          f"{'（被中断，未跑完）' if interrupted else ''}，结果已写 {out_json}（逐行：{out_jsonl}）", flush=True)
    print("通过的 IP：", [r["ip"] for r in passed], flush=True)
    print("美国 IP：", [r["ip"] for r in us_passed], flush=True)
    return 130 if interrupted else 0


if __name__ == "__main__":
    raise SystemExit(main())
