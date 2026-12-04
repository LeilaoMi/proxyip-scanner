#!/usr/bin/env python3
"""直接探测验证 ProxyIP 候选。

对每个候选目标直连端口（默认 443）做 TLS 握手（SNI=speed.cloudflare.com），再发
GET /cdn-cgi/trace，解析返回。返回里有 colo= 行才算通过，说明该 IP 真把
请求中转到了 Cloudflare 边缘节点。只看端口开、只看证书、只看 server 头都不够。

用法：
  python3 proxyip-verify.py --candidates us-candidates.txt --out us-verified.json
  python3 proxyip-verify.py --scan-cidr 44.33.1.0/24 --out trial.json
  python3 proxyip-verify.py --scan-cidr 45.32.0.0/16 --dry-run

参数、输出格式、退出码与安全规则见 README.md。
"""
import argparse
import asyncio
import ipaddress
import json
import os
import ssl
import sys
import time
from itertools import islice

# TLS SNI 与 HTTP Host：只用 Cloudflare 自己的域名当探针目标，不依赖第三方
CLOUDFLARE_HOST = "speed.cloudflare.com"
CLOUDFLARE_PORT = 443
DEFAULT_TIMEOUT = 3          # 每次探测的总超时（秒）：连接、发请求、读取共用
DEFAULT_WORKERS = 50         # asyncio 并发数
CONTROL_IP = "107.148.118.151"  # 已知通过的对照 IP，预检探测链路用
# 单次盲扫地址数上限（不含 --force）；一个 /16 = 65534 个主机地址
SCAN_CAP = 65536
# Cloudflare 公布的 IPv4 段，见 https://www.cloudflare.com/ips-v4/
CF_RANGES = [
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
]
# Cloudflare DNS 段（1.1.1.0/24、1.0.0.0/24），同样跳过
CF_DNS_RANGES = ["1.0.0.0/24", "1.1.1.0/24"]
# Cloudflare 公布的 IPv6 段，见 https://www.cloudflare.com/ips-v6/
# （2026-12-05 对照官方页核实；DNS 的 2606:4700:4700::/48 在 2606:4700::/32 里面，不用单列）
CF_RANGES_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
]
_CF_NETS = [ipaddress.ip_network(c)
            for c in CF_RANGES + CF_DNS_RANGES + CF_RANGES_V6]
# 读 trace 响应时最多读的字节数（trace 只有几百字节，设上限防慢速 drip）
READ_LIMIT = 65536
READ_CHUNK = 4096

_ssl_ctx = ssl.create_default_context()
_ssl_ctx.check_hostname = True


def _is_cf_range(ip):
    # v4 地址 in v6 网络会抛 TypeError，只比同版本的
    return any(ip.version == net.version and ip in net for net in _CF_NETS)


def skip_reason(ip):
    """输入 IP 不该验的原因；能验返回 None。两条输入路径共用同一套过滤。"""
    if ip.is_private or ip.is_reserved or ip.is_multicast or ip.is_loopback:
        return "保留/私有"
    if _is_cf_range(ip):
        return "CF 自家段"
    return None


def _is_retryable_text(text):
    """超时/连接类错误文本：这类失败可能是暂时的网络问题，值得重试。"""
    t = (text or "").lower()
    return ("timeout" in t or "timed out" in t or "connection" in t
            or "reset" in t or "eof" in t)


def _blank_row(ip, port, t0):
    return {"ip": ip, "port": port, "ok": False, "exit_ip": None,
            "exit_colo": None, "exit_loc": None, "us": None,
            "probe_ms": None,
            "elapsed_ms": round((time.time() - t0) * 1000), "error": None}


def _fmt_target(host, port):
    """汇总里通过 IP 的写法：443 记裸 IP，非 443 记 ip:port（IPv6 记 [ip]:port）。"""
    if port == CLOUDFLARE_PORT:
        return host
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _parse_trace(data):
    """解析 /cdn-cgi/trace 响应。返回 (fields, error)：fields 有 colo= 才算拿到 trace。
    HTTP 状态非 200 判失败（对端可能是个普通网站，404 页面里恰好有 colo= 行）。"""
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001 - 解析失败即判未通过
        return None, f"响应解码失败：{e}"
    sep = text.find("\r\n\r\n")
    if sep == -1:
        return None, "响应里没有找到 header/body 分隔"
    status_line = text[:sep].split("\r\n", 1)[0]
    parts = status_line.split()
    if len(parts) < 2 or parts[1] != "200":
        return None, f"HTTP 状态非 200：{status_line[:80]}"
    body = text[sep + 4:]
    fields = {}
    for line in body.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            fields[k.strip()] = v.strip()
    if "colo" not in fields:
        return None, "响应不是 CF trace（无 colo= 行）"
    return fields, None


async def _probe_once(host, port, timeout):
    """一次独立探测：连 host:port（SNI=speed.cloudflare.com），GET /cdn-cgi/trace。
    整轮探测共用 timeout 秒（连接、发请求、读取加起来），超时即判超时失败。
    返回 (ok, fields, retryable, error)。fields 仅 ok 时有值。"""
    t0 = time.monotonic()  # 单调钟：截止与耗时都不受系统时钟拨动影响
    deadline = t0 + timeout
    writer = None

    def _remaining():
        return max(0.0, deadline - time.monotonic())

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=_ssl_ctx,
                                    server_hostname=CLOUDFLARE_HOST),
            timeout=_remaining())
        req = (f"GET /cdn-cgi/trace HTTP/1.1\r\n"
               f"Host: {CLOUDFLARE_HOST}\r\n"
               f"Connection: close\r\n\r\n")
        writer.write(req.encode())
        await asyncio.wait_for(writer.drain(), timeout=_remaining())
        data = b""
        while True:
            chunk = await asyncio.wait_for(reader.read(READ_CHUNK),
                                           timeout=_remaining())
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
                # 只发关闭，不等对端：wait_closed() 要等对端关连接才回，
                # 静默对端会无限拖住本任务；close() 后传输层在后台自行关闭
                writer.close()
            except Exception:  # noqa: BLE001 - 关闭失败不影响判定
                pass
    probe_ms = round((time.monotonic() - t0) * 1000)
    fields, err = _parse_trace(data)
    if err:
        return False, None, False, err
    return True, {"fields": fields, "probe_ms": probe_ms}, False, None


async def check_one(host, port, timeout, retries):
    """独立探测验一个目标（host:port）；超时/连接类失败按 retries 重试，返回一行结果。
    elapsed_ms 是该目标验证的总耗时（含重试与退避等待）。
    us 按出口算：trace 里 loc= 是 US 为 true，否则 false；没有 loc= 时为 null。"""
    t0 = time.time()
    attempts = 0
    row = None
    while True:
        attempts += 1
        ok, res, retryable, err = await _probe_once(host, port, timeout)
        if ok:
            fields = res["fields"]
            loc = fields.get("loc")
            row = _blank_row(host, port, t0)
            row.update({
                "ok": True,
                "exit_ip": fields.get("ip"),
                "exit_colo": fields.get("colo"),
                "exit_loc": loc,
                "us": (loc == "US") if loc else None,
                "probe_ms": res["probe_ms"],
                "error": None,
            })
            break
        if not retryable or attempts > retries:
            row = _blank_row(host, port, t0)
            row["error"] = err or "未通过（无详情）"
            break
        await asyncio.sleep(0.5 * attempts)
    row["attempts"] = attempts
    row["elapsed_ms"] = round((time.time() - t0) * 1000)
    return row


async def preflight(timeout, control_ip=CONTROL_IP):
    """预检探测链路。返回 (status, detail)：
    ok=链路通、对照片过；warn=直连 trace 通但对照未通过；down=直连 trace 不通。"""
    ok, _res, _retry, err = await _probe_once(CLOUDFLARE_HOST, CLOUDFLARE_PORT, timeout)
    if not ok:
        return "down", f"直连 {CLOUDFLARE_HOST} 的 trace 不通：{err}"
    ok2, _res2, _retry2, err2 = await _probe_once(control_ip, CLOUDFLARE_PORT, timeout)
    if ok2:
        return "ok", f"对照 {control_ip} 通过（探测链路正常）"
    return "warn", f"对照 {control_ip} 未通过（{err2}），直连 trace 正常"


def count_hosts(net):
    """算术数主机地址数，不展开（/16=65534；/31=2、/32=1；IPv6=总数-1）。"""
    if net.version == 6:
        return net.num_addresses - 1
    if net.prefixlen >= 31:
        return net.num_addresses
    return net.num_addresses - 2


def _parse_port(s):
    """端口 1–65535，非法返回 None。"""
    try:
        p = int(s)
    except ValueError:
        return None
    if not 1 <= p <= 65535:
        return None
    return p


def _parse_candidate_line(line, default_port):
    """解析一行候选：IP 或 ip:port；IPv6 带端口用 [::1]:8443 记法；没写端口用 default_port。
    返回 (host, port)，非法返回 (None, 原因)。"""
    host, port = line, default_port
    if line.startswith("["):
        end = line.find("]")
        if end < 0:
            return None, "非法行（[ 未闭合）"
        host = line[1:end]
        rest = line[end + 1:]
        if rest:
            if not rest.startswith(":"):
                return None, "非法行（] 后不是端口）"
            port = _parse_port(rest[1:])
            if port is None:
                return None, f"非法端口 {rest[1:]!r}"
    elif line.count(":") >= 2:
        host = line  # 裸 IPv6，没端口
    elif ":" in line:
        host, _, p = line.rpartition(":")
        port = _parse_port(p)
        if port is None:
            return None, f"非法端口 {p!r}"
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None, "非法行"
    return host, port


def load_candidates(path, default_port=443):
    """读候选文件：去重、跳过保留/私有与 CF 自家段。
    每行一个 IP 或 ip:port，没写端口用 default_port。返回 (targets, stats)，
    targets 是 [(host, port), ...]，stats 是 {"dup": 去重数, "skip": 跳过数}。"""
    targets, seen, stats = [], set(), {"dup": 0, "skip": 0}
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            host, port = _parse_candidate_line(line, default_port)
            if host is None:
                print(f"跳过非法行: {line}（{port}）", file=sys.stderr)
                stats["skip"] += 1
                continue
            reason = skip_reason(ipaddress.ip_address(host))
            if reason:
                print(f"跳过{reason}地址: {host}", file=sys.stderr)
                stats["skip"] += 1
                continue
            key = (host, port)
            if key in seen:
                stats["dup"] += 1
                continue
            seen.add(key)
            targets.append(key)
    if stats["dup"]:
        print(f"去重：去掉 {stats['dup']} 个重复行", file=sys.stderr)
    return targets, stats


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


def count_cidr(net, limit=0):
    """数已过滤的主机地址数，不展开地址表（dry-run 用，大段也不吃内存）。
    与 expand_cidr 同一套过滤、同一个 limit 语义。返回 (count, skipped)。"""
    count = 0
    skipped = 0
    hosts = net.hosts()
    if limit:
        hosts = islice(hosts, limit)
    for ip in hosts:
        if skip_reason(ip):
            skipped += 1
            continue
        count += 1
    return count, skipped


def _resume_key(row):
    """一行在续跑里的键：(ip, port)，port 缺失或非法时按 443 算。"""
    port = row.get("port", CLOUDFLARE_PORT)
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = CLOUDFLARE_PORT
    return (row["ip"], port)


def _load_resume_rows(path):
    """读已有 .jsonl，返回 (rows, seen)：rows 是合法的行，seen 是已验过的 (ip, port) 集合。
    文件不存在、空文件、坏行（非 JSON、缺 ip、ip 不是字符串）都跳过，不抛异常。"""
    rows, seen = [], set()
    try:
        f = open(path, encoding="utf-8")
    except OSError:
        return rows, seen
    with f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(row, dict) or not isinstance(row.get("ip"), str):
                continue
            rows.append(row)
            seen.add(_resume_key(row))
    return rows, seen


def _sort_key(r):
    # 通过在前；同组内按探测耗时从小到大；无探测耗时的排在同组最后（未知≠最快）
    ms = r.get("probe_ms")
    return (not r["ok"], ms is None, ms if ms is not None else 0)


async def _scan(targets, timeout, retries, workers, quiet, jfp, results):
    """workers 个固定 worker 消费队列；每完成一个写一行 jsonl，并追加到共享的 results 列表。
    不再一次性建全部 Task：大段（/16）也不会因 Task 对象吃内存。
    中断（Ctrl-C）时，已验完的行已经在 results 里，调用方直接用它写汇总。"""
    queue = asyncio.Queue()
    for t in targets:
        queue.put_nowait(t)

    async def worker():
        while True:
            try:
                host, port = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                row = await check_one(host, port, timeout, retries)
            finally:
                queue.task_done()
            results.append(row)
            jfp.write(json.dumps(row, ensure_ascii=False) + "\n")
            jfp.flush()
            if not quiet:
                print(json.dumps(row, ensure_ascii=False), flush=True)

    await asyncio.gather(*(worker() for _ in range(workers)))
    return results


def main():
    ap = argparse.ArgumentParser(description="ProxyIP 验证（独立探测，不依赖 checker）")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--candidates", help="候选 IP 文件，每行一个 IP")
    g.add_argument("--scan-cidr", help="要盲扫的 CIDR，如 45.32.0.0/16")
    ap.add_argument("--out", default="proxyip-verified.json", help="结果 JSON 输出路径")
    ap.add_argument("--limit", type=int, default=0, help="只验前 N 个（0=全部；--scan-cidr 时指前 N 个主机地址）")
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="并发数，默认 50")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                    help="每次探测总超时秒数，默认 3；可写小数，如 2.5")
    ap.add_argument("--control-ip", default=CONTROL_IP,
                    help=f"预检的对照 IP，默认 {CONTROL_IP}")
    ap.add_argument("--port", type=int, default=CLOUDFLARE_PORT,
                    help="探测端口，默认 443；候选行没写端口时用这个")
    ap.add_argument("--force", action="store_true", help="允许单次盲扫超过 65536 个地址")
    ap.add_argument("--dry-run", action="store_true", help="只算地址数，不联网")
    ap.add_argument("--retries", type=int, default=None,
                    help="超时/连接类失败重试次数（默认：盲扫 0，候选模式 1；0=不重试）")
    ap.add_argument("--quiet", action="store_true", help="不逐行打印结果，只打汇总")
    ap.add_argument("--no-preflight", action="store_true", help="跳过跑前的探测链路预检")
    ap.add_argument("--overwrite", action="store_true", help="允许覆盖已存在的输出文件")
    ap.add_argument("--resume", action="store_true",
                    help="断点续跑：读已有 .jsonl，跳过已验过的目标，追加写")
    ap.add_argument("--retry-failed", action="store_true",
                    help="与 --resume 一起用：续跑时只跳过通过的行，失败的重验")
    args = ap.parse_args()
    if args.workers < 1:
        ap.error("--workers 至少为 1")
    if args.timeout < 1:
        ap.error("--timeout 至少为 1 秒")
    if args.limit < 0:
        ap.error("--limit 不能为负数")
    if not 1 <= args.port <= 65535:
        ap.error("--port 须在 1–65535 之间")
    if args.retry_failed and not args.resume:
        ap.error("--retry-failed 须与 --resume 一起用")
    # 盲扫默认不重试（死 IP 每个耗约 6.5 秒）；候选模式默认重试 1 次
    retries = args.retries if args.retries is not None else (0 if args.scan_cidr else 1)
    if retries < 0:
        ap.error("--retries 不能为负数")

    if args.candidates:
        try:
            targets, _stats = load_candidates(args.candidates, args.port)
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
                  f"请缩小范围，或加 --force。",
                  file=sys.stderr)
            return 2
        mode = "scan-cidr"
        if args.dry_run:
            # dry-run 只计数，不展开地址表：大段也不会吃内存
            n, skipped = count_cidr(net, limit=args.limit)
            if skipped:
                print(f"跳过保留/私有/CF 自家段地址：{skipped} 个", file=sys.stderr)
            print(f"模式={mode} 待验={n} 并发={args.workers} 超时={args.timeout}s", flush=True)
            print("dry-run：不联网，只算数。", flush=True)
            return 0
        ips, skipped = expand_cidr(net, limit=args.limit)
        if skipped:
            print(f"跳过保留/私有/CF 自家段地址：{skipped} 个", file=sys.stderr)
        targets = [(ip, args.port) for ip in ips]

    if args.limit and mode == "candidates":
        targets = targets[:args.limit]

    out_json = args.out
    out_jsonl = (out_json[:-5] + ".jsonl") if out_json.endswith(".json") else (out_json + ".jsonl")
    # --resume：读已有 .jsonl，跳过已验过的目标（只跳过本次目标里已有的）
    prior_rows = []
    resume_targets = None
    if args.resume and not args.dry_run:
        prior_rows, seen = _load_resume_rows(out_jsonl)
        if args.retry_failed:
            # 只跳过通过的行，失败的重验
            seen = {_resume_key(r) for r in prior_rows if r.get("ok") is True}
        if prior_rows:
            resume_targets = set(targets)
            kept = [t for t in targets if t not in seen]
            print(f"断点续跑：{out_jsonl} 已有 {len(prior_rows)} 行，"
                  f"跳过已验过的 {len(targets) - len(kept)} 个，"
                  f"剩余 {len(kept)} 个待验", flush=True)
            targets = kept

    print(f"模式={mode} 待验={len(targets)} 并发={args.workers} 超时={args.timeout}s", flush=True)
    if args.dry_run:
        print("dry-run：不联网，只算数。", flush=True)
        return 0

    if os.path.exists(out_json) and not args.overwrite and not args.resume:
        print(f"错误：输出文件已存在 {out_json}，不会静默覆盖。"
              f"换一个 --out，或确认后加 --overwrite。", file=sys.stderr)
        return 2

    if not args.no_preflight:
        status, detail = asyncio.run(
            preflight(args.timeout, control_ip=args.control_ip))
        if status == "down":
            print(f"错误：预检失败，{detail}。本轮未开始。", file=sys.stderr)
            return 3
        if status == "warn":
            print(f"警告：{detail}。继续跑。", file=sys.stderr)
        else:
            print(f"预检通过：{detail}", flush=True)

    try:
        # --resume 时追加写，不截断已有 .jsonl
        jfp = open(out_jsonl, "a" if args.resume else "w", encoding="utf-8")
    except OSError as e:
        print(f"错误：写不到 {out_jsonl}：{e}", file=sys.stderr)
        return 2

    results = []
    interrupted = False
    try:
        asyncio.run(_scan(targets, args.timeout, retries,
                          args.workers, args.quiet, jfp, results=results))
    except KeyboardInterrupt:
        interrupted = True
        print("\n收到中断（Ctrl-C），把已验完的写入汇总。", file=sys.stderr)
    finally:
        jfp.close()

    # 汇总只算本次目标：只并入 (ip, port) 属于本次目标的旧行；
    # .jsonl 本身只追加不删，别的段的行留在文件里。--retry-failed 时
    # 同一个 (ip, port) 以最新一行为准；interrupted 仍按本次运行算。
    if resume_targets is not None:
        merged_prior = [r for r in prior_rows
                        if _resume_key(r) in resume_targets]
    else:
        merged_prior = prior_rows
    all_rows = merged_prior + results
    if args.retry_failed:
        latest = {}
        for r in all_rows:
            latest[_resume_key(r)] = r
        all_rows = list(latest.values())
    all_rows.sort(key=_sort_key)
    passed = [r for r in all_rows if r["ok"]]
    us_passed = [r for r in passed if r.get("us") is True]
    summary = {"mode": mode, "checked": len(all_rows),
               "passed": len(passed), "us_passed": len(us_passed),
               "passed_ips": [_fmt_target(r["ip"], r.get("port", 443)) for r in passed],
               "us_passed_ips": [_fmt_target(r["ip"], r.get("port", 443)) for r in us_passed],
               "results": all_rows, "interrupted": interrupted}
    try:
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
    except OSError as e:
        print(f"错误：写不到 {out_json}：{e}（逐行结果仍在 {out_jsonl}）", file=sys.stderr)
        return 2
    print(f"\n通过 {len(passed)}/{len(all_rows)}，其中美国 {len(us_passed)}"
          f"{'（被中断，未跑完）' if interrupted else ''}，结果已写 {out_json}（逐行：{out_jsonl}）", flush=True)
    print("通过的 IP：", [_fmt_target(r["ip"], r.get("port", 443)) for r in passed], flush=True)
    print("美国 IP：", [_fmt_target(r["ip"], r.get("port", 443)) for r in us_passed], flush=True)
    return 130 if interrupted else 0


if __name__ == "__main__":
    raise SystemExit(main())
