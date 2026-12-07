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
import re
import ssl
import statistics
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


# 常见的 CF 反代 / ProxyIP 端口（CF 支持的 HTTPS 端口）；--ports common 时用
COMMON_PORTS = [443, 8443, 2053, 2083, 2087, 2096]


def parse_ports(spec):
    """解析 --ports：逗号分隔的端口，或 common（=COMMON_PORTS）。
    返回去重保序的端口列表；非法抛 ValueError。"""
    ports = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if part.lower() == "common":
            items = COMMON_PORTS
        else:
            p = _parse_port(part)
            if p is None:
                raise ValueError(f"非法端口 {part!r}")
            items = [p]
        for p in items:
            if p not in ports:
                ports.append(p)
    if not ports:
        raise ValueError("端口列表为空")
    return ports


def _split_entry(line):
    """把一行候选拆成 (地址部分, tag)。支持常见公开列表写法：
    ip、ip:port、[v6]:port、ip:port#US、ip#US 备注、ip port、ip,port,...（CSV）、
    行内空白/制表符分隔。返回 (addr, port_text_or_None, tag)。"""
    line = line.strip()
    tag = ""
    if "#" in line:
        line, _, tag = line.partition("#")
        line, tag = line.strip(), tag.strip()
    # CSV / 空白分隔：第一段是地址，第二段如果是纯数字当端口
    fields = [f for f in re.split(r"[,\s;|]+", line) if f]
    if not fields:
        return "", None, tag
    addr = fields[0]
    port_text = None
    if len(fields) > 1 and fields[1].isdigit():
        port_text = fields[1]
    return addr, port_text, tag


def _parse_candidate_entry(line):
    """解析一行候选，返回 (host, port_or_None, tag)；非法返回 (None, 原因, tag)。
    port 为 None 表示这行没写端口，由调用方用 --ports 展开。"""
    addr, port_text, tag = _split_entry(line)
    if not addr:
        return None, "空行", tag
    host, port = addr, None
    if addr.startswith("["):
        end = addr.find("]")
        if end < 0:
            return None, "非法行（[ 未闭合）", tag
        host = addr[1:end]
        rest = addr[end + 1:]
        if rest:
            if not rest.startswith(":"):
                return None, "非法行（] 后不是端口）", tag
            port = _parse_port(rest[1:])
            if port is None:
                return None, f"非法端口 {rest[1:]!r}", tag
    elif addr.count(":") >= 2:
        host = addr  # 裸 IPv6，没端口
    elif ":" in addr:
        host, _, p = addr.rpartition(":")
        port = _parse_port(p)
        if port is None:
            return None, f"非法端口 {p!r}", tag
    if port is None and port_text is not None:
        port = _parse_port(port_text)
        if port is None:
            return None, f"非法端口 {port_text!r}", tag
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None, "不是 IP（域名请先解析）", tag
    return host, port, tag


def _parse_candidate_line(line, default_port):
    """解析一行候选：IP 或 ip:port；IPv6 带端口用 [::1]:8443 记法；没写端口用 default_port。
    兼容 ip:port#US 这类带备注的写法。返回 (host, port)，非法返回 (None, 原因)。"""
    host, port, _tag = _parse_candidate_entry(line)
    if host is None:
        return None, port
    return host, (port if port is not None else default_port)


def _read_source(src, timeout=30):
    """读一个候选来源：文件路径、- （stdin）、或 http(s) URL。返回文本行列表。"""
    if src == "-":
        return sys.stdin.read().splitlines()
    if src.startswith(("http://", "https://")):
        import urllib.request
        req = urllib.request.Request(src, headers={"User-Agent": "proxyip-scanner"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - 用户给的来源
            return resp.read().decode("utf-8", errors="replace").splitlines()
    with open(src, encoding="utf-8") as f:
        return f.read().splitlines()


def load_candidates(path, default_port=443, sources=None):
    """读候选：去重、跳过保留/私有与 CF 自家段。
    path 可以是单个来源，也可以传 sources 列表（文件 / - / URL）。
    default_port 是 int 或端口列表：没写端口的行按每个端口各展开一个目标；
    写了端口的行只验它自己的端口。
    返回 (targets, stats)，targets 是 [(host, port), ...]，
    stats 是 {"dup": 去重数, "skip": 跳过数}。"""
    ports = list(default_port) if isinstance(default_port, (list, tuple)) else [default_port]
    srcs = list(sources) if sources else [path]
    targets, seen, stats = [], set(), {"dup": 0, "skip": 0}
    for src in srcs:
        for raw in _read_source(src):
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            host, port, _tag = _parse_candidate_entry(line)
            if host is None:
                print(f"跳过非法行: {line}（{port}）", file=sys.stderr)
                stats["skip"] += 1
                continue
            reason = skip_reason(ipaddress.ip_address(host))
            if reason:
                print(f"跳过{reason}地址: {host}", file=sys.stderr)
                stats["skip"] += 1
                continue
            for p in ([port] if port is not None else ports):
                key = (host, p)
                if key in seen:
                    stats["dup"] += 1
                    continue
                seen.add(key)
                targets.append(key)
    if stats["dup"]:
        print(f"去重：去掉 {stats['dup']} 个重复目标", file=sys.stderr)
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


async def _confirm(rows, timeout, rounds, workers, interval):
    """复验：对通过的行再探 rounds 轮（每轮之间隔 interval 秒），
    每轮所有目标并发跑（固定 worker 池）。原地给每行写 confirm_ok / confirm_total /
    stable（全部通过才算稳定），probe_ms 换成所有成功探测的中位数。"""
    targets = [r for r in rows if r.get("ok")]
    samples = {id(r): ([r["probe_ms"]] if r.get("probe_ms") is not None else [])
               for r in targets}
    for r in targets:
        r["confirm_ok"] = 0
        r["confirm_total"] = 0
    for rnd in range(rounds):
        if rnd and interval:
            await asyncio.sleep(interval)
        queue = asyncio.Queue()
        for r in targets:
            queue.put_nowait(r)

        async def worker():
            while True:
                try:
                    r = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                ok, res, _retry, _err = await _probe_once(
                    r["ip"], r.get("port", CLOUDFLARE_PORT), timeout)
                r["confirm_total"] += 1
                if ok:
                    r["confirm_ok"] += 1
                    samples[id(r)].append(res["probe_ms"])

        await asyncio.gather(*(worker() for _ in range(min(workers, len(targets)) or 1)))
    for r in targets:
        r["stable"] = r["confirm_ok"] == r["confirm_total"]
        if samples[id(r)]:
            r["probe_ms"] = round(statistics.median(samples[id(r)]))
    return rows


def _expand24(rows):
    """从通过的 IPv4 目标算出所在 /24 段（去重，跳过 CF/私有段），返回 CIDR 列表。
    只生成清单，不扫描；拿去喂 --cidr-file 是使用者自己的决定。"""
    nets = []
    seen = set()
    for r in rows:
        if not r.get("ok"):
            continue
        try:
            ip = ipaddress.ip_address(r["ip"])
        except (ValueError, KeyError, TypeError):
            continue
        if ip.version != 4:
            continue
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
        if net in seen or skip_reason(net.network_address):
            continue
        seen.add(net)
        nets.append(str(net))
    return nets


def _txt_line(r):
    """通过行的纯文本写法：ip:port#LOC（与常见公开列表同格式，可直接再喂回 --candidates）。"""
    host, port = r["ip"], r.get("port", CLOUDFLARE_PORT)
    addr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    loc = r.get("exit_loc") or "XX"
    return f"{addr}#{loc}"


def _contained_path(base_dir, name):
    """把输出文件名落在 base_dir 里：相对路径按 base_dir 拼，解析符号链接后
    必须仍在 base_dir 下（防 ../ 穿出去写到别处）。越界抛 ValueError。"""
    base = os.path.realpath(base_dir)
    target = os.path.realpath(os.path.join(base, name))
    if os.path.commonpath([base, target]) != base:
        raise ValueError(f"输出路径 {name!r} 不在 {base} 目录下")
    return target


def _out_paths(out_json):
    base = out_json[:-5] if out_json.endswith(".json") else out_json
    return out_json, base + ".jsonl", base + ".txt"


def _blind_targets(nets, limit, ports):
    """把段展开成去重后的 [(ip, port)]（同一个 (ip, port) 只留一次）。返回 (targets, skipped)。"""
    targets, seen, skipped = [], set(), 0
    for net in nets:
        ips, s = expand_cidr(net, limit=limit)
        skipped += s
        for ip in ips:
            for p in ports:
                if (ip, p) not in seen:
                    seen.add((ip, p))
                    targets.append((ip, p))
    return targets, skipped


def _check_output_paths(outputs, inputs, overwrite, resume):
    """跑之前检查输出路径：彼此不能重名、不能是输入文件；已存在的要 --overwrite
    （--resume 时汇总 / 纯文本 / 逐行文件本来就要续写，放行）。
    outputs 是 {名字: 路径}，inputs 是输入来源列表（URL 和 - 忽略）。返回错误文字或 None。"""
    real = {}
    for name, path in outputs.items():
        rp = os.path.realpath(path)
        for other, orp in real.items():
            if orp == rp:
                return f"{name} 和 {other} 是同一个文件 {path}，会互相覆盖"
        real[name] = rp
    for src in inputs:
        if src == "-" or src.startswith(("http://", "https://")):
            continue
        rs = os.path.realpath(src)
        for name, rp in real.items():
            if rp == rs:
                return f"{name} 输出 {outputs[name]} 就是输入文件 {src}，会被覆盖；换一个 --out"
    if not overwrite:
        for name, path in outputs.items():
            if resume and name in ("汇总", "逐行", "纯文本"):
                continue
            if os.path.exists(path):
                return (f"输出文件已存在 {path}，不会静默覆盖。"
                        f"换一个 --out，或确认后加 --overwrite。")
    return None


def _load_cidrs(values, files):
    """收集 --scan-cidr（可多次）与 --cidr-file 里的段。返回 [ip_network]；非法抛 ValueError。"""
    specs = list(values or [])
    for path in files or []:
        for raw in _read_source(path):
            line = raw.split("#", 1)[0].strip()
            if line:
                specs.append(line)
    nets = []
    for s in specs:
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError as e:
            raise ValueError(f"CIDR 非法 {s}：{e}") from e
    return nets


def main():
    ap = argparse.ArgumentParser(description="ProxyIP 验证（独立探测，不依赖 checker）")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--candidates", action="append",
                   help="候选来源：文件、- （stdin）或 http(s) URL；可写多次")
    g.add_argument("--scan-cidr", action="append",
                   help="要盲扫的 CIDR，如 45.32.0.0/16；可写多次")
    g.add_argument("--cidr-file", action="append",
                   help="CIDR 清单（每行一个段，可以是 URL）；可写多次")
    ap.add_argument("--out", default="proxyip-verified.json", help="结果 JSON 输出路径")
    ap.add_argument("--limit", type=int, default=0,
                    help="只验前 N 个目标（0=全部；盲扫时指每个段的前 N 个主机地址）")
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="并发数，默认 50")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                    help="每次探测总超时秒数，默认 3；可写小数，如 2.5")
    ap.add_argument("--control-ip", default=CONTROL_IP,
                    help=f"预检的对照 IP，默认 {CONTROL_IP}")
    ap.add_argument("--port", type=int, default=None,
                    help="单个探测端口（旧参数，等同 --ports N）")
    ap.add_argument("--ports", default=None,
                    help="没写端口的候选按这些端口各验一次：逗号分隔，或 common"
                         f"（={','.join(map(str, COMMON_PORTS))}）；默认 443")
    ap.add_argument("--confirm", type=int, default=0,
                    help="对通过的再复验 N 轮，只有每轮都通过的才进 passed（默认 0=不复验）")
    ap.add_argument("--confirm-interval", type=float, default=5,
                    help="复验每轮之间隔几秒，默认 5")
    ap.add_argument("--country", default=None,
                    help="txt 输出只留这些出口国家（逗号分隔，如 US,JP）；json 汇总不受影响")
    ap.add_argument("--expand24", default=None, metavar="FILE",
                    help="把通过的 IPv4 所在 /24 段写进 FILE（只生成清单，不扫描）")
    ap.add_argument("--force", action="store_true", help="允许单次盲扫超过 65536 个地址")
    ap.add_argument("--dry-run", action="store_true", help="只算目标数，不探测（来源是 URL 时仍会下载列表）")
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
    if args.confirm < 0:
        ap.error("--confirm 不能为负数")
    if args.confirm_interval < 0:
        ap.error("--confirm-interval 不能为负数")
    if args.port is not None and args.ports is not None:
        ap.error("--port 与 --ports 只能用一个")
    if args.port is not None:
        if not 1 <= args.port <= 65535:
            ap.error("--port 须在 1–65535 之间")
        ports = [args.port]
    elif args.ports is not None:
        try:
            ports = parse_ports(args.ports)
        except ValueError as e:
            ap.error(f"--ports：{e}")
    else:
        ports = [CLOUDFLARE_PORT]
    if args.retry_failed and not args.resume:
        ap.error("--retry-failed 须与 --resume 一起用")
    countries = None
    if args.country:
        countries = {c.strip().upper() for c in args.country.split(",") if c.strip()}
    blind = not args.candidates
    # 盲扫默认不重试（死 IP 每个耗满超时）；候选模式默认重试 1 次
    retries = args.retries if args.retries is not None else (0 if blind else 1)
    if retries < 0:
        ap.error("--retries 不能为负数")

    if args.candidates:
        try:
            targets, _stats = load_candidates(None, ports, sources=args.candidates)
        except (OSError, ValueError) as e:
            print(f"错误：读不到候选来源：{e}", file=sys.stderr)
            return 2
        if args.limit:
            targets = targets[:args.limit]
        mode = "candidates"
    else:
        try:
            nets = _load_cidrs(args.scan_cidr, args.cidr_file)
        except (OSError, ValueError) as e:
            print(f"错误：{e}", file=sys.stderr)
            return 2
        if not nets:
            print("错误：没有可扫的段", file=sys.stderr)
            return 2
        mode = "scan-cidr"
        # 每段各自展开再按 (地址, 端口) 去重；不能先合并相邻段，
        # 否则 hosts() 会丢掉 /31、/32 与段边界上显式要的地址。完全相同的段只留一份。
        nets = list(dict.fromkeys(nets))
        if args.limit:
            upper = sum(min(count_hosts(n), args.limit) for n in nets)
        else:
            # 上界：重叠段合并后的地址总数（主机地址一定落在其中），重复段不重复计
            upper = sum(n.num_addresses for v in (4, 6) for n in ipaddress.collapse_addresses(
                [x for x in nets if x.version == v]))
        upper *= len(ports)
        targets = None
        skipped = 0
        if upper <= SCAN_CAP * 16:
            # 规模可控：直接展开成去重后的 (地址, 端口)，上限 / dry-run / 实扫同一口径
            targets, skipped = _blind_targets(nets, args.limit, ports)
            total = len(targets)
        else:
            total = upper
        if total > SCAN_CAP and not args.force:
            print(f"拒绝：本次共 {total} 个目标（去重后的地址×端口），超过单次上限 {SCAN_CAP}。"
                  f"请缩小范围、减少端口，或加 --force。", file=sys.stderr)
            return 2
        if args.dry_run and targets is None:
            n = 0
            for net in nets:
                c, s_ = count_cidr(net, limit=args.limit)
                n += c
                skipped += s_
            if skipped:
                print(f"跳过保留/私有/CF 自家段地址：{skipped} 个", file=sys.stderr)
            print(f"模式={mode} 待验≤{n * len(ports)} 端口={','.join(map(str, ports))} "
                  f"并发={args.workers} 超时={args.timeout}s", flush=True)
            print("dry-run：不探测，只算数。", flush=True)
            return 0
        if targets is None:
            targets, skipped = _blind_targets(nets, args.limit, ports)
        if skipped:
            print(f"跳过保留/私有/CF 自家段地址：{skipped} 个", file=sys.stderr)

    out_json, out_jsonl, out_txt = _out_paths(args.out)
    # --resume：读已有 .jsonl，跳过已验过的目标（只跳过本次目标里已有的）
    prior_rows = []
    resume_targets = None
    if args.resume and not args.dry_run:
        prior_rows, seen_rows = _load_resume_rows(out_jsonl)
        if args.retry_failed:
            seen_rows = {_resume_key(r) for r in prior_rows if r.get("ok") is True}
        if prior_rows:
            resume_targets = set(targets)
            kept = [t for t in targets if t not in seen_rows]
            print(f"断点续跑：{out_jsonl} 已有 {len(prior_rows)} 行，"
                  f"跳过已验过的 {len(targets) - len(kept)} 个，"
                  f"剩余 {len(kept)} 个待验", flush=True)
            targets = kept

    print(f"模式={mode} 待验={len(targets)} 端口={','.join(map(str, ports))} "
          f"并发={args.workers} 超时={args.timeout}s", flush=True)
    if args.dry_run:
        print("dry-run：不探测，只算数。", flush=True)
        return 0

    out_dir = os.path.dirname(os.path.realpath(out_json))
    txt_path = _contained_path(out_dir, os.path.basename(out_txt))
    nets_path = (_contained_path(out_dir, os.path.basename(args.expand24))
                 if args.expand24 else None)
    outputs = {"汇总": out_json, "逐行": out_jsonl, "纯文本": txt_path}
    if nets_path:
        outputs["邻段"] = nets_path
    err = _check_output_paths(outputs, (args.candidates or []) + (args.cidr_file or []),
                              args.overwrite, args.resume)
    if err:
        print(f"错误：{err}", file=sys.stderr)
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

    if args.confirm and not interrupted:
        n_ok = sum(1 for r in all_rows if r.get("ok"))
        print(f"复验：{n_ok} 个通过的再探 {args.confirm} 轮", flush=True)
        try:
            asyncio.run(_confirm(all_rows, args.timeout, args.confirm,
                                 args.workers, args.confirm_interval))
        except KeyboardInterrupt:
            interrupted = True
            print("\n复验被中断，按已有结果写汇总。", file=sys.stderr)

    def _is_passed(r):
        if not r.get("ok"):
            return False
        if args.confirm:
            # 开了复验：必须跑满指定轮数且全过；没复验到（被中断）一律不算
            return r.get("stable") is True and r.get("confirm_total") == args.confirm
        return True

    all_rows.sort(key=lambda r: (not _is_passed(r),) + _sort_key(r))

    passed = [r for r in all_rows if _is_passed(r)]
    us_passed = [r for r in passed if r.get("us") is True]
    by_loc, by_port = {}, {}
    for r in passed:
        loc = r.get("exit_loc") or "XX"
        by_loc[loc] = by_loc.get(loc, 0) + 1
        p = str(r.get("port", CLOUDFLARE_PORT))
        by_port[p] = by_port.get(p, 0) + 1
    summary = {"mode": mode, "ports": ports, "checked": len(all_rows),
               "passed": len(passed), "us_passed": len(us_passed),
               "confirm_rounds": args.confirm,
               "passed_by_loc": dict(sorted(by_loc.items(), key=lambda kv: -kv[1])),
               "passed_by_port": dict(sorted(by_port.items(), key=lambda kv: -kv[1])),
               "passed_ips": [_fmt_target(r["ip"], r.get("port", 443)) for r in passed],
               "us_passed_ips": [_fmt_target(r["ip"], r.get("port", 443)) for r in us_passed],
               "results": all_rows, "interrupted": interrupted}
    txt_rows = [r for r in passed
                if countries is None or (r.get("exit_loc") or "").upper() in countries]
    try:
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("".join(_txt_line(r) + "\n" for r in txt_rows))
        if args.expand24:
            nets24 = _expand24(passed)
            with open(nets_path, "w", encoding="utf-8") as f:
                f.write("".join(n + "\n" for n in nets24))
            print(f"邻段清单：{len(nets24)} 个 /24 已写 {nets_path}（只生成，未扫描）",
                  flush=True)
    except (OSError, ValueError) as e:
        print(f"错误：写输出失败：{e}（逐行结果仍在 {out_jsonl}）", file=sys.stderr)
        return 2
    print(f"\n通过 {len(passed)}/{len(all_rows)}，其中美国 {len(us_passed)}"
          f"{'（被中断，未跑完）' if interrupted else ''}，结果已写 {out_json}"
          f"（逐行：{out_jsonl}；纯文本：{out_txt}，{len(txt_rows)} 行）", flush=True)
    if by_loc:
        top = "、".join(f"{k} {v}" for k, v in list(summary["passed_by_loc"].items())[:8])
        print(f"出口国家：{top}", flush=True)
    if by_port:
        print("端口：" + "、".join(f"{k} {v}" for k, v in summary["passed_by_port"].items()),
              flush=True)
    return 130 if interrupted else 0


if __name__ == "__main__":
    raise SystemExit(main())
