# proxyip-scanner

给 Cloudflare Workers 用的独立 ProxyIP 扫描 / 验证工具。

它直接探测每个候选 IP，找出能把流量中转到 Cloudflare 边缘的地址——也就是能当
Worker 上游用的“ProxyIP”。不依赖任何 checker 服务，没有 API 额度，不依赖第三方。

## 怎么验一个 ProxyIP

对每个候选 IP，脚本做三件事：

1. 直连 `候选 IP:443` 做 TLS 握手，SNI 填 `speed.cloudflare.com`。
2. 发 `GET /cdn-cgi/trace`，Host 填 `speed.cloudflare.com`。
3. 解析返回里的 `ip=` / `colo=` / `loc=`。

只有返回里有 `colo=` 这一行才算**通过**——这说明该 IP 真把请求中转到了某个
Cloudflare 边缘节点、拿到了真实的 CF trace 响应。只看 443 端口开没开、只看证书、
只看 server 头，都不够。候选 IP 上如果是自己的证书（路由器后台、随便一个网站……），
TLS 验主机名那步就过不去，直接判失败。

这个判定口径跟
[cmliu/CF-Workers-CheckProxyIP](https://github.com/cmliu/CF-Workers-CheckProxyIP)
的 `/check` 接口是一样的（TCP → TLS → HTTP → 验响应），区别只是探测点从
Workers 换成了扫描机本机直连。通过的 IP 就是第三方反代“优选 IP”，可以喂给订阅
生成器当 Worker 上游。

## 环境要求

- Python 3.10+，只用标准库（asyncio + ssl），不用装任何包。
- 一台能直接对外联网的机器（能直连任意 IP 的 443 端口）。一次性海外小鸡 / 容器
  就行；家里宽带、办公室网络、生产服务器不适合干这个。

## 用法

```bash
# 验一批现成候选 IP（每行一个）
python3 proxyip-verify.py --candidates us-candidates.txt --out us-verified.json

# 盲扫一个段（一个 /24 = 254 个地址）
python3 proxyip-verify.py --scan-cidr 44.33.1.0/24 --out trial.json

# 只算地址数，不联网
python3 proxyip-verify.py --scan-cidr 45.32.0.0/16 --dry-run

# 只验前 200 个候选
python3 proxyip-verify.py --candidates us-candidates.txt --limit 200
```

### 参数

| 参数 | 默认值 | 说明 |
| ---- | ------ | ---- |
| `--candidates 文件` | — | 候选 IP 文件，每行一个 IP |
| `--scan-cidr CIDR` | — | 要盲扫的段，如 `44.33.1.0/24` |
| `--out 文件` | `proxyip-verified.json` | 汇总 JSON 输出路径 |
| `--limit N` | 0（全部） | 只验前 N 个 |
| `--workers N` | 50 | 并发数（asyncio），别调太高 |
| `--timeout 秒` | 3 | 每次探测超时（连接 + TLS + 读响应） |
| `--retries N` | 1 | 只对超时 / 连接类错误重试 |
| `--force` | 关 | 允许单次盲扫超过 65536 个地址 |
| `--dry-run` | 关 | 只算地址数，不联网 |
| `--no-preflight` | 关 | 跳过跑前的探测链路预检 |
| `--no-geo` | 关 | 跳过通过 IP 的定位查询 |
| `--overwrite` | 关 | 允许覆盖已存在的输出文件 |
| `--quiet` | 关 | 只打汇总，不逐行打印 |

单次盲扫上限 65536 个地址（一个 /16），不加 `--force` 不让超。保留 / 私有 /
组播地址段和 CF 自家段永远跳过——CF 自己的 IP 正好是这工具不要找的目标，
探它既没用、还容易招滥用投诉。

## 输出

- `<out>.json`——汇总：`checked` / `passed` / `us_passed`、`passed_ips`、
  `us_passed_ips`，以及完整的 `results` 数组（通过的在前、同组内按探测耗时从小到大排）。
- `<out>.jsonl`——逐行 JSON，每验完一个追加一行，中途被杀也丢不了已验完的。

每行结果的字段：`ip`、`ok`、`exit_ip`（trace 里 CF 看到的出口 IP）、
`exit_colo`（CF 边缘节点）、`exit_loc`（trace 里 `loc=` 的国家码）、
`us`（该候选 IP 自身定位是不是美国：true / false / null）、
`geo_country`、`probe_ms`、`elapsed_ms`（总耗时，含重试）、`attempts`、`error`。

通过的 IP 按探测耗时排，快的更优。单次通过只是快照，长期稳不稳要多测几次。

### 美国口径

这里的“美国”是指候选 IP 自身的地理位置。通过的 IP 各查一次定位（ip-api，
免费、不用 key），国家码是 `US` 才算美国，记进 `us_passed_ips`。定位查不到的
`us` 为 `null`，不算也不否认。用 `--no-geo` 可跳过定位查询。

## 安全

- 只在你有权扫描的一次性机器上跑。跑之前先看那家服务商的使用条款——很多禁扫，
  滥用投诉可能导致机器（甚至账号）被封。
- 别在家里宽带、生产服务器、或任何你舍不得的共享机器上跑。
- 并发别拉太高（默认 50 已经够用），一次只扫一个段。一个 /24 不到一分钟；
  一个 /16 是几小时的活，拆开跑。
- 每次跑之前脚本先预检探测链路（直连 `speed.cloudflare.com` 拿一次 trace，
  再用已知通过的对照 IP 走一遍候选探测）。预检不过直接退出（exit 3），不写文件，
  不会产出一份看着正常的 `0/N`。

退出码：`0` 正常，`2` 输入 / 用法错误，`3` 探测链路不通（预检失败，本轮未开始），
`130` 被 Ctrl-C 中断（汇总已写已验完的部分）。

## 来历

先逆向了 cmliu 的 checker 的探测逻辑，又看了几个同类独立扫描器
（FarelRA 的 `proxyip-tracker`、GodScanner、jasonrong0130 的 `proxyip-scanner`），
再自己写成独立脚本。它不调任何 checker，也不调任何第三方 API——除了给通过的
IP 查定位时调一次 ip-api。
