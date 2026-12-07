# proxyip-scanner

给 Cloudflare Workers 用的独立 ProxyIP 扫描 / 验证工具。

它直接探测每个候选 IP，找出能把流量中转到 Cloudflare 边缘的地址，也就是能当
Worker 上游用的 ProxyIP。不调任何 checker 服务，没有 API 额度。

## 怎么验一个 ProxyIP

对每个候选目标，脚本做三件事：

1. 直连候选 IP 的端口（默认 443）做 TLS 握手，SNI 填 `speed.cloudflare.com`。
2. 发 `GET /cdn-cgi/trace`，Host 填 `speed.cloudflare.com`。
3. 验 HTTP 状态是 200，再解析返回里的 `ip=`、`colo=`、`loc=`。

只有状态是 200、且返回里有 `colo=` 这一行才算通过，这说明该 IP 真把请求中转到了某个
Cloudflare 边缘节点、拿到了真实的 CF trace 响应。只看端口开没开、只看证书、
只看 server 头，都不够。候选 IP 上如果是自己的证书（路由器后台、随便一个网站），
TLS 验主机名那步就过不去，直接判失败；如果它只是个普通网站、返回 404 页面，
状态码那步就拦下来了。

这个判定口径跟 [cmliu/CF-Workers-CheckProxyIP](https://github.com/cmliu/CF-Workers-CheckProxyIP)
的 `/check` 接口一样（TCP → TLS → HTTP → 验响应），区别只是探测点从
Workers 换成了扫描机本机直连。

注意：本机直连只证明这个 IP 从扫描机的位置能把 HTTPS 中转到 CF，不代表
Workers 机房的 IP 连它也一样通。CF 没公布的段里、由 CF 宣告的地址
（比如 BYOIP）可能在这里通过、到 Workers 的 `connect()` 被拒。上生产前，
最好抽一批用 Workers 复验一遍。

## 环境要求

- Python 3.10+，只用标准库（asyncio + ssl + urllib），不用装任何包。
- 一台能直接对外联网的机器（能直连任意 IP 的 443 端口）。一次性海外小鸡 / 容器
  就行，家里宽带、办公室网络、生产服务器不适合。

## 用法

```bash
# 验一批现成候选（文件、URL 或 - 读 stdin；可写多次 --candidates）
python3 proxyip-verify.py --candidates us-candidates.txt --out us-verified.json

# 直接喂公开列表，没写端口的 IP 按常用的 6 个端口各验一次，通过的再复验 2 轮
python3 proxyip-verify.py --candidates https://example.com/all.txt \
  --ports common --confirm 2 --out pub.json

# 只要美国出口的纯文本清单，并把通过 IP 所在的 /24 列出来（只列，不扫）
python3 proxyip-verify.py --candidates seeds.txt --ports common \
  --country US --expand24 neighbors.txt --out seeds-verified.json

# 盲扫段（可写多次 --scan-cidr，或 --cidr-file 读清单）
python3 proxyip-verify.py --scan-cidr 44.33.1.0/24 --out trial.json
python3 proxyip-verify.py --cidr-file neighbors.txt --ports 443,8443 --out fission.json

# 只算目标数，不探测
python3 proxyip-verify.py --scan-cidr 45.32.0.0/16 --dry-run
```

### 候选格式

每行一个，常见公开列表的写法都能直接读：

```
1.2.3.4
1.2.3.4:8443
1.2.3.4:443#US 备注随便写
1.2.3.4#US
1.2.3.4,2053,US,AS12345      # CSV：第一列 IP，第二列是数字就当端口
1.2.3.4 8443                 # 空白分隔同理
[2001:db8::1]:2096#US        # IPv6 带端口
```

`#` 和 `//` 开头的行是注释。写了端口的行只验那个端口；没写端口的按 `--ports` 展开。
域名不收（先自己解析成 IP）；保留 / 私有 / CF 自家段一律跳过；`(IP, 端口)` 去重。

### 参数

| 参数 | 默认值 | 说明 |
| ---- | ------ | ---- |
| `--candidates 来源` | — | 候选来源：文件、`-`（stdin）、http(s) URL；可写多次 |
| `--scan-cidr CIDR` | — | 要盲扫的段，如 `44.33.1.0/24`；可写多次 |
| `--cidr-file 来源` | — | 段清单，每行一个 CIDR（文件或 URL）；可写多次 |
| `--out 文件` | `proxyip-verified.json` | 汇总 JSON 路径；同名 `.jsonl`、`.txt` 一起写 |
| `--ports 列表` | `443` | 没写端口的候选按这些端口各验一次；逗号分隔，或 `common`（443,8443,2053,2083,2087,2096） |
| `--port 端口` | — | 旧参数，等同 `--ports 端口`；不能和 `--ports` 一起用 |
| `--confirm N` | 0 | 通过的再复验 N 轮，每轮都过才进 `passed`；`probe_ms` 取中位数 |
| `--confirm-interval 秒` | 5 | 复验每轮之间隔几秒 |
| `--country 列表` | — | `.txt` 只留这些出口国家（如 `US,JP`）；JSON 汇总不受影响 |
| `--expand24 文件` | — | 把通过的 IPv4 所在 /24 写进文件（只生成清单，不扫描），可直接喂 `--cidr-file`；只取文件名，写在 `--out` 所在目录 |
| `--limit N` | 0（全部） | 候选模式只验前 N 个目标；盲扫时指每个段的前 N 个地址 |
| `--workers N` | 50 | 并发数（asyncio）；验候选可以开到 200–500 |
| `--timeout 秒` | 3 | 每次探测总共限这么久（连接、发请求、读取共用）；可写小数 |
| `--control-ip IP` | `107.148.118.151` | 预检的对照 IP（已知通过的）；失效了换一个 |
| `--retries N` | 盲扫 0，候选 1 | 只对超时 / 连接类错误重试 |
| `--force` | 关 | 允许单次盲扫超过 65536 个目标（地址 × 端口） |
| `--dry-run` | 关 | 只算目标数，不探测（来源是 URL 时仍会下载列表） |
| `--no-preflight` | 关 | 跳过跑前的探测链路预检 |
| `--overwrite` | 关 | 允许覆盖已存在的输出文件 |
| `--resume` | 关 | 断点续跑：读已有 .jsonl，跳过已验过的目标，追加写（见下） |
| `--retry-failed` | 关 | 与 `--resume` 一起用：续跑时只跳过通过的行，失败的重验（见下） |
| `--quiet` | 关 | 只打汇总，不逐行打印 |

### 怎么找到更多 ProxyIP

随机盲扫基本白跑：已知 ProxyIP 很稀疏，平均一个 /24 里才一两个。产出高的做法是
「种子 → 邻段」：先拿公开列表或测绘平台导出的 IP 当候选（`--ports common`：
以 2026-12-07 的 zip.cm.edu.kg/all.txt 为例，10968 条 `(IP, 端口)` 里有 4653 条不是 443；
各端口的实际通过率尚未实测），用 `--expand24` 列出命中 IP 所在的 /24，再在
允许扫描的机器上用 `--cidr-file` 扫这些邻段。

### 断点续跑（--resume）

```bash
# 上次跑了一半被打断，用同一个 --out 继续：跳过已验过的，只验剩下的
python3 proxyip-verify.py --scan-cidr 44.33.1.0/24 --out trial.json --resume
```

续跑时读已有的 `<out>.jsonl`，把已验过的目标（IP+端口）从本次待验列表里去掉，
接着往后验；新结果追加进同一 `.jsonl`；最后汇总按新旧合并重算。
只跳过本次目标里已有的：`.jsonl` 里有不在本次目标里的行（比如上次是别的段），
不影响本次验哪些。汇总也只算本次目标：只并入 `(ip, port)` 属于本次目标的旧行，
别的段的行留在 `.jsonl` 文件里（只追加不删），但不进汇总、也不计入 `checked`。
`.jsonl` 为空、有坏行时跳过坏行继续跑，不炸。

`--resume` 时不触发“输出文件已存在，拒绝覆盖”（续跑本来就是要接着写）；
不用 `--resume` 时原有拒绝覆盖行为不变。

### 失败重验（--retry-failed）

默认续跑时失败和超时也算“已验”，永不重试——网络抖一下就把一批 IP 定死。
加 `--retry-failed`（须与 `--resume` 一起用）改成只跳过通过的行，失败的重验：

```bash
# 续跑且重验失败的：通过的跳过，失败的重新验
python3 proxyip-verify.py --scan-cidr 44.33.1.0/24 --out trial.json --resume --retry-failed
```

汇总里同一个 `(ip, port)` 以最新一行为准（旧失败行被新行取代，只算一次）。
不加 `--retry-failed` 时行为不变（失败行照样跳过）。

单次盲扫上限 65536 个地址（一个 /16），不加 `--force` 不让超。但 `--limit` 不大于上限时，只验前 N 个，超大 CIDR 也能小步试跑。保留 / 私有 /
组播地址段和 CF 自家段永远跳过。CF 自己的 IP 是这工具不要找的目标，探它既没用、
还容易招滥用投诉。

## 输出

- `<out>.json`：汇总，键有 `mode`、`ports`、`checked`、`passed`、`us_passed`、
  `confirm_rounds`、`passed_by_loc`、`passed_by_port`、`passed_ips`、`us_passed_ips`、
  `results`、`interrupted`。`results` 通过的在前、同组内按探测耗时从小到大排。
- `<out>.jsonl`：逐行 JSON，每验完一个追加一行，中途被杀也丢不了已验完的。
- `<out>.txt`：通过的目标，一行一个 `ip:port#出口国家`，按耗时排；和常见公开列表同格式，
  可以直接再喂回 `--candidates`。用 `--country` 过滤。

每行结果的字段：`ip`、`port`、`ok`、`exit_ip`（trace 里 CF 看到的来源 IP，也就是
中转出口）、`exit_colo`（CF 边缘节点）、`exit_loc`（出口 IP 的国家码）、`us`、
`probe_ms`、`elapsed_ms`（总耗时，含重试）、`attempts`、`error`；开了 `--confirm`
的通过行另有 `confirm_ok`、`confirm_total`、`stable`。

汇总里的 `passed_ips` / `us_passed_ips`：443 端口的记裸 IP，非 443 的记
`ip:port`（IPv6 记 `[ip]:port`），拿去当 Worker 上游时直接照这个写。

单次通过只是快照，要稳定的用 `--confirm 2` 以上；开了复验，只有跑满轮数且每轮都过的才进 `passed` / `.txt` / 邻段清单，中途被中断的不算。

跑之前会检查输出：`.json` / `.jsonl` / `.txt` / 邻段文件彼此不能同名，也不能是输入文件（比如 `--candidates seeds.txt --out seeds.json` 会被拒，因为 `.txt` 会盖掉输入）；任一个已存在都要 `--overwrite`（`--resume` 时汇总、逐行、纯文本放行）。

### 美国口径

`/cdn-cgi/trace` 里的 `ip=` 是 CF 看到的来源地址（中转的出口），`loc=` 是 CF
对这个地址的定位国家码，不是边缘节点所在国（边缘节点看 `colo=`）。`loc=US`
记为美国出口，进 `us_passed_ips`。很多中转走 IPv6 出口，`loc=` 照样有。不调任何
第三方定位服务。没有 `loc=` 的 `us` 为 `null`。

## 安全

- 只在有权扫描的一次性机器上跑，用完删机。跑之前先看那家服务商的使用条款，很多禁扫，
  滥用投诉可能导致机器甚至账号被封。
- 别在家里宽带、生产服务器上跑。
- 盲扫时并发保持默认（50），一次只扫一批段。一个 /24 不到一分钟，一个 /16 是几小时的活，拆开跑。
  扫描用固定 worker 池消费队列，不一次性建全部任务，大段也不会因任务对象吃内存。
- 每次跑之前脚本先预检探测链路：直连 `speed.cloudflare.com` 拿一次 trace，
  再用已知通过的对照 IP 走一遍候选探测。直连通、对照未通过时只警告，继续跑。直连 trace 不通直接退出（exit 3），
  不写文件，不会产出一份看着正常的 `0/N`。

退出码：`0` 正常，`2` 输入 / 用法错误，`3` 探测链路不通（预检失败，本轮未开始），
`130` 被 Ctrl-C 中断（扫描阶段中断时，汇总已写已验完的部分）。
