# proxyip-scanner

Independent ProxyIP scanner / validator for Cloudflare Workers.

It finds IP addresses that can relay traffic through Cloudflare's edge — the
"ProxyIP" addresses you can use as a Worker upstream — by probing each
candidate directly. No checker service, no API quota, no third-party
dependency.

## How it verifies a ProxyIP

For each candidate IP, the script:

1. Opens a direct TCP + TLS connection to `candidate:443`, with SNI set to
   `speed.cloudflare.com`.
2. Sends `GET /cdn-cgi/trace` with `Host: speed.cloudflare.com`.
3. Parses the response for `ip=` / `colo=` / `loc=`.

A candidate **passes** only if the response contains a `colo=` line — that
means the IP genuinely relayed the request to a Cloudflare edge datacenter
and returned a real Cloudflare trace response. Just having port 443 open,
or presenting any certificate, is not enough. A candidate serving its own
certificate (a router admin page, a random web server, …) fails the TLS
hostname check and is rejected.

This is the same verdict logic as
[cmliu/CF-Workers-CheckProxyIP](https://github.com/cmliu/CF-Workers-CheckProxyIP)'s
`/check` endpoint (TCP → TLS → HTTP → check the response), except the probe
runs from the scanning machine itself instead of from a Worker. A passing IP
is a third-party reverse-proxy "preferred IP" you can feed to a subscription
generator as a Worker upstream.

## Requirements

- Python 3.10+, standard library only (asyncio + ssl). No pip installs.
- A machine with direct outbound internet access (raw TCP to arbitrary
  IPs on port 443). A disposable overseas VPS / container works; your home
  broadband, office network, or production server does not belong here.

## Usage

```bash
# Validate a list of candidate IPs (one per line)
python3 proxyip-verify.py --candidates us-candidates.txt --out us-verified.json

# Scan one CIDR range (a /24 = 254 hosts)
python3 proxyip-verify.py --scan-cidr 44.33.1.0/24 --out trial.json

# Only count addresses, no network
python3 proxyip-verify.py --scan-cidr 45.32.0.0/16 --dry-run

# Validate only the first 200 candidates
python3 proxyip-verify.py --candidates us-candidates.txt --limit 200
```

### Options

| Flag | Default | Meaning |
| ---- | ------- | ------- |
| `--candidates FILE` | — | Candidate IP file, one IP per line |
| `--scan-cidr CIDR` | — | CIDR range to scan (e.g. `44.33.1.0/24`) |
| `--out FILE` | `proxyip-verified.json` | Summary JSON output |
| `--limit N` | 0 (all) | Only check the first N |
| `--workers N` | 50 | Concurrency (asyncio). Keep it modest |
| `--timeout SEC` | 3 | Per-attempt timeout (connect + TLS + read) |
| `--retries N` | 1 | Retries for timeout / connection errors only |
| `--force` | off | Allow a single scan over 65,536 addresses |
| `--dry-run` | off | Count addresses only, no network |
| `--no-preflight` | off | Skip the pre-run probe health check |
| `--no-geo` | off | Skip the geolocation lookup for passing IPs |
| `--overwrite` | off | Allow overwriting an existing output file |
| `--quiet` | off | Print only the summary, not each row |

One run is capped at 65,536 addresses (a /16) unless `--force` is given.
Private / reserved / multicast addresses and Cloudflare's own IP ranges are
always skipped — a Cloudflare-owned IP is the opposite of what this looks
for, and probing it is both useless and a good way to attract abuse reports.

## Output

- `<out>.json` — summary: `checked` / `passed` / `us_passed`,
  `passed_ips`, `us_passed_ips`, and the full `results` array, sorted with
  passes first and fastest probe first.
- `<out>.jsonl` — one JSON object per IP, appended as each check finishes,
  so a killed run still keeps everything it already completed.

Each result row carries: `ip`, `ok`, `exit_ip` (the IP Cloudflare saw),
`exit_colo` (the edge datacenter), `exit_loc` (the `loc=` country code),
`us` (whether the candidate IP itself geolocates to the US: true / false /
null), `geo_country`, `probe_ms`, `elapsed_ms` (total incl. retries),
`attempts`, and `error`.

Passing IPs are ranked by probe time — faster is better. A single pass is a
snapshot; re-check an IP a few times before trusting it long-term.

### US filtering

"US" here means the candidate IP's own geolocation. Passing IPs are looked
up once each via ip-api (free, no key) and only count as US when the country
code is `US`. If the lookup fails, `us` is `null` — neither counted nor
denied. Use `--no-geo` to skip the lookup entirely.

## Safety

- Only run this from a disposable machine you are allowed to scan from.
  Read that provider's terms first — many forbid scanning, and abuse
  complaints can get the machine (or the account) terminated.
- Never run it from your home broadband, your production server, or a
  shared machine you care about.
- Keep concurrency modest (the default 50 is already plenty) and scan one
  range at a time. A /24 takes under a minute; a /16 is hours — split it.
- Before each run the script pre-flights the probe chain (direct trace to
  `speed.cloudflare.com`, then a known-good control IP). If the pre-flight
  fails it exits with code 3 and writes nothing, instead of producing a
  plausible-looking `0/N`.

Exit codes: `0` ok, `2` input / usage error, `3` probe chain unavailable
(pre-flight failed), `130` interrupted by Ctrl-C (partial summary still
written).

## Origin

Built by reverse-engineering the probe logic of cmliu's checker and the
independent scanners that do the same job directly (FarelRA's
`proxyip-tracker`, GodScanner, jasonrong0130's `proxyip-scanner`), then
implemented as a standalone script. It calls no checker and no third-party
API except ip-api for the optional geolocation of passing IPs.
