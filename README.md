# reality-scanner

Find IPv4 hosts and domains that are compatible with **VLESS + XHTTP + REALITY** clients.

`reality-scanner` is a single statically linked Go binary. It scans a `/24` subnet (or a target IP/CIDR), verifies TLS 1.3 + X25519 + ALPN `h2`, detects `HelloRetryRequest` incompatibilities, filters foreign REALITY proxies and subnet proxies, classifies the page, and ranks candidates by score.

## Build

Requires Go 1.22 or newer.

```bash
CGO_ENABLED=0 go build -o reality-scanner .
```

Cross-compile for a Linux VPS from Windows or macOS:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o reality-scanner .
```

The program uses these modules:

- `github.com/refraction-networking/utls` for the Chrome ClientHello and HRR detection;
- `golang.org/x/net/http2` for strict HTTP/2 checks;
- `golang.org/x/term` for terminal detection.

## Usage

```bash
# Detect the external IPv4 address and scan its /24
./reality-scanner

# Scan one subnet
./reality-scanner --target 89.110.94.0/24 --thread 16

# Scan adjacent /24 subnets around the detected address
./reality-scanner --expand 1 --thread 32 --top 50

# Scan only one address and include filtered entries
./reality-scanner --target 89.110.94.83 --all

# Save full results
./reality-scanner --target 89.110.94.0/24 --csv results.csv --json results.json
```

## Flags

| Flag | Type | Default | Description |
|---|---|---|---|
| `--target` | string | `""` | IPv4 address or CIDR. Empty means auto-detect. |
| `--expand` | int | `0` | Number of adjacent `/24` subnets to scan in both directions. |
| `--thread` | int | `16` | Number of concurrent workers. Range: `1` to `512`. |
| `--timeout` | int | `3000` | Network timeout in milliseconds. |
| `--top` | int | `50` | Rows in the terminal table. `0` shows all rows. |
| `--port` | int | `443` | Target TCP port. |
| `--all` | bool | `false` | Include `FOREIGN_REALITY`, `SUBNET_PROXY`, `HRR_UNSUPPORTED`, `SELF_SIGNED`, and `ERROR_PAGE` entries. Disables deduplication. |
| `--csv` | string | `""` | Write full results to a CSV file. |
| `--json` | string | `""` | Write full results to a JSON file. |

## How it works

1. **Target list.** The program expands an IPv4 address or CIDR. If `--target` is empty, it detects the external IPv4 address through `https://api.ipify.org` with `https://ifconfig.me/ip` as a fallback, then builds the base `/24` and optionally adds adjacent `/24` subnets.
2. **TLS discovery.** Each worker performs a TLS 1.3 handshake with X25519 and ALPN `["h2", "http/1.1"]`, and requires ALPN `h2`. It extracts the leaf certificate SANs and Common Name. Wildcard names are used only when no concrete name exists.
3. **DNS anti-REALITY filter.** The program resolves the A and AAAA records of every extracted domain:
   - `EXACT` — the scanned IP is in the A records; the candidate continues.
   - `SUBNET` — an A record is in the same `/24`, but not on the scanned IP; the candidate becomes `SUBNET_PROXY`.
   - `MISMATCH` — no A record is in the `/24`; the candidate becomes `FOREIGN_REALITY`.
   - `has_ipv6` is set when at least one AAAA record exists.
4. **uTLS Chrome handshake.** For `EXACT` candidates, the program opens a TCP connection to the scanned IP and performs a Chrome uTLS handshake with the domain as SNI. It records the raw server bytes and checks the RFC 8446 `HelloRetryRequest` random. A detected HRR produces `HRR_UNSUPPORTED`. Otherwise, the program verifies TLS 1.3, ALPN `h2`, and the certificate chain against the system roots. A failed chain produces `SELF_SIGNED`.
5. **HTTP/2 and production signals.** Valid candidates receive `GET https://<domain>/` over `http2.Transport` dialing the scanned IP, with redirects disabled. The program reads the status, `Location`, `Set-Cookie`, `X-Powered-By`, and the first 64 KB of the body. It also requests `/robots.txt`. It collects:
   - `L` — at least 5 unique internal links;
   - `R` — `robots.txt` returns `200` with a non-empty `text/plain` body;
   - `C` — a CMS, analytics, or SEO marker is present;
   - `K` — `Set-Cookie` or `X-Powered-By` is present.
6. **Deduplication.** Without `--all`, variants are grouped by `(IP, root domain)` where the root domain is the domain without a leading `www.`. The program keeps the highest score, then the lowest RTT, then the non-`www` name. With `--all`, all variants are kept.

## Categories

`FOREIGN_REALITY`, `SUBNET_PROXY`, `HRR_UNSUPPORTED`, `SELF_SIGNED`, `REDIRECT`, `ERROR_PAGE`, `STUB_PAGE`, `SUSPECT_STUB`, `LIVE_SITE`.

A page is `STUB_PAGE` when the status is `200` and at least one of these conditions is true:

- a stub signature is present (`Welcome to nginx`, `Apache2 Ubuntu Default Page`, `Caddy` on a body smaller than 2048 bytes, `Hestia Control Panel`, `ISPmanager`, `Plesk`, parked-domain text, `Coming soon`, `Under construction`, and the Russian equivalents);
- the body is smaller than 2048 bytes;
- the body has zero `<script`, `<link`, or `<img` references.

A `200` page that is not `STUB_PAGE` is `SUSPECT_STUB` when zero production signals are active. It is `LIVE_SITE` when at least one signal is active.

## Score

The score starts at `0` and is clamped to `0..100`.

| Criterion | Points |
|---|---:|
| TLS 1.3 + X25519 + ALPN `h2` + Chrome uTLS without HRR | `+20` |
| DNS `EXACT` | `+20` |
| Valid certificate | `+10` |
| HTTP `200` | `+15` |
| `LIVE_SITE` | `+15` |
| Signal `L` | `+5` |
| Signal `R` | `+5` |
| Signal `C` or `K` | `+5` |
| RTT `<= 50` ms | `+5` |
| `50 < RTT <= 150` ms | `+2` |
| High-risk TLD (`.top`, `.site`, `.shop`, `.online`, `.space`, `.tools`, `.vip`, `.xyz`, `.click`, `.cfd`) | `-10` |
| `SUSPECT_STUB` | `-20` |
| `REDIRECT` | `-25` |
| `STUB_PAGE` | `-35` |
| `ERROR_PAGE` | `-45` |
| `SUBNET_PROXY` | `-50` |
| `SELF_SIGNED` | `-60` |
| `FOREIGN_REALITY` or `HRR_UNSUPPORTED` | final score `0` |

## Output

Progress and status messages are written to `stderr`. The final table is written to `stdout`. The interface uses colors and a spinner when both streams are attached to a terminal.

```text
#    IP               SNI (Domain)   SCORE  CATEGORY         HTTP  RTT     SIZE   IPV6  SIGNALS  ISSUER
───  ───────────────  ─────────────  ─────  ───────────────  ────  ──────  ─────  ────  ───────  ─────────────
1    89.110.94.167    arendacomp.ru  100    LIVE_SITE        200   19ms    19KB   NO    LRC      Let's Encrypt
```

The table columns are `#`, `IP`, `SNI (Domain)`, `SCORE`, `CATEGORY`, `HTTP`, `RTT`, `SIZE`, `IPV6`, `SIGNALS`, and `ISSUER`.

The CSV and JSON files contain every candidate after deduplication (all variants when `--all` is set), including entries that the terminal filter hides. The fields are:

```text
ip,domain,score,category,dns_match,hrr_detected,has_ipv6,http_status,rtt_ms,body_bytes,signals,title,issuer,redirect_location
```

## Notes

- The scanner is IPv4-only, as required by the specification.
- The initial TLS discovery uses no SNI. The HTTP/2 analysis connects to the scanned IP, not to whatever the domain currently resolves to.
- `FOREIGN_REALITY` is the anti-REALITY signal: a host presents a certificate for a domain that does not point to that host or to its `/24`.
- `SUBNET_PROXY` is a host that presents a certificate for a domain hosted on a neighbor IP in the same `/24`.
- The Chrome fingerprint is provided by uTLS `HelloChrome_Auto` (Chrome 120 in uTLS v1.6.7).
