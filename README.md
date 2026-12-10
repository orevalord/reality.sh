# reality-scanner

Find IPv4 hosts and domains that are suitable for **VLESS + XHTTP + REALITY** camouflage.

`reality-scanner` is a single statically linked Go binary. It scans a `/24` subnet (or a target IP/CIDR), verifies TLS 1.3 + X25519 + ALPN `h2`, filters foreign REALITY certificates, classifies the returned page, and ranks candidates by score.

## Build

Requires Go 1.22 or newer. Only the Go standard library is used.

```bash
CGO_ENABLED=0 go build -o reality-scanner .
```

Cross-compile for a Linux VPS from Windows or macOS:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o reality-scanner .
```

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
| `--all` | bool | `false` | Include `FOREIGN_REALITY`, `SELF_SIGNED`, and `ERROR_PAGE` entries. |
| `--csv` | string | `""` | Write full results to a CSV file. |
| `--json` | string | `""` | Write full results to a JSON file. |

## How it works

1. **Target list.** The program expands an IPv4 address or CIDR. If `--target` is empty, it detects the external IPv4 address through `https://api.ipify.org` with `https://ifconfig.me/ip` as a fallback, then builds the base `/24` and optionally adds adjacent `/24` subnets.
2. **TLS discovery.** Each worker opens a TCP connection, performs a TLS 1.3 handshake with X25519 and ALPN `["h2", "http/1.1"]`, and requires ALPN `h2`. It extracts the leaf certificate SANs and Common Name. Wildcard names are used only when no concrete name exists, and `*.` is stripped in that case.
3. **DNS anti-REALITY filter.** The A records of every extracted domain are compared with the scanned IP:
   - `EXACT` — the IP is in the A records.
   - `SUBNET` — an A record is in the same `/24`.
   - `MISMATCH` — no A record is in the `/24`; the candidate becomes `FOREIGN_REALITY` with score `0`.
4. **Certificate validation and RTT.** For `EXACT` and `SUBNET` candidates, a second TLS 1.3 connection uses the domain as SNI and validates the certificate chain. A validation failure produces `SELF_SIGNED`. RTT is measured for this connection.
5. **HTTP/2 analysis.** Candidates with a valid certificate receive `GET https://<domain>/` over HTTP/2 with a Chrome User-Agent. Redirects are not followed. The program reads the status code, the `Location` header, and the first 64 KB of the body. It extracts the `<title>` and counts `<script`, `<link`, and `<img` references.

## Categories

`FOREIGN_REALITY`, `SELF_SIGNED`, `REDIRECT`, `ERROR_PAGE`, `STUB_PAGE`, `LIVE_SITE`.

A page is `STUB_PAGE` when the status is `200` and at least one of these conditions is true:

- a stub signature is present (`Welcome to nginx`, `Apache2 Ubuntu Default Page`, `Caddy` on a body smaller than 2048 bytes, `Hestia Control Panel`, `ISPmanager`, `Plesk`, parked-domain text, `Coming soon`, `Under construction`, and the Russian equivalents);
- the body is smaller than 2048 bytes;
- the body has zero `<script`, `<link`, or `<img` references.

Otherwise, a `200` page with at least 2048 bytes and at least one static reference is `LIVE_SITE`.

## Score

The score starts at `0` and is clamped to `0..100`.

| Criterion | Points |
|---|---:|
| TLS 1.3 + X25519 + ALPN `h2` | `+20` |
| DNS `EXACT` | `+25` |
| DNS `SUBNET` | `+15` |
| Valid certificate | `+15` |
| HTTP `200` | `+15` |
| `LIVE_SITE` | `+15` |
| Body `>= 10240` bytes and a `<title>` is present | `+5` |
| RTT `<= 50` ms | `+5` |
| `50 < RTT <= 150` ms | `+2` |
| `REDIRECT` | `-25` |
| `STUB_PAGE` | `-30` |
| `ERROR_PAGE` | `-40` |
| `SELF_SIGNED` | `-60` |
| `FOREIGN_REALITY` | final score `0` |

## Output

Progress is written to `stderr`. The final table is written to `stdout`.

```text
#    IP                 SNI (Domain)             SCORE  CATEGORY    DNS    HTTP  RTT    SIZE   ISSUER
---  -----------------  -----------------------  -----  ----------  -----  ----  -----  -----  ------------
1    89.110.94.167      arendacomp.ru            100    LIVE_SITE   EXACT  200   50ms   19KB   Let's Encrypt
2    89.110.94.83       charmtravel.ru           100    LIVE_SITE   EXACT  200   28ms   64KB   Let's Encrypt
```

The CSV and JSON files always contain every candidate, including entries that the terminal filter hides. The fields are:

```text
ip,domain,score,category,dns_match,http_status,rtt_ms,body_bytes,title,issuer,redirect_location
```

## Notes

- The scanner is IPv4-only, as required by the specification.
- The initial TLS discovery uses no SNI. The HTTP analysis connects to the scanned IP, not to whatever the domain currently resolves to, so the result describes the host that presented the certificate.
- `FOREIGN_REALITY` is the anti-REALITY signal: a host presents a certificate for a domain that does not point to that host or to its `/24`.
- The old Bash implementation is preserved in [`legacy/reality.sh`](legacy/reality.sh) for reference. It is no longer the primary tool.
