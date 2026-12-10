<div align="center">

# reality.sh

Find a same-subnet SNI and destination for VLESS REALITY.

[![Features](docs/badges/features.svg)](#features)
[![Requirements](docs/badges/requirements.svg)](#requirements)
[![Usage](docs/badges/usage.svg)](#usage)
[![How it works](docs/badges/how-it-works.svg)](#how-it-works)
[![Output](docs/badges/output.svg)](#output)

![Version](docs/badges/version.svg)
![Bash](docs/badges/bash-v2.svg)
![OpenSSL](docs/badges/openssl-v2.svg)
![curl](docs/badges/curl-v2.svg)
![Linux](docs/badges/linux-v2.svg)

</div>

## Features

- 🎯 Scans the VPS subnet by default and keeps targets in the same prefix.
- 🔐 Requires TLS 1.3, ALPN `h2`, and X25519. REALITY needs these properties.
- 🔌 Checks raw TCP by default and can require or prefer XHTTP stream-up POST.
- 📜 Checks the certificate expiry, the SAN coverage, the issuer, and the CA status.
- 🌐 In strict mode, requires the SNI to resolve to the scanned host or to an address in the same prefix.
- 🚫 In strict mode, rejects self-signed certificates, CA certificates, DNS fronting, and hosts without an HTTPS response.
- 🧩 Expands wildcard names and uses the PTR name as a fallback.
- 📊 Ranks targets by subnet, score, and RTT. The score uses DNS, certificate, HTTP, and CA signals.
- 🧾 Writes a CSV file when you use `--out` and prints `dest` and `serverNames` values for the top 3 targets.
- 🛡️ Shuffles the target list and supports a random delay before each check.

## Requirements

- Linux VPS with Bash 4 or later.
- OpenSSL with TLS 1.3 support.
- `curl`, `ping`, `timeout`, and `xargs`.
- A DNS resolver: `dig`, `nslookup`, `host`, or `getent`.
- Root access or `sudo` for automatic package installation.

The script detects `apt`, `dnf`, `yum`, `apk`, `pacman`, or `zypper`. It checks the tools at the start. It installs a missing package after you confirm. Set `ASSUME_YES=1` to skip the prompt.

## Usage

Download the latest script from the repository and make it executable:

```bash
curl -fsSL https://raw.githubusercontent.com/orevalord/reality.sh/main/reality.sh -o reality.sh
chmod +x reality.sh
```

Or clone the repository:

```bash
git clone https://github.com/orevalord/reality.sh.git
cd reality.sh
```

If the script fails with `/usr/bin/env: ‘bash\r’`, the file has Windows line endings. Convert it:

```bash
sed -i 's/\r$//' reality.sh
```

Run the scan:

```bash
./reality.sh
```

Without arguments, the script finds the external IP of the VPS. It reads the local prefix from `ip -4 -o addr` or `hostname -I`. If the prefix is not available, it uses `/24`. If the external IP is not available, use `--cidr`.

### Examples

```bash
# Scan the subnet of this VPS
./reality.sh

# Scan a specific IPv4 subnet
./reality.sh --cidr 203.0.113.0/24

# Scan the /24 around one IP
./reality.sh --addr 203.0.113.10

# Read targets from a file
./reality.sh --in targets.txt

# Write a CSV file and show 20 rows
./reality.sh --thread 16 --timeout 4 --top 20 --out result.csv

# Show targets that fail the strict checks
./reality.sh --allow-suspect

# Require a stream-up POST for XHTTP
./reality.sh --transport xhttp

# Verify a non-root XHTTP path
./reality.sh --transport xhttp --path /yourpath

# Probe XHTTP and give it a bonus
./reality.sh --transport auto
```

### Target file

Put one target on each line. A `#` starts a comment.

```text
203.0.113.10
198.51.100.0/24
example.com
```

A domain line resolves up to 16 A records. The script scans each address and uses the domain as the SNI. Strict mode is off for file targets. Add `--strict` to enable it.

### Options

| Option | Default | Description |
|---|---|---|
| `--cidr IP/PREFIX` | local subnet | Scan this IPv4 subnet. The prefix must be from 8 to 32. |
| `--addr IP\|CIDR\|DOMAIN` | none | Scan this target. An IP uses its `/24`. |
| `--in FILE` | none | Read targets from a file. |
| `--port N` | `443` | Target TCP port. |
| `--thread N` | `16` | Number of parallel checks. Range: 1 to 512. |
| `--timeout N` | `4` | TLS timeout in seconds. Range: 1 to 60. |
| `--top N` | `0` | Rows in the table. `0` shows all rows. |
| `--max-ping N` | `500` | Maximum RTT in milliseconds. |
| `--max-hosts N` | `4096` | Maximum number of IP addresses. |
| `--out FILE` | none | Write a CSV file. |
| `--min-score N` | `40` | Minimum score for a candidate. |
| `--jitter N` | `0` | Maximum random delay in milliseconds before each check. |
| `--transport MODE` | `raw` | Transport preference: `raw`, `xhttp`, or `auto`. `raw` checks TCP/TLS only. `xhttp` requires a successful stream-up POST. `auto` probes XHTTP, adds the `xhttp` flag, and gives a small score bonus. |
| `--path PATH` | `/` | XHTTP path for the stream-up probe. Use the same value as `xhttpSettings.path` on the server. |
| `--allow-suspect` | off | Keep targets that fail the strict checks. This sets the minimum score to `0` when `--min-score` is not given. |
| `--strict` | on | Use only the same subnet. |
| `--no-shuffle` | off | Do not shuffle the target list. |
| `--help` | | Show the help text. |

The script accepts `--no-expand` and ignores it. The `--expand` option prints a warning and does not expand the scan. Use `--cidr` to select a larger area.

### Environment variables

| Variable | Effect |
|---|---|
| `TOP_N`, `MAX_PING`, `PORT`, `THREADS`, `TIMEOUT` | Same effect as the matching options. |
| `OUT_CSV`, `MAX_HOSTS`, `MIN_SCORE`, `JITTER_MS` | Same effect as the matching options. |
| `STRICT`, `SHUFFLE`, `ALLOW_SUSPECT`, `TRANSPORT` | Same effect as the matching options. |
| `XHTTP_PATH` | Same effect as `--path`. |
| `ASSUME_YES=1` | Install missing packages without a prompt. |
| `NO_COLOR=1` | Disable color output. |

Command-line options override the environment variables.

> [!IMPORTANT]
> Strict mode is on by default. Strict mode can return no target. This is a valid result for a subnet without a suitable web server.

## How it works

1. **Find the reference IP.** In auto mode, the script reads the external IP from `api.ipify.org`, `ifconfig.me/ip`, `icanhazip.com`, or `ip.sb`. It reads the local prefix from `ip -4 -o addr` or `hostname -I`. If the prefix is larger than `MAX_HOSTS`, it uses `/24`. For an explicit target, the script uses the target subnet.
2. **Build the target list.** The script accepts IP addresses, CIDR blocks, and domains. It removes duplicates. It shuffles the list unless you set `--no-shuffle`.
3. **Probe each host.** The script sends one ping. It opens a TLS 1.3 connection without SNI and reads the certificate names. If the handshake fails, it uses the PTR name.
4. **Test each name.** The script opens a TLS 1.3 connection with the name as SNI. It requires ALPN `h2` and the X25519 key exchange. It requires a valid certificate that covers the name.
5. **Check ownership.** The script resolves the name. In strict mode, the name must point to the scanned host or to an address in the same prefix. The result is `exact`, `subnet`, `elsewhere`, or `none`.
6. **Check HTTP and transport.** The script sends an HTTPS request to the scanned IP with the name as SNI. It records the status code. In strict mode, it requires a code from 100 to 599. With `--transport xhttp` or `auto`, it also sends a stream-up POST: an HTTP/1.1 chunked body or HTTP/2 DATA frames, a body that stays open, and a 2xx response that starts before the body ends. A buffered POST, a 405/411/413/415, or an early close is rejected.
7. **Score and rank.** The script adds points for an exact DNS match, a forward-confirmed PTR record, a verified certificate chain, a known CA, a valid HTTP response, and XHTTP support in `auto` mode. It subtracts points for a DNS mismatch, a wildcard name, a popular name that does not point to the host, a suspicious TLD, a short certificate life, and other weak signals.
8. **Write the output.** The script writes the CSV file when you use `--out`. It writes the ranked table and the top 3 REALITY values.

### XHTTP stream-up

`--transport xhttp` and `--transport auto` send a POST with a body that stays open while the response starts. The path comes from `--path` and must match `xhttpSettings.path` on the server; the default is `/`. The check follows the stream-up conditions:

- an HTTP/1.1 chunked body or HTTP/2 DATA frames;
- no `Content-Length`;
- a 2xx response that starts before the request body ends;
- no `405`, `411`, `413`, or `415`;
- no early connection close.

A buffering proxy or CDN can accept a normal POST and still fail this check, because the response arrives only after the whole body. That is intentional: the mode looks for a real stream-up endpoint, not just any POST handler.

The XHTTP path is a shared secret, not a discoverable value. The server does not advertise it; a wrong path usually returns the website, a 404, or a 405. Set the path in the server config and pass the same value with `--path`.

## Output

The table shows the rank, IP address, SNI, score, RTT, DNS relation, HTTP status, transport, and issuer.

```text
  #   IP              SNI                            SCORE RTT    DNS       HTTP    TRANSPORT  ISSUER
  1   203.0.113.10    example.com                    100   12.3   exact     200 2   raw        Example CA
```

The top 3 block shows values for the REALITY configuration.

```text
  #1  example.com
    dest:          203.0.113.10:443
    serverNames:   ["example.com"]
    serverName:    example.com
    transport:     raw
```

The CSV file has these columns:

```text
IP,SNI,SCORE,RTT_MS,TIER,DNS_MATCH,PTR,HTTP_CODE,HTTP_VERSION,ISSUER,ISSUER_CN,TLS,ALPN,KEY_EXCHANGE,SIG_ALG,CERT_DAYS,CERT_VERIFY,SANS,FLAGS,TRANSPORT,DEST
```

- `TIER` is `same subnet`, `same /16`, or `external`.
- `DNS_MATCH` is `exact`, `subnet`, `elsewhere`, or `none`.
- `CERT_VERIFY` is the OpenSSL verify code. `0` means the chain is valid.
- `FLAGS` lists these values when they apply: `wildcard`, `popular`, `selfsigned`, `ca`, `unverified`, `dns-mismatch`, `no-http`, `xhttp`.
- `TRANSPORT` is `raw` or `raw+xhttp`.
- `DEST` is the value for the REALITY `dest` field.

> `--transport xhttp` checks the scanned host as an XHTTP front. In REALITY, XHTTP is the client-to-server transport; the `dest` itself only needs a valid TLS site. Use this mode when the host also terminates XHTTP, not when it is only a TLS fallback.

## Limitations

- The scanner uses IPv4 only.
- Auto mode uses an external IP lookup and the local prefix. If the lookup fails, use `--cidr`.
- Strict mode can return no target. A subnet without a valid web server has no safe SNI target.
- The scanner does not change Xray or REALITY configuration. It only finds and ranks targets.
- ICMP can be blocked. The script shows `--` for the RTT and keeps the host.
- The scanner opens many TLS and HTTPS connections. Set `--thread` and `--jitter` for your network. Scan only networks that you are authorized to test.
- A high score is not a guarantee. Test the target with a REALITY client before you deploy it.
- The certificate and DNS data can change after the scan.

### Verify a target

Run this command on the VPS. Replace the example domain and IP with your target.

```bash
curl -I --resolve example.com:443:203.0.113.10 https://example.com/
```
