#!/usr/bin/env bash
#
# reality.sh 4.0
# Find an SNI to mask VLESS REALITY.
#
# This tool scans the subnet of the VPS. It finds hosts that can operate as a
# REALITY destination.
#
# A censor can use DPI. One suspicious flow can cause an IP ban. For this
# reason, the tool uses strict checks. It rejects a host when one condition is
# not correct.
#
# The tool uses these checks:
#   1. The host accepts a TCP connection on the target port.
#   2. The host completes a TLS 1.3 handshake.
#   3. The host selects ALPN h2.
#   4. The host uses the X25519 key exchange. REALITY needs this exchange.
#   5. The certificate is valid and covers the tested name.
#   6. The name points to the same host or to the same subnet.
#   7. The host answers an HTTPS request with a valid status code.
#
# The tool also rejects these cases:
#   - The certificate is self-signed.
#   - The certificate is a CA certificate.
#   - The certificate has no subject alternative name.
#   - The name is a known CDN name, but the host is not a CDN edge.
#   - The name does not point to the host or to the subnet.
#
# Usage:
#   ./reality.sh
#   ./reality.sh --cidr 203.0.113.0/24
#   ./reality.sh --addr 203.0.113.10
#   ./reality.sh --in targets.txt
#   ./reality.sh --thread 16 --timeout 4 --top 20 --out result.csv
#   ./reality.sh --help
#
# Exit codes:
#   0  The scan completed.
#   1  An error occurred.
#
set -uo pipefail

VERSION="4.0.0"

# ---------------------------------------------------------------------------
# Colors, symbols, and badges
# ---------------------------------------------------------------------------
UTF8=0
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *UTF-8*|*utf8*|*UTF8*) UTF8=1 ;; esac

init_colors() {
    R=''; G=''; Y=''; B=''; M=''; C=''; W=''; DIM=''; BOLD=''; N=''
    [[ -n "${NO_COLOR:-}" ]] && return 0
    [[ "${TERM:-}" == "dumb" ]] && return 0
    [[ -t 1 ]] || return 0
    if command -v tput >/dev/null 2>&1; then
        local n
        n=$(tput colors 2>/dev/null || echo 0)
        if [[ "$n" =~ ^[0-9]+$ ]] && (( n < 8 )); then return 0; fi
    fi
    R=$'\033[31m'; G=$'\033[32m'; Y=$'\033[33m'; B=$'\033[34m'
    M=$'\033[35m'; C=$'\033[36m'; W=$'\033[97m'
    DIM=$'\033[2m'; BOLD=$'\033[1m'; N=$'\033[0m'
}

init_symbols() {
    if (( UTF8 )); then
        S_OK='✓'; S_ERR='✗'; S_WARN='!'; S_INFO='•'; S_STEP='▸'
        RULE='─'; BOX_TL='╭'; BOX_TR='╮'; BOX_BL='╰'; BOX_BR='╯'; BOX_V='│'
        SPIN_FRAMES=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    else
        S_OK='+'; S_ERR='x'; S_WARN='!'; S_INFO='*'; S_STEP='>'
        RULE='-'; BOX_TL='+'; BOX_TR='+'; BOX_BL='+'; BOX_BR='+'; BOX_V='|'
        SPIN_FRAMES=('-' '\' '|' '/')
    fi
}

init_colors
init_symbols

if locale -a 2>/dev/null | grep -qiE '^C\.utf-?8$'; then export LC_ALL=C.UTF-8; fi

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
TOP_N="${TOP_N:-0}"              # Rows in the table. 0 shows all rows.
STRICT="${STRICT:-1}"            # 1 = same subnet only.
MAX_PING="${MAX_PING:-500}"      # Maximum RTT in ms.
PORT="${PORT:-443}"              # Target TCP port.
THREADS="${THREADS:-16}"         # Parallel checks.
TIMEOUT="${TIMEOUT:-4}"          # TLS timeout in seconds.
OUT_CSV="${OUT_CSV:-}"           # CSV output file. Empty = no file.
MAX_HOSTS="${MAX_HOSTS:-4096}"   # Maximum number of addresses.
MAX_RESOLVE=16                   # Maximum A records for one name.
MAX_SANS=8                       # Maximum names to test for one host.
MIN_SCORE="${MIN_SCORE:-40}"     # Minimum score to keep a candidate.
JITTER_MS="${JITTER_MS:-0}"      # Maximum random delay in ms.
SHUFFLE="${SHUFFLE:-1}"          # 1 = mix the target order.
TRANSPORT="${TRANSPORT:-raw}"   # auto, raw, or xhttp.
XHTTP_PATH="${XHTTP_PATH:-/}"    # Path for the XHTTP stream-up probe.
ALLOW_SUSPECT="${ALLOW_SUSPECT:-0}"
ALLOW_NO_X25519="${ALLOW_NO_X25519:-0}"
ASSUME_YES="${ASSUME_YES:-0}"

# Known CDN names and large brands. A name from this list is safe only when it
# points to the scanned host or to its subnet. Other cases look like fronting.
POPULAR_DOMAINS=(
    google.com googleapis.com gstatic.com googlevideo.com youtube.com youtu.be
    facebook.com fb.com instagram.com whatsapp.com
    twitter.com x.com t.co linkedin.com pinterest.com reddit.com
    wikipedia.org wikimedia.org
    amazon.com amazon.co.uk amazon.de amazon.fr
    netflix.com spotify.com hulu.com disneyplus.com
    microsoft.com live.com outlook.com office.com bing.com msn.com
    github.com gitlab.com bitbucket.org stackoverflow.com
    apple.com icloud.com
    cloudflare.com akamai.com akamai.net fastly.com fastly.net cloudfront.net
    oracle.com ibm.com adobe.com salesforce.com vmware.com dell.com hp.com
    cisco.com intel.com amd.com nvidia.com samsung.com sony.com
    yahoo.com aol.com paypal.com stripe.com ebay.com etsy.com
    aliexpress.com alibaba.com
    baidu.com qq.com weibo.com wechat.com taobao.com tmall.com jd.com
    yandex.ru yandex.net mail.ru vk.com ok.ru rambler.ru
    gosuslugi.ru sberbank.ru ozon.ru wildberries.ru avito.ru
    dropbox.com slack.com zoom.us discord.com telegram.org skype.com
    twitch.tv tiktok.com snapchat.com tumblr.com quora.com medium.com
    wordpress.com blogger.com wix.com shopify.com
    bbc.com bbc.co.uk cnn.com nytimes.com theguardian.com reuters.com
    bloomberg.com forbes.com wsj.com ft.com
    steampowered.com steamcommunity.com battle.net epicgames.com
    digitalocean.com linode.com vultr.com hetzner.com ovh.com
    booking.com expedia.com airbnb.com tripadvisor.com
    canva.com figma.com notion.so
)

# ---------------------------------------------------------------------------
# Temporary files and cleanup
# ---------------------------------------------------------------------------
declare -a TMP_ITEMS=()
declare -a TREE_PIDS=()
SPINNER_PID=""
SCAN_PID=""
SCAN_PGID=""
SCAN_GROUP=0

register_tmp() { TMP_ITEMS+=("$1"); }

stop_spinner() {
    if [[ -n "${SPINNER_PID:-}" ]]; then
        kill "$SPINNER_PID" 2>/dev/null || true
        wait "$SPINNER_PID" 2>/dev/null || true
        SPINNER_PID=""
        [[ -t 1 ]] && printf '\r\033[K\033[?25h'
    fi
}

# Collect a process and all of its descendants. Linux exposes the child list
# in /proc, so this does not depend on pkill/ps.
collect_tree() {
    local pid=$1 child
    TREE_PIDS+=("$pid")
    if [[ -r "/proc/$pid/task/$pid/children" ]]; then
        for child in $(< "/proc/$pid/task/$pid/children"); do
            [[ -n "$child" ]] && collect_tree "$child"
        done
    else
        for child in $(ps -eo pid=,ppid= 2>/dev/null \
            | awk -v pp="$pid" '$2 == pp {print $1}'); do
            [[ -n "$child" ]] && collect_tree "$child"
        done
    fi
}

kill_scan() {
    local pid=$SCAN_PID group=$SCAN_GROUP pgid=$SCAN_PGID p
    [[ -z "$pid" ]] && return 0
    SCAN_PID=""
    if (( group )) && [[ -n "$pgid" ]]; then
        kill -TERM -- "-$pgid" 2>/dev/null || true
        sleep 0.3
        kill -KILL -- "-$pgid" 2>/dev/null || true
    else
        TREE_PIDS=()
        collect_tree "$pid"
        for p in ${TREE_PIDS[@]+"${TREE_PIDS[@]}"}; do
            kill -TERM "$p" 2>/dev/null || true
        done
        sleep 0.3
        for p in ${TREE_PIDS[@]+"${TREE_PIDS[@]}"}; do
            kill -KILL "$p" 2>/dev/null || true
        done
    fi
    wait "$pid" 2>/dev/null || true
}

cleanup() {
    local rc=$?
    kill_scan
    stop_spinner
    local item
    for item in "${TMP_ITEMS[@]:-}"; do
        [[ -n "$item" && -e "$item" ]] && rm -rf "$item" 2>/dev/null || true
    done
    return "$rc"
}

cancel_scan() {
    trap - INT TERM
    stop_spinner
    kill_scan
    exit 130
}

trap cleanup EXIT
trap cancel_scan INT TERM

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
badge() {
    local color=$1 text=$2
    if [[ -z "$BOLD" ]]; then printf '[%s]' "$text"; return 0; fi
    case "$color" in
        green)   printf '%s[%s]%s' "$G$BOLD" "$text" "$N" ;;
        red)     printf '%s[%s]%s' "$R$BOLD" "$text" "$N" ;;
        yellow)  printf '%s[%s]%s' "$Y$BOLD" "$text" "$N" ;;
        blue)    printf '%s[%s]%s' "$B$BOLD" "$text" "$N" ;;
        cyan)    printf '%s[%s]%s' "$C$BOLD" "$text" "$N" ;;
        magenta) printf '%s[%s]%s' "$M$BOLD" "$text" "$N" ;;
        *)       printf '%s[%s]%s' "$DIM" "$text" "$N" ;;
    esac
}

hr() {
    local w=${1:-70} i line=''
    for ((i = 0; i < w; i++)); do line+="$RULE"; done
    printf '%s%s%s\n' "$DIM" "$line" "$N"
}

box_header() {
    local title="$1" subtitle="${2:-}" w=66 i border=''
    for ((i = 0; i < w; i++)); do border+="$RULE"; done
    printf '\n%s%s%s%s\n' "$C" "$BOX_TL" "$border" "$BOX_TR$N"
    if [[ -n "$subtitle" ]]; then
        printf '%s%s%s  %s%s%s  %s\n' "$C" "$BOX_V" "$N" "$BOLD" "$title" "$N" "$subtitle"
    else
        printf '%s%s%s  %s%s%s\n' "$C" "$BOX_V" "$N" "$BOLD" "$title" "$N"
    fi
    printf '%s%s%s%s\n' "$C" "$BOX_BL" "$border" "$BOX_BR$N"
}

section() {
    printf '\n%s%s %s%s\n' "$BOLD$B" "$S_STEP" "$*" "$N"
    hr 70
}

ok()    { printf '  %s%s%s %s\n' "$G$BOLD" "$S_OK" "$N" "$*"; }
warn()  { printf '  %s%s%s %s\n' "$Y$BOLD" "$S_WARN" "$N" "$*" >&2; }
err()   { printf '  %s%s%s %s\n' "$R$BOLD" "$S_ERR" "$N" "$*" >&2; }
info()  { printf '  %s%s%s %s\n' "$C" "$S_INFO" "$N" "$*"; }
step()  { printf '  %s%s%s %s\n' "$B$BOLD" "$S_STEP" "$N" "$*"; }
die()   { stop_spinner; err "$*"; exit 1; }

pad_to() {
    local s=$1 w=$2 n
    n=$(( w - ${#s} ))
    (( n < 0 )) && n=0
    printf '%s%*s' "$s" "$n" ''
}

kv() {
    local l=$1 val=$2 pad
    pad=$(( 22 - ${#l} ))
    (( pad < 1 )) && pad=1
    printf '  %s%s%s%*s%s\n' "$DIM" "$l" "$N" "$pad" '' "$val"
}

run_with_spinner() {
    local msg="$1"
    shift
    local log_file
    log_file=$(mktemp)
    register_tmp "$log_file"

    if [[ ! -t 1 || -n "${NO_COLOR:-}" || "${TERM:-}" == "dumb" ]]; then
        step "$msg"
        if "$@" >"$log_file" 2>&1; then
            ok "$msg"
            return 0
        else
            local rc=$?
            err "$msg failed (code $rc):"
            sed 's/^/    /' "$log_file" >&2 || true
            return "$rc"
        fi
    fi

    printf '\033[?25l'
    (
        local i=0 frames_count=${#SPIN_FRAMES[@]}
        while true; do
            printf '\r  %s%s%s %s...' "$C$BOLD" "${SPIN_FRAMES[$i]}" "$N" "$msg"
            i=$(( (i + 1) % frames_count ))
            sleep 0.08
        done
    ) &
    SPINNER_PID=$!

    local rc=0
    if "$@" >"$log_file" 2>&1; then
        stop_spinner
        ok "$msg"
        return 0
    else
        rc=$?
        stop_spinner
        err "$msg failed (code $rc)"
        if [[ -s "$log_file" ]]; then
            sed 's/^/    /' "$log_file" >&2 || true
        fi
        return "$rc"
    fi
}

confirm() {
    [[ "$ASSUME_YES" == "1" ]] && return 0
    local a=""
    if [[ -t 0 ]]; then
        read -rp "$(printf '  %s?%s %s [y/N]: ' "$Y$BOLD" "$N" "$1")" a || a=""
    fi
    [[ "$a" =~ ^([yYдД]|yes|да)$ ]]
}

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

if command -v sudo >/dev/null 2>&1 && [[ ${EUID:-$(id -u)} -ne 0 ]]; then SUDO="sudo"; else SUDO=""; fi
is_root() { [[ ${EUID:-$(id -u)} -eq 0 ]]; }

PKG_MGR=""
detect_pkg_mgr() {
    if   have apt-get; then PKG_MGR="apt"
    elif have dnf;     then PKG_MGR="dnf"
    elif have yum;     then PKG_MGR="yum"
    elif have apk;     then PKG_MGR="apk"
    elif have pacman;  then PKG_MGR="pacman"
    elif have zypper;  then PKG_MGR="zypper"
    else PKG_MGR=""; fi
}

pkg_for() {
    case "$1" in
        curl)    echo "curl" ;;
        openssl) echo "openssl" ;;
        timeout) echo "coreutils" ;;
        dig|nslookup|host)
            case "$PKG_MGR" in
                apt)     echo "dnsutils" ;;
                dnf|yum|zypper) echo "bind-utils" ;;
                apk)     echo "bind-tools" ;;
                pacman)  echo "bind" ;;
                *)       echo "dnsutils" ;;
            esac ;;
        ping)
            case "$PKG_MGR" in
                apt)     echo "iputils-ping" ;;
                dnf|yum) echo "iputils" ;;
                apk)     echo "iputils" ;;
                pacman)  echo "iputils" ;;
                zypper)  echo "iputils" ;;
                *)       echo "iputils-ping" ;;
            esac ;;
        xargs) echo "findutils" ;;
        *) echo "" ;;
    esac
}

install_pkgs() {
    local pkgs="$*" out rc=0
    case "$PKG_MGR" in
        apt)
            $SUDO apt-get update -qq >/dev/null 2>&1 || true
            out=$($SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $pkgs 2>&1) || rc=$?
            ;;
        dnf)    out=$($SUDO dnf install -y -q $pkgs 2>&1) || rc=$? ;;
        yum)    out=$($SUDO yum install -y -q $pkgs 2>&1) || rc=$? ;;
        apk)    out=$($SUDO apk add $pkgs 2>&1) || rc=$? ;;
        pacman) out=$($SUDO pacman -S --noconfirm --needed $pkgs 2>&1) || rc=$? ;;
        zypper) out=$($SUDO zypper --non-interactive install $pkgs 2>&1) || rc=$? ;;
        *) return 1 ;;
    esac
    if (( rc )); then
        warn "Could not install: $pkgs"
        [[ -n "$out" ]] && printf '%s\n' "$out" | sed 's/^/    /' >&2 || true
        return 1
    fi
    return 0
}

ensure_deps() {
    detect_pkg_mgr

    local required=(curl openssl ping timeout)
    local missing=() pkg pkgset="" i

    for i in "${required[@]}"; do have "$i" || missing+=("$i"); done
    if ! have dig && ! have nslookup && ! have host && ! have getent; then missing+=(dig); fi
    if ! have xargs; then missing+=(xargs); fi

    if ((${#missing[@]})); then
        warn "Missing tools: ${missing[*]}"
        [[ -z "$PKG_MGR" ]] && die "Cannot find a package manager. Install these tools: ${missing[*]}"
        if ! is_root && [[ -z "$SUDO" ]]; then
            die "Root access is necessary. Install these tools: ${missing[*]}"
        fi
        step "The tool installs: ${missing[*]} (with $PKG_MGR)"
        confirm "Install the missing packages?" || die "Installation cancelled."

        declare -A seen=()
        for i in "${missing[@]}"; do
            pkg=$(pkg_for "$i")
            if [[ -n "$pkg" && -z "${seen[$pkg]:-}" ]]; then
                seen[$pkg]=1
                pkgset="$pkgset $pkg"
            fi
        done
        [[ -n "$pkgset" ]] || die "Cannot map packages for: ${missing[*]}"
        run_with_spinner "Install packages:$pkgset" install_pkgs $pkgset || \
            die "Could not install dependencies. Install them manually:$pkgset"

        for i in "${missing[@]}"; do
            case "$i" in
                dig) have dig || have nslookup || have host || have getent || die "DNS resolver is still absent." ;;
                *)   have "$i" || die "Tool $i is still absent." ;;
            esac
        done
        ok "All dependencies are present."
    else
        ok "All dependencies are present."
    fi
}

# ---------------------------------------------------------------------------
# Network helpers
# ---------------------------------------------------------------------------
is_ipv4() {
    local IFS=. o
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    for o in $1; do (( 10#$o >= 0 && 10#$o <= 255 )) || return 1; done
    return 0
}

detect_ext_ip() {
    local ip url
    for url in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com https://ip.sb; do
        ip=$(curl -4 -fsS --max-time 6 "$url" 2>/dev/null | tr -d '[:space:]' || true)
        if is_ipv4 "$ip"; then printf '%s' "$ip"; return 0; fi
    done
    return 1
}

detect_local_cidr() {
    if have ip; then
        ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | head -n1
    elif have hostname; then
        local a
        a=$(hostname -I 2>/dev/null | tr ' ' '\n' \
            | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' | head -n1)
        [[ -n "$a" ]] && printf '%s/24\n' "$a"
    fi
}

ip_to_int() {
    local IFS=. a b c d
    read -r a b c d <<< "$1"
    a=$((10#$a)); b=$((10#$b)); c=$((10#$c)); d=$((10#$d))
    echo $(( (a << 24) + (b << 16) + (c << 8) + d ))
}

int_to_ip() {
    local n=$1
    echo "$(( (n >> 24) & 255 )).$(( (n >> 16) & 255 )).$(( (n >> 8) & 255 )).$(( n & 255 ))"
}

cidr_to_ips() {
    local cidr=$1 max=${2:-0} ip part bits count start i
    ip=${cidr%/*}; part=${cidr#*/}
    [[ "$part" =~ ^[0-9]+$ ]] || return 1
    (( part >= 0 && part <= 32 )) || return 1
    bits=$(( 32 - part ))
    count=$(( 1 << bits ))
    [[ $max -gt 0 && $count -gt $max ]] && count=$max
    start=$(ip_to_int "$ip")
    start=$(( start & (0xFFFFFFFF << bits) & 0xFFFFFFFF ))
    for ((i = 0; i < count; i++)); do int_to_ip $(( start + i )); done
}

same_prefix() {
    local a b bits mask
    a=$(ip_to_int "$1") || return 1
    b=$(ip_to_int "$2") || return 1
    bits="$3"
    [[ "$bits" =~ ^[0-9]+$ ]] || return 1
    (( bits < 1 || bits > 32 )) && return 1
    mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
    (( (a & mask) == (b & mask) ))
}

tier_of() {
    if same_prefix "$1" "$REF_IP" "$REF_PREFIX"; then echo 1
    elif same_prefix "$1" "$REF_IP" 16;  then echo 2
    else echo 3; fi
}

tier_label() {
    case "$1" in
        1) echo "same subnet" ;;
        2) echo "same /16" ;;
        *) echo "external" ;;
    esac
}

resolve_all() {
    local d="$1" out resolver
    if have dig; then
        out=$(dig +short +time=3 +tries=1 "$d" A 2>/dev/null)
    elif have nslookup; then
        out=$(nslookup "$d" 2>/dev/null)
        resolver=$(awk '/^[[:space:]]*Address:/{print $2; exit}' <<< "$out")
        out=$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' <<< "$out")
        [[ -n "$resolver" ]] && out=$(grep -vxF "$resolver" <<< "$out")
    elif have host; then
        out=$(host "$d" 2>/dev/null | awk '/has address/{print $NF}')
    elif have getent; then
        out=$(getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}')
    else
        out=""
    fi
    printf '%s\n' "$out" | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' | head -n "$MAX_RESOLVE"
}

# ---------------------------------------------------------------------------
# Worker: check one host
# ---------------------------------------------------------------------------
write_worker() {
    local worker=$1
    cat > "$worker" <<'WORKER_EOF'
#!/usr/bin/env bash
set -uo pipefail

target="$1"
ip="${target%%|*}"
forced=""
[[ "$target" == *"|"* ]] && forced="${target#*|}"

port="${PORT:-443}"
tmo="${TIMEOUT:-4}"
ref_bits="${REF_PREFIX:-24}"
strict="${STRICT:-1}"
allow_suspect="${ALLOW_SUSPECT:-0}"
max_sans="${MAX_SANS:-8}"
min_score="${MIN_SCORE:-40}"
allow_no_x25519="${ALLOW_NO_X25519:-0}"
pop_file="${POPULAR_FILE:-}"
jitter="${JITTER_MS:-0}"
transport="${TRANSPORT:-raw}"
xhttp_path="${XHTTP_PATH:-/}"

finish() { printf '.\n' >> "$DONE_FILE" 2>/dev/null || true; }
trap finish EXIT

have() { command -v "$1" >/dev/null 2>&1; }

CURL_H2=0
if [[ "$transport" != "raw" ]]; then
    curl -V 2>/dev/null | grep -q 'HTTP2' && CURL_H2=1
fi

if [[ "$jitter" =~ ^[0-9]+$ ]] && (( jitter > 0 )); then
    jms=$((RANDOM % jitter))
    printf -v jdelay '%d.%03d' $((jms / 1000)) $((jms % 1000))
    sleep "$jdelay" 2>/dev/null || true
fi

ip_to_int() {
    local IFS=. a b c d
    read -r a b c d <<< "$1"
    a=$((10#$a)); b=$((10#$b)); c=$((10#$c)); d=$((10#$d))
    echo $(( (a << 24) + (b << 16) + (c << 8) + d ))
}

same_prefix() {
    local a b bits mask
    a=$(ip_to_int "$1") || return 1
    b=$(ip_to_int "$2") || return 1
    bits="$3"
    [[ "$bits" =~ ^[0-9]+$ ]] || return 1
    (( bits < 1 || bits > 32 )) && return 1
    mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
    (( (a & mask) == (b & mask) ))
}

resolve_a() {
    local out resolver
    if have dig; then
        out=$(dig +short +time=2 +tries=1 "$1" A 2>/dev/null)
    elif have nslookup; then
        out=$(nslookup "$1" 2>/dev/null)
        resolver=$(awk '/^[[:space:]]*Address:/{print $2; exit}' <<< "$out")
        out=$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' <<< "$out")
        [[ -n "$resolver" ]] && out=$(grep -vxF "$resolver" <<< "$out")
    elif have host; then
        out=$(host "$1" 2>/dev/null | awk '/has address/{print $NF}')
    elif have getent; then
        out=$(getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}')
    else
        out=""
    fi
    printf '%s\n' "$out" | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' | sort -u
}

reverse_dns() {
    local out
    if have dig; then
        out=$(dig +short +time=2 +tries=1 -x "$1" 2>/dev/null | sed 's/\.$//')
    elif have host; then
        out=$(host "$1" 2>/dev/null | awk '/domain name pointer/{print $NF}' | sed 's/\.$//')
    elif have getent; then
        out=$(getent hosts "$1" 2>/dev/null | awk '{print $2}')
    else
        out=""
    fi
    printf '%s\n' "$out" | head -n1
}

dns_relation() {
    local name="$1" ips a rel=""
    ips=$(resolve_a "$name" || true)
    [[ -z "$ips" ]] && { echo none; return 0; }
    while IFS= read -r a; do
        [[ -z "$a" ]] && continue
        if [[ "$a" == "$ip" ]]; then echo exact; return 0; fi
        if same_prefix "$a" "$ip" "$ref_bits"; then rel="subnet"; fi
    done <<< "$ips"
    [[ -n "$rel" ]] && echo "$rel" || echo elsewhere
}

is_popular() {
    local d="$1"
    [[ -z "$pop_file" || ! -r "$pop_file" ]] && return 1
    d="${d#\*.}"
    while [[ "$d" == *.* ]]; do
        grep -qxF -- "$d" "$pop_file" && return 0
        d="${d#*.}"
    done
    return 1
}

bad_tld() {
    case "$1" in
        top|xyz|icu|cyou|cfd|sbs|monster|click|link|rest|loan|zip|mov|bond|lol|mom|work|live|vip|site|online|store|shop|tk|ml|ga|cf|gq|info|biz|support|download|party|stream|quest|one|ninja|pw|cc|club|date|faith|racing|review|science|webcam|win|bid|trade|cam|fit|fun|space|website|tech|press|host|cloud|digital|agency|group|guru|life|world|today|email|buzz|men|uno)
            return 0 ;;
        *) return 1 ;;
    esac
}

leaf_cert() {
    awk '/-----BEGIN CERTIFICATE-----/{f=1} f{print} /-----END CERTIFICATE-----/{if(f) exit}'
}

cert_names() {
    local cert="$1" limit="${2:-$max_sans}" san cn
    san=$(openssl x509 -noout -ext subjectAltName <<<"$cert" 2>/dev/null \
        | grep -oE 'DNS:[^,[:space:]]+' | sed 's/^DNS://')
    if [[ -z "$san" ]]; then
        san=$(openssl x509 -noout -text <<<"$cert" 2>/dev/null \
            | sed -n '/X509v3 Subject Alternative Name/,+1p' \
            | grep -oE 'DNS:[^,[:space:]]+' | sed 's/^DNS://')
    fi
    cn=$(openssl x509 -noout -subject -nameopt multiline <<<"$cert" 2>/dev/null \
        | sed -n 's/^[[:space:]]*commonName[[:space:]]*=[[:space:]]*//p' | head -n1)
    {
        [[ -n "$cn" ]] && printf '%s\n' "$cn"
        [[ -n "$san" ]] && printf '%s\n' "$san"
    } | grep -E '^[A-Za-z0-9*][A-Za-z0-9*._-]*\.[A-Za-z]{2,}$' \
      | awk '!seen[$0]++' | head -n "$limit"
}

# Parse one certificate text dump into cached fields. The caller runs
# `openssl x509 -noout -text` once per distinct PEM, so a host with several
# names does not pay for a full parse for each name.
parse_cert_text() {
    local text="$1" rec
    rec=$(awk '
        function trim(s){ sub(/^[ \t]+/,"",s); sub(/[ \t]+$/,"",s); return s }
        function okname(s){ return s ~ /^[A-Za-z0-9*][A-Za-z0-9*._-]*\.[A-Za-z][A-Za-z]+$/ }
        function attrname(s){ sub(/^[ \t]+/,"",s); sub(/[ \t]*=.*/,"",s); return s }
        function attrval(s){ sub(/^[ \t]*[^=]*=[ \t]*/,"",s); return trim(s) }
        {
            line=$0
            if (line ~ /^[ \t]*Signature Algorithm:/ && sig=="") {
                v=line; sub(/^[ \t]*Signature Algorithm:[ \t]*/,"",v); sig=trim(v); next
            }
            if (line ~ /^[ \t]*Not After :/) {
                v=line; sub(/^[ \t]*Not After :[ \t]*/,"",v); end=trim(v); next
            }
            if (line ~ /^[ \t]*Issuer:[ \t]*$/) { sec="issuer"; next }
            if (line ~ /^[ \t]*Subject:[ \t]*$/) { sec="subject"; next }
            if (line ~ /^[ \t]*X509v3 Basic Constraints/) { sec="ca"; next }

            if (sec=="issuer" || sec=="subject") {
                if (line ~ /^[ \t]+[A-Za-z][A-Za-z0-9]*[ \t]*=/) {
                    n=attrname(line); v=attrval(line)
                    if (sec=="issuer") {
                        issblk=issblk n "=" v ";"
                        if (n=="organizationName") iorg=v
                        if (n=="commonName") icn=v
                    } else {
                        subjblk=subjblk n "=" v ";"
                        if (n=="commonName") subcn=v
                    }
                } else { sec="" }
            } else if (sec=="ca") {
                if (line ~ /CA:TRUE/) ca=1
                sec=""
            }

            rest=line
            while (match(rest, /DNS:[^, \t]+/)) {
                d=substr(rest, RSTART+4, RLENGTH-4); rest=substr(rest, RSTART+RLENGTH)
                dns_count++
                if (okname(d) && !seen[d]++) { sa[++sn]=d }
            }
        }
        END {
            self=(issblk==subjblk)?1:0
            list=""; if (okname(subcn)) list=subcn
            for (i=1;i<=sn;i++) if (sa[i]!=subcn) list=list ";" sa[i]
            OFS=sprintf("%c",31)
            print sig, end, iorg, icn, subcn, self, ca+0, dns_count+0, list
        }
    ' <<<"$text")
    IFS=$'\037' read -r P_SIG P_END P_IORG P_ICN P_CN P_SELF P_CA P_SANCOUNT P_NAMES <<<"$rec"
}

cert_covers() {
    local name="$1" d suffix
    for d in ${ALL_NAMES[@]+"${ALL_NAMES[@]}"}; do
        [[ -z "$d" ]] && continue
        [[ "$d" == "$name" ]] && return 0
        if [[ "$d" == \*.* ]]; then
            suffix="${d#\*}"
            if [[ "$name" == *"$suffix" ]]; then
                if [[ "${name%$suffix}" != *.* ]]; then return 0; fi
            fi
        fi
    done
    return 1
}

handshake() {
    local sni="$1" out
    if [[ -n "$sni" ]]; then
        out=$(echo | timeout "$tmo" openssl s_client -connect "$ip:$port" \
            -tls1_3 -alpn "h2,http/1.1" -servername "$sni" 2>&1 | tr -d '\000')
    else
        out=$(echo | timeout "$tmo" openssl s_client -connect "$ip:$port" \
            -tls1_3 -alpn "h2,http/1.1" 2>&1 | tr -d '\000')
    fi
    printf '%s' "$out"
}

http_probe() {
    local name="$1"
    [[ "$name" == *"*"* ]] && return 0
    curl -sS -k --noproxy '*' -o /dev/null --max-time "$tmo" \
        --resolve "$name:$port:$ip" \
        -w '%{http_code} %{http_version}' \
        "https://$name:$port/" 2>/dev/null || true
}

# XHTTP stream-up needs a POST whose body stays open while the server starts
# the response. Chunked HTTP/1.1 or HTTP/2 DATA frames are both valid. A server
# that buffers the request gets time_starttransfer after the whole body; a
# server that closes before the body ends is not usable for stream-up.
xhttp_probe() {
    local name="$1" out rc code ver start total mode
    local modes=() delay=1.0
    [[ "$name" == *"*"* ]] && return 1
    (( CURL_H2 )) && modes+=(--http2)
    modes+=(--http1.1)
    for mode in "${modes[@]}"; do
        out=$(
            { printf '%01024d' 0; sleep "$delay"; printf 'y'; } | \
            curl -sS -k -N "$mode" -T - -X POST \
                -H 'Content-Type: application/octet-stream' \
                -H 'Expect:' \
                --noproxy '*' --max-time "$tmo" \
                --resolve "$name:$port:$ip" \
                -o /dev/null \
                -w '%{http_code} %{http_version} %{time_starttransfer} %{time_total}' \
                "https://$name:$port$xhttp_path" 2>/dev/null
        )
        rc=$?
        read -r code ver start total <<<"$out"
        # rc 0: the body completed. rc 28: the server kept the stream open
        # until the timeout. rc 23/55 means the server closed too early.
        if { (( rc == 0 || rc == 28 )); } \
            && [[ "$code" =~ ^2[0-9][0-9]$ ]] \
            && awk -v s="$start" -v t="$total" 'BEGIN{exit !(s+0 < t+0-0.25)}'; then
            XHTTP_CODE="$code"
            XHTTP_VER="$ver"
            return 0
        fi
    done
    return 1
}

# --- Ping once -------------------------------------------------------------
rtt=""
if have ping; then
    rtt=$(ping -c 1 -W 1 "$ip" 2>/dev/null | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | head -n1)
fi
[[ -z "$rtt" ]] && rtt=9999

ptr=$(reverse_dns "$ip" || true)

# --- First probe: no SNI. Then the certificate gives the real names. -------
if [[ -n "$forced" ]]; then
    base_out=$(handshake "$forced")
else
    base_out=$(handshake "")
fi
base_cert=$(leaf_cert <<<"$base_out")

names=()
if [[ -n "$forced" ]]; then
    names=("$forced")
elif [[ -n "$base_cert" ]]; then
    while IFS= read -r n; do
        [[ -n "$n" ]] && names+=("$n")
    done < <(cert_names "$base_cert")
fi

if (( ${#names[@]} == 0 )) && [[ -n "$ptr" ]]; then
    names=("$ptr")
fi

if (( ${#names[@]} == 0 )); then
    exit 0
fi

# --- Expand a wildcard name when DNS gives a real host name ----------------
extra=()
for n in "${names[@]}"; do
    [[ "$n" == \*.* ]] || continue
    wbase="${n#\*.}"
    for pfx in www mail api app cdn; do
        cand="$pfx.$wbase"
        rel=$(dns_relation "$cand")
        if [[ "$rel" == "exact" || "$rel" == "subnet" ]]; then
            extra+=("$cand")
        fi
    done
done
if [[ -n "$ptr" && "$ptr" == *.* ]]; then
    extra+=("$ptr")
fi
# --- Put concrete names before wildcard names ------------------------------
ordered=()
for n in "${names[@]}"; do
    [[ "$n" == \*.* ]] || ordered+=("$n")
done
if (( ${#extra[@]} )); then ordered+=("${extra[@]}"); fi
for n in "${names[@]}"; do
    [[ "$n" == \*.* ]] && ordered+=("$n")
done
names=("${ordered[@]}")

# --- Remove duplicates and limit the number of probes ----------------------
uniq_names=()
for n in "${names[@]}"; do
    dup=0
    for u in ${uniq_names[@]+"${uniq_names[@]}"}; do
        [[ "$u" == "$n" ]] && { dup=1; break; }
    done
    (( dup )) || uniq_names+=("$n")
done

if (( ${#uniq_names[@]} > max_sans )); then
    names=("${uniq_names[@]:0:max_sans}")
else
    names=("${uniq_names[@]}")
fi

best_score=-1
best_line=""
parsed_cert=""
cert_expired=0
ALL_NAMES=()

for name in "${names[@]}"; do
    [[ -z "$name" ]] && continue

    if [[ -n "$forced" && "$name" == "$forced" ]]; then
        out="$base_out"
    else
        out=$(handshake "$name")
    fi

    cert=$(leaf_cert <<<"$out")
    [[ -n "$cert" ]] || continue
    [[ "$out" == *'New, TLSv1.3'* ]] || continue
    [[ "$out" == *'ALPN protocol: h2'* ]] || continue

    x25519=0
    [[ "${out,,}" == *'server temp key:'*'x25519'* ]] && x25519=1
    if (( ! x25519 )) && [[ "$allow_no_x25519" != "1" ]]; then continue; fi

    # One openssl parse per distinct certificate. Every name that reuses the
    # same PEM is served from these cached fields.
    if [[ "$cert" != "$parsed_cert" ]]; then
        cert_text=$(openssl x509 -noout -text -nameopt multiline <<<"$cert" 2>/dev/null)
        parse_cert_text "$cert_text"
        parsed_cert="$cert"
        IFS=';' read -r -a ALL_NAMES <<<"$P_NAMES"
        cert_expired=0
        openssl x509 -noout -checkend 0 <<<"$cert" >/dev/null 2>&1 || cert_expired=1
        days=0
        if end_epoch=$(date -u -d "$P_END" +%s 2>/dev/null); then
            now_epoch=$(date -u +%s)
            (( end_epoch > now_epoch )) && days=$(( (end_epoch - now_epoch) / 86400 ))
        fi
    fi

    (( cert_expired )) && continue
    cert_covers "$name" || continue

    san_count=$P_SANCOUNT
    if [[ "$strict" == "1" && "$allow_suspect" != "1" ]] && (( san_count == 0 )); then
        continue
    fi

    verify=$(sed -n 's/^Verify return code:[[:space:]]*//p' <<<"$out" | tail -n1)
    [[ -z "$verify" ]] && verify="unknown"
    vcode="${verify%% *}"

    issuer_org="$P_IORG"
    issuer_cn="$P_ICN"
    [[ -z "$issuer_org" ]] && issuer_org="$issuer_cn"
    [[ -z "$issuer_cn" ]] && issuer_cn="$issuer_org"

    sig="$P_SIG"
    key=$(sed -n 's/.*Server Temp Key:[[:space:]]*\([A-Za-z0-9-]*\).*/\1/p' <<<"$out" | head -n1)

    selfsigned=$P_SELF
    ca=$P_CA

    wild=0
    [[ "$name" == \*.* ]] && wild=1
    pop=0
    is_popular "$name" && pop=1

    rel=$(dns_relation "$name")
    http=$(http_probe "$name")
    http_code=""
    http_ver=""
    if [[ -n "$http" ]]; then
        http_code="${http%% *}"
        http_ver="${http##* }"
        [[ "$http" == "$http_code" ]] && http_ver=""
    fi

    xhttp=0
    fcrdns=0
    if [[ -n "$ptr" ]]; then
        while IFS= read -r a; do
            [[ "$a" == "$ip" ]] && { fcrdns=1; break; }
        done < <(resolve_a "$ptr" || true)
    fi

    # --- Strict filter: remove every suspicious case -----------------------
    if [[ "$strict" == "1" && "$allow_suspect" != "1" ]]; then
        [[ "$rel" == "exact" || "$rel" == "subnet" ]] || continue
        [[ "$http_code" =~ ^[1-5][0-9][0-9]$ ]] || continue
        (( selfsigned || ca )) && continue
        if (( pop )) && [[ "$rel" != "exact" && "$rel" != "subnet" ]]; then continue; fi
    fi

    # --- Transport: raw is already covered by the TLS checks ---------------
    if [[ "$transport" != "raw" ]]; then
        xhttp_probe "$name" && xhttp=1
        if [[ "$transport" == "xhttp" && "$xhttp" != "1" ]]; then continue; fi
    fi

    # --- Score: higher is safer -------------------------------------------
    score=50
    case "$rel" in
        exact)     score=$((score + 30)) ;;
        subnet)    score=$((score + 18)) ;;
        elsewhere) score=$((score - 25)) ;;
        none)      score=$((score - 15)) ;;
    esac
    (( fcrdns )) && score=$((score + 8))
    if [[ "$http_code" =~ ^[1-5][0-9][0-9]$ ]]; then score=$((score + 8)); else score=$((score - 20)); fi
    if [[ "$vcode" == "0" ]]; then
        score=$((score + 6))
    else
        score=$((score - 10))
    fi
    case "$issuer_org $issuer_cn" in
        *"Let's Encrypt"*|*LetsEncrypt*|*ISRG*|*DigiCert*|*GlobalSign*|*Sectigo*|*GeoTrust*|*Entrust*|*Amazon*|*Google*|*ZeroSSL*|*Buypass*|*IdenTrust*|*USERTrust*|*GoDaddy*|*Thawte*|*Comodo*|*Actalis*|*QuoVadis*|*Certigna*|*SSL.com*)
            score=$((score + 5)) ;;
    esac
    (( wild )) && score=$((score - 10))
    if (( pop )) && [[ "$rel" != "exact" && "$rel" != "subnet" ]]; then
        score=$((score - 30))
    fi
    bad_tld "${name##*.}" && score=$((score - 10))
    (( days < 14 )) && score=$((score - 5))
    (( selfsigned )) && score=$((score - 40))
    (( ca )) && score=$((score - 20))
    (( xhttp )) && score=$((score + 5))
    (( score > 100 )) && score=100
    (( score < 0 )) && score=0
    (( score < min_score )) && continue

    flags=""
    (( wild )) && flags+="wildcard,"
    (( pop )) && flags+="popular,"
    (( selfsigned )) && flags+="selfsigned,"
    (( ca )) && flags+="ca,"
    [[ "$vcode" != "0" ]] && flags+="unverified,"
    [[ "$rel" == "elsewhere" || "$rel" == "none" ]] && flags+="dns-mismatch,"
    [[ ! "$http_code" =~ ^[1-5][0-9][0-9]$ ]] && flags+="no-http,"
    (( xhttp )) && flags+="xhttp,"
    flags="${flags%,}"

    sans=""
    for ((sans_i = 0; sans_i < ${#ALL_NAMES[@]} && sans_i < max_sans; sans_i++)); do
        [[ -n "${ALL_NAMES[$sans_i]}" ]] || continue
        [[ -n "$sans" ]] && sans+=";"
        sans+="${ALL_NAMES[$sans_i]}"
    done

    line=$(printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n' \
        "$ip" "$rtt" "$name" "$issuer_org" "$issuer_cn" "$key" "$sig" \
        "$http_code" "$http_ver" "$rel" "$ptr" "$score" "$days" "$vcode" "$flags" "$sans")

    if (( score > best_score )); then
        best_score=$score
        best_line=$line
    fi
done

if [[ -n "$best_line" ]]; then
    printf '%s\n' "$best_line" >> "$RESULT_FILE"
fi
exit 0
WORKER_EOF
    chmod +x "$worker"
}

# ---------------------------------------------------------------------------
# Scan a target list with progress
# ---------------------------------------------------------------------------
scan_targets() {
    local list_file=$1 label=$2 worker total done_n found_n si=0
    worker=$(mktemp)
    register_tmp "$worker"
    write_worker "$worker"

    total=$(wc -l < "$list_file" | tr -d ' ')
    [[ "$total" -eq 0 ]] && { warn "The target list is empty: $label"; return 0; }

    : > "$DONE_FILE"
    : > "$RESULT_FILE"
    export PORT TIMEOUT RESULT_FILE DONE_FILE REF_IP REF_PREFIX STRICT
    export ALLOW_SUSPECT POPULAR_FILE MAX_SANS MIN_SCORE ALLOW_NO_X25519 JITTER_MS TRANSPORT XHTTP_PATH

    info "Scan ${total} hosts: ${label} (threads: ${THREADS})..."

    if command -v setsid >/dev/null 2>&1; then
        setsid xargs -n1 -P "$THREADS" bash "$worker" < "$list_file" &
        SCAN_PID=$!
        SCAN_PGID=$(ps -o pgid= -p "$SCAN_PID" 2>/dev/null | tr -d ' ')
        if [[ -n "$SCAN_PGID" && "$SCAN_PGID" == "$SCAN_PID" ]]; then
            SCAN_GROUP=1
        else
            SCAN_GROUP=0
        fi
    else
        xargs -n1 -P "$THREADS" bash "$worker" < "$list_file" &
        SCAN_PID=$!
        SCAN_GROUP=0
    fi

    local xpid=$SCAN_PID

    while kill -0 "$xpid" 2>/dev/null; do
        done_n=$(wc -l < "$DONE_FILE" 2>/dev/null | tr -d ' ')
        found_n=$(wc -l < "$RESULT_FILE" 2>/dev/null | tr -d ' ')
        if [[ -t 1 ]]; then
            printf '\r  %s%s%s Checked %s/%s, found %s' \
                "$C$BOLD" "${SPIN_FRAMES[$si]}" "$N" "$done_n" "$total" "$found_n"
            si=$(( (si + 1) % ${#SPIN_FRAMES[@]} ))
        fi
        sleep 0.15
    done
    wait "$xpid" 2>/dev/null || true
    SCAN_PID=""
    SCAN_PGID=""
    SCAN_GROUP=0
    [[ -t 1 ]] && printf '\r\033[K'
}

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------
usage() {
    cat <<EOF
reality.sh $VERSION - find an SNI to mask VLESS REALITY.

Usage:
  ./reality.sh [options]

Target selection:
  --cidr IP/PREFIX   Scan this subnet. Default: the subnet of this VPS.
  --addr IP|CIDR|DOMAIN
                     Scan this target. An IP uses its /24.
  --in FILE          Read targets from FILE. One target for each line.
                     A domain line scans the resolved IP and uses the domain
                     as the SNI. Strict mode is off for file targets. Add
                     --strict to enable it.

Options:
  --port N           TCP port. Default: 443.
  --thread N         Parallel checks. Default: 16.
  --timeout N        TLS timeout in seconds. Default: 4.
  --top N            Show N rows. 0 shows all rows. Default: 0.
  --max-ping N       Maximum RTT in ms. Default: 500.
  --max-hosts N      Maximum number of addresses. Default: 4096.
  --out FILE         Write a CSV file.
  --min-score N      Minimum score. Default: 40.
  --jitter N         Add a random delay from 0 to N ms before each check.
  --transport MODE   Prefer raw TCP or XHTTP. auto, raw, or xhttp. Default: raw.
  --path PATH        XHTTP path for the stream-up probe. Default: /.
  --allow-suspect    Keep targets that fail the strict checks.
  --strict           Use only the same subnet. This is the default.
  --no-shuffle       Do not shuffle the target list.
  --no-expand        Accepted for compatibility. Expansion is off by default.
  --help             Show this help.

Environment:
  TOP_N, MAX_PING, PORT, THREADS, TIMEOUT, OUT_CSV, MAX_HOSTS, MIN_SCORE,
  JITTER_MS, TRANSPORT, XHTTP_PATH, ASSUME_YES, NO_COLOR

Checks:
  TCP connect, TLS 1.3, ALPN h2, X25519, certificate validity, certificate
  name match, DNS match to the host or subnet, and an HTTPS response.
  With --transport xhttp, also a stream-up POST with a streaming body.

In strict mode, the tool rejects a name when the certificate is self-signed,
the certificate is a CA certificate, the name does not point to the host or
subnet, or the host does not answer an HTTPS request.
EOF
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    local ADDR="" IN_FILE="" CIDR_OPT="" STRICT_EXPLICIT=0 MIN_SCORE_EXPLICIT=0
    while (($#)); do
        case "$1" in
            --help|-h) usage; exit 0 ;;
            --addr)       ADDR="${2:-}"; shift 2 ;;
            --cidr)       CIDR_OPT="${2:-}"; shift 2 ;;
            --in)         IN_FILE="${2:-}"; shift 2 ;;
            --port)       PORT="${2:-}"; shift 2 ;;
            --thread)     THREADS="${2:-}"; shift 2 ;;
            --timeout)    TIMEOUT="${2:-}"; shift 2 ;;
            --top)        TOP_N="${2:-}"; shift 2 ;;
            --max-ping)   MAX_PING="${2:-}"; shift 2 ;;
            --max-hosts)  MAX_HOSTS="${2:-}"; shift 2 ;;
            --out)        OUT_CSV="${2:-}"; shift 2 ;;
            --min-score)  MIN_SCORE="${2:-}"; MIN_SCORE_EXPLICIT=1; shift 2 ;;
            --jitter)     JITTER_MS="${2:-}"; shift 2 ;;
            --transport)  TRANSPORT="${2:-}"; shift 2 ;;
            --path)       XHTTP_PATH="${2:-}"; shift 2 ;;
            --allow-suspect) ALLOW_SUSPECT=1; shift ;;
            --strict)     STRICT=1; STRICT_EXPLICIT=1; shift ;;
            --no-shuffle) SHUFFLE=0; shift ;;
            --no-expand)  shift ;;
            --expand)     warn "Expansion is not available. Use --cidr."; shift ;;
            *) die "Unknown argument: $1. Use --help." ;;
        esac
    done

    local v
    for v in TOP_N PORT THREADS TIMEOUT MAX_PING MAX_HOSTS MAX_SANS MIN_SCORE JITTER_MS; do
        [[ "${!v}" =~ ^[0-9]+$ ]] || die "$v must be a number."
    done
    (( PORT >= 1 && PORT <= 65535 )) || die "PORT must be from 1 to 65535."
    (( THREADS >= 1 && THREADS <= 512 )) || die "THREADS must be from 1 to 512."
    (( TIMEOUT >= 1 && TIMEOUT <= 60 )) || die "TIMEOUT must be from 1 to 60."
    (( MAX_HOSTS >= 1 )) || die "MAX_HOSTS must be at least 1."
    (( MAX_SANS >= 1 )) || die "MAX_SANS must be at least 1."
    case "$TRANSPORT" in
        auto|raw|xhttp) ;;
        *) die "TRANSPORT must be auto, raw, or xhttp." ;;
    esac
    [[ "$XHTTP_PATH" == /* ]] || die "XHTTP_PATH must start with /."

    if [[ "$ALLOW_SUSPECT" == "1" && "$MIN_SCORE_EXPLICIT" == "0" ]]; then
        MIN_SCORE=0
    fi

    box_header "SNI SCANNER FOR VLESS REALITY" "${DIM}v$VERSION${N}"

    section "Dependency check"
    ensure_deps

    section "Target selection"
    local VPS_IP="" LOCAL_CIDR="" REF_IP="" REF_PREFIX=24
    if [[ -z "$CIDR_OPT" && -z "$ADDR" && -z "$IN_FILE" ]]; then
        VPS_IP=$(detect_ext_ip || true)
    fi

    if [[ -n "$CIDR_OPT" ]]; then
        [[ "$CIDR_OPT" == */* ]] || die "--cidr needs a value in the form IP/PREFIX."
        REF_IP="${CIDR_OPT%/*}"
        REF_PREFIX="${CIDR_OPT#*/}"
        is_ipv4 "$REF_IP" || die "Bad IPv4 address: $REF_IP"
        [[ "$REF_PREFIX" =~ ^[0-9]+$ ]] && (( REF_PREFIX >= 8 && REF_PREFIX <= 32 )) \
            || die "Bad prefix: $REF_PREFIX"
    elif [[ -n "$ADDR" ]]; then
        if is_ipv4 "$ADDR"; then
            REF_IP="$ADDR"; REF_PREFIX=24
        elif [[ "$ADDR" == */* ]]; then
            REF_IP="${ADDR%/*}"; REF_PREFIX="${ADDR#*/}"
            is_ipv4 "$REF_IP" || die "Bad IPv4 address: $REF_IP"
            [[ "$REF_PREFIX" =~ ^[0-9]+$ ]] && (( REF_PREFIX >= 8 && REF_PREFIX <= 32 )) \
                || die "Bad prefix: $REF_PREFIX"
        else
            local rip
            rip=$(resolve_all "$ADDR" | head -n1)
            [[ -n "$rip" ]] || die "Cannot resolve: $ADDR"
            REF_IP="$rip"; REF_PREFIX=24
        fi
    else
        LOCAL_CIDR=$(detect_local_cidr)
        if [[ -n "$VPS_IP" ]]; then
            REF_IP="$VPS_IP"
            if [[ -n "$LOCAL_CIDR" && "$LOCAL_CIDR" == */* ]]; then
                REF_PREFIX="${LOCAL_CIDR#*/}"
            else
                REF_PREFIX=24
            fi
        elif [[ -n "$LOCAL_CIDR" ]]; then
            REF_IP="${LOCAL_CIDR%/*}"
            REF_PREFIX="${LOCAL_CIDR#*/}"
        elif [[ -n "$IN_FILE" ]]; then
            REF_IP=""
            REF_PREFIX=24
        else
            die "Cannot find the IP address of this host. Use --cidr."
        fi
    fi

    local host_count=$(( 1 << (32 - REF_PREFIX) ))
    if (( host_count > MAX_HOSTS )); then
        if [[ -n "$CIDR_OPT" || ( -n "$ADDR" && "$ADDR" == */* ) ]]; then
            die "Subnet /$REF_PREFIX has $host_count addresses. Limit is $MAX_HOSTS. Use --max-hosts or a smaller prefix."
        fi
        warn "Subnet /$REF_PREFIX is too large ($host_count addresses). The tool uses /24."
        REF_PREFIX=24
    fi

    [[ -n "$IN_FILE" && "$STRICT_EXPLICIT" == "0" ]] && STRICT=0

    local WORK_DIR TARGET_LIST RESULT_FILE DONE_FILE RANK_FILE POPULAR_FILE
    WORK_DIR=$(mktemp -d)
    register_tmp "$WORK_DIR"
    TARGET_LIST="$WORK_DIR/targets.txt"
    RESULT_FILE="$WORK_DIR/result.tsv"
    DONE_FILE="$WORK_DIR/done.txt"
    RANK_FILE="$WORK_DIR/rank.tsv"
    POPULAR_FILE="$WORK_DIR/popular.txt"
    : > "$TARGET_LIST"
    : > "$RESULT_FILE"
    : > "$DONE_FILE"
    printf '%s\n' "${POPULAR_DOMAINS[@]}" > "$POPULAR_FILE"

    # --- Build the target list --------------------------------------------
    local line rip ip
    if [[ -n "$IN_FILE" ]]; then
        [[ -f "$IN_FILE" ]] || die "File not found: $IN_FILE"
        while IFS= read -r line; do
            line="${line%%#*}"
            line=$(printf '%s' "$line" | tr -d '\r[:space:]')
            [[ -z "$line" ]] && continue
            if is_ipv4 "$line"; then
                printf '%s\n' "$line" >> "$TARGET_LIST"
            elif [[ "$line" == */* ]]; then
                local cip="${line%/*}" cpfx="${line#*/}"
                if is_ipv4 "$cip" && [[ "$cpfx" =~ ^[0-9]+$ ]] && (( cpfx >= 0 && cpfx <= 32 )); then
                    cidr_to_ips "$line" "$MAX_HOSTS" >> "$TARGET_LIST"
                else
                    warn "Skipping a bad CIDR: $line"
                fi
            else
                while IFS= read -r rip; do
                    [[ -n "$rip" ]] && printf '%s|%s\n' "$rip" "$line" >> "$TARGET_LIST"
                done < <(resolve_all "$line")
            fi
        done < "$IN_FILE"
        [[ -s "$TARGET_LIST" ]] || die "The input file has no valid targets."
        if [[ -z "$CIDR_OPT" ]]; then
            REF_IP=$(awk -F'|' 'NR==1{print $1}' "$TARGET_LIST")
            REF_PREFIX=24
        fi
    else
        if [[ -n "$VPS_IP" && -z "$ADDR" && -z "$CIDR_OPT" ]]; then
            cidr_to_ips "${REF_IP}/${REF_PREFIX}" "$MAX_HOSTS" \
                | grep -vxF "$VPS_IP" >> "$TARGET_LIST" || true
        else
            cidr_to_ips "${REF_IP}/${REF_PREFIX}" "$MAX_HOSTS" >> "$TARGET_LIST"
        fi
    fi

    if [[ -s "$TARGET_LIST" ]]; then
        awk '!seen[$0]++' "$TARGET_LIST" > "$TARGET_LIST.uniq" && mv "$TARGET_LIST.uniq" "$TARGET_LIST"
    fi

    if [[ "$SHUFFLE" == "1" ]] && (( $(wc -l < "$TARGET_LIST") > 1 )); then
        if have shuf; then
            shuf "$TARGET_LIST" -o "$TARGET_LIST"
        else
            awk 'BEGIN{srand()} {print rand()"\t"$0}' "$TARGET_LIST" \
                | sort -n | cut -f2- > "$TARGET_LIST.tmp" && mv "$TARGET_LIST.tmp" "$TARGET_LIST"
        fi
    fi

    local total_hosts
    total_hosts=$(wc -l < "$TARGET_LIST" | tr -d ' ')

    echo
    kv "This host:"    "${VPS_IP:-unknown}"
    kv "Reference:"    "$REF_IP"
    kv "Subnet:"       "${REF_IP}/${REF_PREFIX}"
    kv "Targets:"      "$total_hosts"
    kv "Port:"         "$PORT"
    kv "Threads:"      "$THREADS"
    kv "Max RTT:"      "${MAX_PING} ms"
    kv "Transport:"    "$TRANSPORT"
    [[ "$TRANSPORT" != "raw" ]] && kv "XHTTP path:" "$XHTTP_PATH"
    kv "Strict mode:"  "$([[ "$STRICT" == "1" ]] && echo yes || echo no)"
    echo

    section "Scan"
    scan_targets "$TARGET_LIST" "subnet ${REF_IP}/${REF_PREFIX}"

    local found
    found=$(wc -l < "$RESULT_FILE" | tr -d ' ')
    ok "Candidates before ranking: $found"

    if [[ "$found" -eq 0 ]]; then
        warn "No target passed the checks."
        info "The subnet can have no real web server. Try a different --cidr."
        info "Use --allow-suspect to see targets that fail the strict checks."
        exit 0
    fi

    # --- Rank -------------------------------------------------------------
    section "Ranking"
    local rtt sni org icn key sig hcode hver rel ptr score days vcode flags sans tier tr
    local n_total n_done=0
    n_total=$found
    : > "$RANK_FILE"

    info "Check DNS and HTTP for the candidates..."
    while IFS=$'\037' read -r ip rtt sni org icn key sig hcode hver rel ptr score days vcode flags sans; do
        tier=$(tier_of "$ip")
        [[ "$STRICT" == "1" && "$tier" != "1" ]] && continue
        if [[ "$rtt" != "9999" ]] && awk -v r="$rtt" -v m="$MAX_PING" 'BEGIN{exit !(r>m)}'; then
            continue
        fi
        n_done=$((n_done + 1))
        printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n' \
            "$tier" "$score" "$rtt" "$ip" "$sni" "$rel" "$hcode" "$hver" \
            "$org" "$icn" "$key" "$sig" "$days" "$vcode" "$ptr" "$sans" "$flags" \
            >> "$RANK_FILE"
        if [[ -t 1 ]]; then
            printf '\r  %s%s%s Rank %s/%s' "$B$BOLD" "$S_STEP" "$N" "$n_done" "$n_total"
        fi
    done < "$RESULT_FILE"
    [[ -t 1 ]] && printf '\r\033[K'

    local kept
    kept=$(wc -l < "$RANK_FILE" | tr -d ' ')
    if (( kept == 0 )); then
        warn "No candidate passed the RTT filter (limit: ${MAX_PING} ms) or the subnet filter."
        exit 0
    fi
    ok "Candidates after filtering: $kept"

    local sort_cmd=(sort -t$'\037' -k1,1n -k2,2nr -k3,3n)

    # --- CSV --------------------------------------------------------------
    if [[ -n "$OUT_CSV" ]]; then
        {
            printf 'IP,SNI,SCORE,RTT_MS,TIER,DNS_MATCH,PTR,HTTP_CODE,HTTP_VERSION,ISSUER,ISSUER_CN,TLS,ALPN,KEY_EXCHANGE,SIG_ALG,CERT_DAYS,CERT_VERIFY,SANS,FLAGS,TRANSPORT,DEST\n'
            LC_ALL=C "${sort_cmd[@]}" "$RANK_FILE" | \
            while IFS=$'\037' read -r tier score rtt ip sni rel hcode hver org icn key sig days vcode ptr sans flags; do
                tr="raw"; [[ ",$flags," == *",xhttp,"* ]] && tr="raw+xhttp"
                printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,"%s","%s",1.3,h2,%s,%s,%s,%s,"%s","%s",%s,%s:%s\n' \
                    "$ip" "$sni" "$score" "$rtt" "$(tier_label "$tier")" "$rel" \
                    "$ptr" "$hcode" "$hver" "$org" "$icn" "$key" "$sig" "$days" \
                    "$vcode" "$sans" "$flags" "$tr" "$ip" "$PORT"
            done
        } > "$OUT_CSV"
        ok "CSV file saved: $OUT_CSV"
    fi

    # --- Table ------------------------------------------------------------
    echo
    section "Best SNI candidates"
    info "Order: same subnet first, then score, then RTT. DNS=exact is the best sign."
    echo

    printf '  %s %s %s %s %s %s %s %s %s\n' \
        "$(pad_to '#' 3)" \
        "$(pad_to 'IP' 15)" \
        "$(pad_to 'SNI' 30)" \
        "$(pad_to 'SCORE' 5)" \
        "$(pad_to 'RTT' 6)" \
        "$(pad_to 'DNS' 9)" \
        "$(pad_to 'HTTP' 7)" \
        "$(pad_to 'TRANSPORT' 10)" \
        'ISSUER'
    hr 70

    local rank=0 sc_col sc_str rtt_s http_s issuer_s tr_s
    while IFS=$'\037' read -r tier score rtt ip sni rel hcode hver org icn key sig days vcode ptr sans flags; do
        rank=$((rank + 1))
        [[ "$TOP_N" -gt 0 && "$rank" -gt "$TOP_N" ]] && break

        if   (( score >= 85 )); then sc_col="$G$BOLD"
        elif (( score >= 65 )); then sc_col="$Y"
        else sc_col="$R"; fi

        rtt_s="$rtt"; [[ "$rtt" == "9999" ]] && rtt_s="--"
        http_s="${hcode:-000}"; [[ -n "$hver" ]] && http_s="$http_s $hver"
        tr_s="raw"; [[ ",$flags," == *",xhttp,"* ]] && tr_s="raw+xhttp"
        issuer_s="${org:-?}"; [[ -n "$icn" && "$icn" != "$org" ]] && issuer_s="$issuer_s / $icn"

        printf '  %s %s %s %s %s %s %s %s %s\n' \
            "$(pad_to "$rank" 3)" \
            "$(pad_to "$ip" 15)" \
            "${BOLD}$(pad_to "$sni" 30)${N}" \
            "${sc_col}$(pad_to "$score" 5)${N}" \
            "$(pad_to "$rtt_s" 6)" \
            "$(pad_to "$rel" 9)" \
            "$(pad_to "$http_s" 7)" \
            "$(pad_to "$tr_s" 10)" \
            "$(pad_to "$issuer_s" 20)"
    done < <(LC_ALL=C "${sort_cmd[@]}" "$RANK_FILE")

    echo
    hr 70

    # --- Top 3 REALITY targets -------------------------------------------
    box_header "TOP 3 REALITY TARGETS" "$(badge green 'TLS 1.3') $(badge cyan 'h2') $(badge yellow 'X25519')"
    local r=0 rr tr_s
    while IFS=$'\037' read -r tier score rtt ip sni rel hcode hver org icn key sig days vcode ptr sans flags; do
        r=$((r + 1))
        (( r > 3 )) && break
        rr="${rtt} ms"; [[ "$rtt" == "9999" ]] && rr="unknown"
        tr_s="raw"; [[ ",$flags," == *",xhttp,"* ]] && tr_s="raw+xhttp"
        printf '\n  %s%s%s  %s%s%s\n' "$BOLD$G" "#$r" "$N" "$BOLD" "$sni" "$N"
        printf '    %s%-14s%s %s\n' "$DIM" "dest:" "$N" "${ip}:${PORT}"
        printf '    %s%-14s%s ["%s"]\n' "$DIM" "serverNames:" "$N" "$sni"
        printf '    %s%-14s%s %s\n' "$DIM" "serverName:" "$N" "$sni"
        printf '    %s%-14s%s %s\n' "$DIM" "transport:" "$N" "$tr_s"
        printf '    %s%-14s%s %s (RTT %s, DNS %s, HTTP %s)\n' \
            "$DIM" "score:" "$N" "$score" "$rr" "$rel" "${hcode:-000}"
    done < <(LC_ALL=C "${sort_cmd[@]}" "$RANK_FILE" | head -n3)

    echo
    info "Client side: set fingerprint to chrome. Server side: set dest and serverNames."
    info "Use only a target from the same subnet. A remote target can look suspicious."
    echo
}

main "$@"
