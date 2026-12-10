package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ipRange is an inclusive range of IPv4 addresses stored as 32-bit integers.
type ipRange struct {
	start uint32
	end   uint32
}

func (r ipRange) count() uint64 {
	if r.end < r.start {
		return 0
	}
	return uint64(r.end-r.start) + 1
}

// buildPlan turns --target (or the detected external address) into a set of
// inclusive IPv4 ranges. The ranges are streamed later, so a large CIDR does
// not allocate one slice entry per address.
func buildPlan(ctx context.Context, opt Options) ([]ipRange, uint64, error) {
	if opt.Target == "" {
		external, err := detectExternalIP(ctx, opt.Timeout)
		if err != nil {
			return nil, 0, err
		}
		base := external.To4()
		if base == nil {
			return nil, 0, errors.New("the detected external address is not IPv4")
		}

		ranges := make([]ipRange, 0, 1+2*opt.Expand)
		for i := -opt.Expand; i <= opt.Expand; i++ {
			third := int(base[2]) + i
			if third < 0 || third > 255 {
				continue
			}
			network := net.IPv4(base[0], base[1], byte(third), 0).To4()
			ranges = append(ranges, cidrRange(network, 24))
		}
		return ranges, rangesTotal(ranges), nil
	}

	if strings.Contains(opt.Target, "/") {
		_, ipnet, err := net.ParseCIDR(opt.Target)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid CIDR %q: %w", opt.Target, err)
		}
		prefix, bits := ipnet.Mask.Size()
		if ipnet.IP.To4() == nil || bits != 32 {
			return nil, 0, fmt.Errorf("%q is not an IPv4 CIDR", opt.Target)
		}
		r := cidrRange(ipnet.IP, prefix)
		return []ipRange{r}, r.count(), nil
	}

	ip := net.ParseIP(strings.TrimSpace(opt.Target))
	if ip == nil || ip.To4() == nil {
		return nil, 0, fmt.Errorf("%q is not an IPv4 address or CIDR", opt.Target)
	}
	n := ipToUint32(ip)
	r := ipRange{start: n, end: n}
	return []ipRange{r}, 1, nil
}

func cidrRange(network net.IP, prefix int) ipRange {
	start := uint64(ipToUint32(network))
	var size uint64 = 1
	if prefix < 32 {
		size = uint64(1) << (32 - prefix)
	}
	end := start + size - 1

	// For prefixes shorter than /31 the network and broadcast addresses are
	// not usable hosts.
	if prefix < 31 {
		start++
		end--
	}
	return ipRange{start: uint32(start), end: uint32(end)}
}

func ipToUint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return uint32(ip4[0])<<24 |
		uint32(ip4[1])<<16 |
		uint32(ip4[2])<<8 |
		uint32(ip4[3])
}

func uint32ToIP(n uint32) net.IP {
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).To4()
}

func rangesTotal(ranges []ipRange) uint64 {
	var total uint64
	for _, r := range ranges {
		total += r.count()
	}
	return total
}

func detectExternalIP(ctx context.Context, timeout time.Duration) (net.IP, error) {
	urls := []string{"https://api.ipify.org", "https://ifconfig.me/ip"}
	client := &http.Client{Timeout: timeout}

	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "reality-scanner/2")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}

		ip := net.ParseIP(strings.TrimSpace(string(body)))
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
		lastErr = fmt.Errorf("%s did not return an IPv4 address", u)
	}

	if lastErr == nil {
		lastErr = errors.New("no external IP service is available")
	}
	return nil, fmt.Errorf("cannot detect the external IPv4 address: %w", lastErr)
}

// runScan starts the worker pool and streams addresses into it. It returns the
// candidates collected so far if the context is canceled by SIGINT.
func runScan(ctx context.Context, opt Options, ranges []ipRange, total uint64, ui *UI) []Result {
	jobs := make(chan net.IP)
	var mu sync.Mutex
	results := make([]Result, 0)
	var processed int64
	var found int64

	var wg sync.WaitGroup
	wg.Add(opt.Threads)
	for i := 0; i < opt.Threads; i++ {
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				candidates := scanIP(ctx, ip, opt)
				if len(candidates) != 0 {
					mu.Lock()
					results = append(results, candidates...)
					mu.Unlock()
					atomic.AddInt64(&found, int64(len(candidates)))
				}
				atomic.AddInt64(&processed, 1)
			}
		}()
	}

	go produceIPs(ctx, ranges, jobs)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	spinner := ui.NewSpinner(func() string {
		return fmt.Sprintf("Checked %d/%d, found %d",
			atomic.LoadInt64(&processed), total, atomic.LoadInt64(&found))
	})
	spinner.Start()

	if ui.tty {
		<-done
	} else {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		last := int64(-1)
	progressLoop:
		for {
			select {
			case <-done:
				break progressLoop
			case <-ticker.C:
				n := atomic.LoadInt64(&processed)
				if n != last {
					ui.Info("Checked %d/%d, found %d", n, total, atomic.LoadInt64(&found))
					last = n
				}
			}
		}
	}

	spinner.Stop()
	ui.OK("Checked %d/%d, found %d candidates",
		atomic.LoadInt64(&processed), total, atomic.LoadInt64(&found))

	mu.Lock()
	out := make([]Result, len(results))
	copy(out, results)
	mu.Unlock()
	return out
}

func produceIPs(ctx context.Context, ranges []ipRange, jobs chan<- net.IP) {
	defer close(jobs)
	for _, r := range ranges {
		if r.end < r.start {
			continue
		}
		for n := r.start; ; n++ {
			select {
			case <-ctx.Done():
				return
			case jobs <- uint32ToIP(n):
			}
			if n == r.end {
				break
			}
		}
	}
}

// scanIP runs the six-stage pipeline for one address. It can return several
// candidates because one certificate can contain several names.
func scanIP(ctx context.Context, ip net.IP, opt Options) []Result {
	if ctx.Err() != nil {
		return nil
	}

	state, err := tlsHandshake(ctx, ip, opt.Port, "", true, opt.Timeout)
	if err != nil {
		return nil
	}
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h2" || len(state.PeerCertificates) == 0 {
		return nil
	}

	leaf := state.PeerCertificates[0]
	names := extractDomains(leaf)
	if len(names) == 0 {
		return nil
	}
	baseIssuer := issuerName(leaf)

	out := make([]Result, 0, len(names))
	for _, domain := range names {
		if ctx.Err() != nil {
			break
		}

		r := Result{
			IP:     ip.String(),
			Domain: domain,
			Issuer: baseIssuer,
		}

		// Stage 3: DNS anti-REALITY, subnet-proxy, and IPv6 checks.
		relation, hasIPv6 := dnsRecords(ctx, domain, ip, opt.Timeout)
		if ctx.Err() != nil {
			break
		}
		r.DNSMatch = relation
		r.HasIPv6 = hasIPv6

		if relation == DNSMismatch {
			r.Category = CategoryForeignReality
			r.Score = 0
			out = append(out, r)
			continue
		}
		if relation == DNSSubnet {
			r.Category = CategorySubnetProxy
			r.Score = computeScore(r)
			out = append(out, r)
			continue
		}

		// Stage 4: uTLS Chrome handshake, HRR detection, certificate check.
		hrr, handshakeState, handshakeErr, rttMs := utlsChromeHandshake(ctx, ip, opt.Port, domain, opt.Timeout)
		if ctx.Err() != nil {
			break
		}
		r.HRRDetected = hrr
		r.RTTMs = rttMs

		if hrr {
			r.Category = CategoryHRRUnsupported
			r.Score = 0
			out = append(out, r)
			continue
		}
		if handshakeErr != nil {
			r.Category = CategoryErrorPage
			r.Score = computeScore(r)
			out = append(out, r)
			continue
		}
		if handshakeState.Version != tls.VersionTLS13 || handshakeState.NegotiatedProtocol != "h2" {
			r.Category = CategoryErrorPage
			r.Score = computeScore(r)
			out = append(out, r)
			continue
		}

		r.RealityCompat = true
		if len(handshakeState.PeerCertificates) > 0 {
			r.Issuer = issuerName(handshakeState.PeerCertificates[0])
		}
		if err := verifyCertificate(handshakeState.PeerCertificates, domain); err != nil {
			r.Category = CategorySelfSigned
			r.Score = computeScore(r)
			out = append(out, r)
			continue
		}
		r.CertValid = true

		// Stage 5: strict HTTP/2 analysis and production signals.
		info := analyzeHTTP2(ctx, ip, domain, opt)
		if ctx.Err() != nil {
			break
		}
		r.HTTPStatus = info.Status
		r.BodyBytes = info.BodyBytes
		r.Title = info.Title
		r.RedirectLocation = info.Location
		r.SignalL = info.SignalL
		r.SignalR = info.SignalR
		r.SignalC = info.SignalC
		r.SignalK = info.SignalK
		r.Signals = buildSignals(r.SignalL, r.SignalR, r.SignalC, r.SignalK)
		r.Stub = info.Stub
		r.StaticRefs = info.StaticRefs
		r.Category = classify(r)
		r.Score = computeScore(r)
		out = append(out, r)
	}
	return out
}

// tlsHandshake opens one TCP connection and performs a TLS 1.3 handshake.
// X25519 is the only offered key-exchange group, so a successful handshake
// proves the X25519 requirement for Stage 2.
func tlsHandshake(ctx context.Context, ip net.IP, port int, serverName string, insecure bool, timeout time.Duration) (tls.ConnectionState, error) {
	var state tls.ConnectionState

	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(hctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return state, err
	}
	defer raw.Close()

	conn := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		InsecureSkipVerify: insecure,
		NextProtos:         []string{"h2", "http/1.1"},
		CurvePreferences:   []tls.CurveID{tls.X25519},
	})
	if err := conn.HandshakeContext(hctx); err != nil {
		return state, err
	}

	state = conn.ConnectionState()
	return state, nil
}

// dnsRecords returns the A/AAAA relation and the IPv6 flag for one domain.
func dnsRecords(ctx context.Context, domain string, ip net.IP, timeout time.Duration) (string, bool) {
	target := ip.To4()
	if target == nil {
		return DNSMismatch, false
	}

	aCtx, aCancel := context.WithTimeout(ctx, timeout)
	aRecords, _ := net.DefaultResolver.LookupIP(aCtx, "ip4", domain)
	aCancel()

	aaaaCtx, aaaaCancel := context.WithTimeout(ctx, timeout)
	aaaaRecords, _ := net.DefaultResolver.LookupIP(aaaaCtx, "ip6", domain)
	aaaaCancel()

	hasIPv6 := len(aaaaRecords) > 0
	if len(aRecords) == 0 {
		return DNSMismatch, hasIPv6
	}

	subnet := false
	for _, candidate := range aRecords {
		ip4 := candidate.To4()
		if ip4 == nil {
			continue
		}
		if ip4.Equal(target) {
			return DNSExact, hasIPv6
		}
		if ip4[0] == target[0] && ip4[1] == target[1] && ip4[2] == target[2] {
			subnet = true
		}
	}
	if subnet {
		return DNSSubnet, hasIPv6
	}
	return DNSMismatch, hasIPv6
}

// extractDomains returns the names from the certificate SAN and CommonName.
// A non-wildcard name wins over a wildcard name. If the certificate contains
// only wildcards, the leading "*." is removed and the root domain is used.
func extractDomains(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}

	var plain []string
	var wildcard []string

	add := func(dst *[]string, name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			return
		}
		if net.ParseIP(name) != nil {
			return
		}
		*dst = append(*dst, name)
	}

	for _, name := range cert.DNSNames {
		if strings.HasPrefix(name, "*.") {
			add(&wildcard, strings.TrimPrefix(name, "*."))
		} else {
			add(&plain, name)
		}
	}
	if cn := cert.Subject.CommonName; cn != "" {
		if strings.HasPrefix(cn, "*.") {
			add(&wildcard, strings.TrimPrefix(cn, "*."))
		} else {
			add(&plain, cn)
		}
	}

	names := plain
	if len(names) == 0 {
		names = wildcard
	}

	seen := make(map[string]bool, len(names))
	out := make([]string, 0, len(names))
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func issuerName(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, org := range cert.Issuer.Organization {
		if org = strings.TrimSpace(org); org != "" {
			return org
		}
	}
	return strings.TrimSpace(cert.Issuer.CommonName)
}

// deduplicate groups variants by (IP, root domain). It keeps the best score,
// then the lowest RTT, then the non-www name. --all disables deduplication.
func deduplicate(results []Result, all bool) []Result {
	if all || len(results) < 2 {
		return results
	}

	index := make(map[string]int, len(results))
	out := make([]Result, 0, len(results))
	for _, r := range results {
		key := r.IP + "|" + rootDomain(r.Domain)
		if at, ok := index[key]; ok {
			if betterVariant(r, out[at]) {
				out[at] = r
			}
			continue
		}
		index[key] = len(out)
		out = append(out, r)
	}
	return out
}

func rootDomain(domain string) string {
	return strings.TrimPrefix(strings.ToLower(domain), "www.")
}

func betterVariant(a, b Result) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if a.RTTMs != b.RTTMs {
		return a.RTTMs < b.RTTMs
	}
	aWWW := strings.HasPrefix(strings.ToLower(a.Domain), "www.")
	bWWW := strings.HasPrefix(strings.ToLower(b.Domain), "www.")
	if aWWW != bWWW {
		return !aWWW
	}
	return a.Domain < b.Domain
}
