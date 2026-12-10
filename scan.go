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
	"os"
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
		req.Header.Set("User-Agent", "reality-scanner/1.0")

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
func runScan(ctx context.Context, opt Options, ranges []ipRange, total uint64) []Result {
	jobs := make(chan net.IP)
	var mu sync.Mutex
	results := make([]Result, 0)
	var processed int64

	var wg sync.WaitGroup
	wg.Add(opt.Threads)
	for i := 0; i < opt.Threads; i++ {
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				found := scanIP(ctx, ip, opt)
				if len(found) != 0 {
					mu.Lock()
					results = append(results, found...)
					mu.Unlock()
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

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	last := int64(-1)
	for {
		select {
		case <-done:
			fmt.Fprintf(os.Stderr, "\rProcessed %d/%d\n", atomic.LoadInt64(&processed), total)
			mu.Lock()
			out := make([]Result, len(results))
			copy(out, results)
			mu.Unlock()
			return out
		case <-ticker.C:
			n := atomic.LoadInt64(&processed)
			if n != last {
				fmt.Fprintf(os.Stderr, "\rProcessed %d/%d", n, total)
				last = n
			}
		}
	}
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

// scanIP runs the five-stage pipeline for one address. It can return several
// candidates because one certificate can contain several names.
func scanIP(ctx context.Context, ip net.IP, opt Options) []Result {
	if ctx.Err() != nil {
		return nil
	}

	state, err := tlsHandshake(ctx, ip, opt.Port, "", true, opt.Timeout)
	if err != nil {
		return nil
	}
	if state.Version != tls.VersionTLS13 {
		return nil
	}
	if state.NegotiatedProtocol != "h2" {
		return nil
	}
	if len(state.PeerCertificates) == 0 {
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
			TLS13:  true,
			ALPNH2: true,
			X25519: true,
		}

		// Stage 3: DNS anti-REALITY filter.
		r.DNSMatch = dnsRelation(ctx, domain, ip, opt.Timeout)
		if r.DNSMatch == DNSMismatch {
			r.Category = CategoryForeignReality
			r.Score = 0
			out = append(out, r)
			continue
		}

		// Stage 4: certificate-chain validation and RTT measurement.
		start := time.Now()
		validState, validErr := tlsHandshake(ctx, ip, opt.Port, domain, false, opt.Timeout)
		r.RTTMs = time.Since(start).Milliseconds()
		if ctx.Err() != nil {
			break
		}
		if validErr != nil {
			r.Category = CategorySelfSigned
			if insecureState, insecureErr := tlsHandshake(ctx, ip, opt.Port, domain, true, opt.Timeout); insecureErr == nil &&
				len(insecureState.PeerCertificates) > 0 {
				r.Issuer = issuerName(insecureState.PeerCertificates[0])
			}
			r.Score = computeScore(r)
			out = append(out, r)
			continue
		}
		if len(validState.PeerCertificates) > 0 {
			r.Issuer = issuerName(validState.PeerCertificates[0])
		}

		// Stage 5: HTTP/2 analysis and stub detection.
		info := analyzeHTTP(ctx, ip, domain, opt)
		if ctx.Err() != nil {
			break
		}
		r.HTTPStatus = info.Status
		r.BodyBytes = info.BodyBytes
		r.Title = info.Title
		r.RedirectLocation = info.Location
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
// proves the X25519 requirement.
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

// dnsRelation compares the A records of a domain with the scanned address.
func dnsRelation(ctx context.Context, domain string, ip net.IP, timeout time.Duration) string {
	target := ip.To4()
	if target == nil {
		return DNSMismatch
	}

	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(rctx, "ip4", domain)
	if err != nil || len(ips) == 0 {
		return DNSMismatch
	}

	subnet := false
	for _, candidate := range ips {
		ip4 := candidate.To4()
		if ip4 == nil {
			continue
		}
		if ip4.Equal(target) {
			return DNSExact
		}
		if ip4[0] == target[0] && ip4[1] == target[1] && ip4[2] == target[2] {
			subnet = true
		}
	}
	if subnet {
		return DNSSubnet
	}
	return DNSMismatch
}
