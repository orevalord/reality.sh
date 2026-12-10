package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/http2"
)

type httpInfo struct {
	Status     int
	BodyBytes  int
	Title      string
	Location   string
	Stub       bool
	StaticRefs int
	SignalL    bool
	SignalR    bool
	SignalC    bool
	SignalK    bool
}

const chromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

var (
	titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	hrefPattern  = regexp.MustCompile(`(?is)<a\s+[^>]*href\s*=\s*["']([^"']+)["']`)
)

// analyzeHTTP2 performs the strict HTTP/2 request and the production-signal
// checks. The URL host is the domain, but every dial goes to the scanned IP.
func analyzeHTTP2(ctx context.Context, ip net.IP, domain string, opt Options) httpInfo {
	var info httpInfo

	dialAddr := net.JoinHostPort(ip.String(), strconv.Itoa(opt.Port))
	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       domain,
		NextProtos:       []string{"h2"},
		CurvePreferences: []tls.CurveID{tls.X25519},
	}

	transport := &http2.Transport{
		TLSClientConfig: tlsConfig,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: opt.Timeout}
			raw, err := dialer.DialContext(ctx, "tcp", dialAddr)
			if err != nil {
				return nil, err
			}

			useConfig := tlsConfig.Clone()
			if cfg != nil {
				useConfig = cfg.Clone()
				useConfig.ServerName = domain
				useConfig.MinVersion = tls.VersionTLS13
				useConfig.NextProtos = []string{"h2"}
				useConfig.CurvePreferences = []tls.CurveID{tls.X25519}
			}

			tlsConn := tls.Client(raw, useConfig)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return tlsConn, nil
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   opt.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	mainURL := "https://" + hostWithPort(domain, opt.Port) + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mainURL, nil)
	if err != nil {
		return info
	}
	setChromeHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return info
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	info.Status = resp.StatusCode
	info.BodyBytes = len(body)
	info.Location = resp.Header.Get("Location")
	info.Title = extractTitle(body)
	info.StaticRefs = countStaticRefs(body)
	info.Stub = hasStubSignature(body, info.Title, info.BodyBytes)
	info.SignalL = countInternalLinks(body, domain) >= 5
	info.SignalC = hasProductionMarker(body)
	info.SignalK = len(resp.Header.Values("Set-Cookie")) > 0 ||
		strings.TrimSpace(resp.Header.Get("X-Powered-By")) != ""

	if ctx.Err() != nil {
		return info
	}

	robotsURL := "https://" + hostWithPort(domain, opt.Port) + "/robots.txt"
	robotsReq, err := http.NewRequestWithContext(ctx, http.MethodGet, robotsURL, nil)
	if err != nil {
		return info
	}
	setChromeHeaders(robotsReq)

	robotsResp, err := client.Do(robotsReq)
	if err != nil {
		return info
	}
	robotsBody, _ := io.ReadAll(io.LimitReader(robotsResp.Body, 65536))
	robotsResp.Body.Close()

	contentType := strings.ToLower(robotsResp.Header.Get("Content-Type"))
	if robotsResp.StatusCode == http.StatusOK &&
		len(robotsBody) > 0 &&
		strings.Contains(contentType, "text/plain") &&
		!strings.Contains(contentType, "html") {
		info.SignalR = true
	}

	return info
}

func hostWithPort(domain string, port int) string {
	if port == 443 {
		return domain
	}
	return net.JoinHostPort(domain, strconv.Itoa(port))
}

func setChromeHeaders(req *http.Request) {
	req.Header.Set("User-Agent", chromeUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
}

func extractTitle(body []byte) string {
	match := titlePattern.FindSubmatch(body)
	if len(match) < 2 {
		return ""
	}
	title := html.UnescapeString(string(match[1]))
	title = strings.Join(strings.Fields(title), " ")
	title = strings.ToValidUTF8(title, "\uFFFD")
	if utf8.RuneCountInString(title) > 200 {
		title = string([]rune(title)[:200])
	}
	return title
}

func countStaticRefs(body []byte) int {
	text := strings.ToLower(string(body))
	return strings.Count(text, "<script") +
		strings.Count(text, "<link") +
		strings.Count(text, "<img")
}

// countInternalLinks counts unique internal <a href> targets. Root "/" and
// fragment-only links do not count.
func countInternalLinks(body []byte, domain string) int {
	matches := hrefPattern.FindAllSubmatch(body, -1)
	seen := make(map[string]bool)

	for _, match := range matches {
		if len(match) < 2 {
			continue
		}
		href := strings.TrimSpace(html.UnescapeString(string(match[1])))
		if href == "" || strings.HasPrefix(href, "#") {
			continue
		}

		lower := strings.ToLower(href)
		if strings.HasPrefix(lower, "mailto:") ||
			strings.HasPrefix(lower, "tel:") ||
			strings.HasPrefix(lower, "javascript:") {
			continue
		}

		path := ""
		switch {
		case strings.HasPrefix(href, "//"):
			u, err := url.Parse("https:" + href)
			if err != nil || !sameHost(u.Hostname(), domain) {
				continue
			}
			path = u.EscapedPath()
		case strings.HasPrefix(href, "/"):
			path = href
		default:
			if u, err := url.Parse(href); err == nil && u.Scheme != "" {
				if (u.Scheme != "http" && u.Scheme != "https") || !sameHost(u.Hostname(), domain) {
					continue
				}
				path = u.EscapedPath()
			} else {
				path = href
			}
		}

		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		if path == "" || path == "/" {
			continue
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		seen[path] = true
	}

	return len(seen)
}

func sameHost(host, domain string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	return host == domain
}

var productionMarkers = []string{
	"mc.yandex.ru",
	"googletagmanager.com",
	"google-analytics.com",
	"/bitrix/",
	"wp-content",
	"tilda",
	"og:title",
	`name="description"`,
	"<form",
}

func hasProductionMarker(body []byte) bool {
	text := strings.ToLower(string(body))
	for _, marker := range productionMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func buildSignals(l, r, c, k bool) string {
	var b strings.Builder
	if l {
		b.WriteByte('L')
	}
	if r {
		b.WriteByte('R')
	}
	if c {
		b.WriteByte('C')
	}
	if k {
		b.WriteByte('K')
	}
	return b.String()
}

var stubSignatures = []string{
	"welcome to nginx",
	"apache2 ubuntu default page",
	"apache2 debian default page",
	"test page for the http server",
	"hestia control panel",
	"ispmanager",
	"plesk",
	"domain is parked",
	"домен припаркован",
	"coming soon",
	"under construction",
	"сайт в разработке",
	"default web site page",
}

func hasStubSignature(body []byte, title string, bodyBytes int) bool {
	text := strings.ToLower(string(body) + " " + title)
	for _, signature := range stubSignatures {
		if strings.Contains(text, signature) {
			return true
		}
	}
	if bodyBytes < 2048 && strings.Contains(text, "caddy") {
		return true
	}
	return containsCP1251Stub(body)
}

// Some parked-domain pages use Windows-1251 instead of UTF-8. The raw bytes
// are checked in addition to the lowercased UTF-8 text.
func containsCP1251Stub(body []byte) bool {
	lower := cp1251Lower(body)
	signatures := [][]byte{
		[]byte("\xe4\xee\xec\xe5\xed \xef\xf0\xe8\xef\xe0\xf0\xea\xee\xe2\xe0\xed"), // домен припаркован
		[]byte("\xf1\xe0\xe9\xf2 \xe2 \xf0\xe0\xe7\xf0\xe0\xe1\xee\xf2\xea\xe5"),    // сайт в разработке
	}
	for _, signature := range signatures {
		if bytes.Contains(lower, signature) {
			return true
		}
	}
	return false
}

func cp1251Lower(in []byte) []byte {
	out := make([]byte, len(in))
	for i, c := range in {
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		case c >= 0xC0 && c <= 0xDF:
			c += 0x20
		case c == 0xA8:
			c = 0xB8
		}
		out[i] = c
	}
	return out
}

func classify(r Result) string {
	switch {
	case r.HTTPStatus >= 300 && r.HTTPStatus <= 399:
		return CategoryRedirect
	case r.HTTPStatus >= 400 || r.HTTPStatus == 0:
		return CategoryErrorPage
	case r.HTTPStatus == 200:
		if r.Stub || r.BodyBytes < 2048 || r.StaticRefs == 0 {
			return CategoryStubPage
		}
		if r.Signals == "" {
			return CategorySuspectStub
		}
		return CategoryLiveSite
	default:
		return CategoryErrorPage
	}
}

var highRiskTLDs = []string{
	".top", ".site", ".shop", ".online", ".space",
	".tools", ".vip", ".xyz", ".click", ".cfd",
}

func highRiskTLD(domain string) bool {
	domain = strings.ToLower(domain)
	for _, tld := range highRiskTLDs {
		if strings.HasSuffix(domain, tld) {
			return true
		}
	}
	return false
}

func computeScore(r Result) int {
	if r.Category == CategoryForeignReality || r.Category == CategoryHRRUnsupported {
		return 0
	}

	score := 0
	if r.RealityCompat {
		score += 20
	}
	if r.DNSMatch == DNSExact {
		score += 20
	}
	if r.CertValid {
		score += 10
	}
	if r.HTTPStatus == 200 {
		score += 15
	}
	if r.Category == CategoryLiveSite {
		score += 15
	}
	if r.SignalL {
		score += 5
	}
	if r.SignalR {
		score += 5
	}
	if r.SignalC || r.SignalK {
		score += 5
	}
	switch {
	case r.RTTMs <= 50:
		score += 5
	case r.RTTMs <= 150:
		score += 2
	}
	if highRiskTLD(r.Domain) {
		score -= 10
	}

	switch r.Category {
	case CategorySuspectStub:
		score -= 20
	case CategoryRedirect:
		score -= 25
	case CategoryStubPage:
		score -= 35
	case CategoryErrorPage:
		score -= 45
	case CategorySubnetProxy:
		score -= 50
	case CategorySelfSigned:
		score -= 60
	}

	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}
