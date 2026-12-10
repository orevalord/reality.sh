package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type httpInfo struct {
	Status     int
	BodyBytes  int
	Title      string
	Location   string
	Stub       bool
	StaticRefs int
}

const chromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// analyzeHTTP sends GET https://<domain>/ over HTTP/2 to the scanned address.
// The URL host is the domain, but DialContext always opens the connection to
// the scanned IP, so the result describes the host that presented the
// certificate, not whatever DNS currently returns.
func analyzeHTTP(ctx context.Context, ip net.IP, domain string, opt Options) httpInfo {
	var info httpInfo
	dialAddr := net.JoinHostPort(ip.String(), strconv.Itoa(opt.Port))

	transport := &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: opt.Timeout}
			return dialer.DialContext(ctx, "tcp", dialAddr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			ServerName:       domain,
			NextProtos:       []string{"h2"},
			CurvePreferences: []tls.CurveID{tls.X25519},
		},
		TLSHandshakeTimeout:   opt.Timeout,
		ResponseHeaderTimeout: opt.Timeout,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   opt.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqCtx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()

	urlHost := domain
	if opt.Port != 443 {
		urlHost = net.JoinHostPort(domain, strconv.Itoa(opt.Port))
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://"+urlHost+"/", nil)
	if err != nil {
		return info
	}
	req.Header.Set("User-Agent", chromeUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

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
	return info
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
		return CategoryLiveSite
	default:
		return CategoryErrorPage
	}
}

func computeScore(r Result) int {
	if r.Category == CategoryForeignReality {
		return 0
	}

	score := 0
	if r.TLS13 && r.X25519 && r.ALPNH2 {
		score += 20
	}
	switch r.DNSMatch {
	case DNSExact:
		score += 25
	case DNSSubnet:
		score += 15
	}
	if r.Category != CategorySelfSigned {
		score += 15
	}
	if r.HTTPStatus == 200 {
		score += 15
	}
	if r.Category == CategoryLiveSite {
		score += 15
	}
	if r.BodyBytes >= 10240 && r.Title != "" {
		score += 5
	}
	switch {
	case r.RTTMs <= 50:
		score += 5
	case r.RTTMs <= 150:
		score += 2
	}

	switch r.Category {
	case CategoryRedirect:
		score -= 25
	case CategoryStubPage:
		score -= 30
	case CategoryErrorPage:
		score -= 40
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
