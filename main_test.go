package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"
)

func TestExtractDomains(t *testing.T) {
	tests := []struct {
		name string
		cert *x509.Certificate
		want []string
	}{
		{
			name: "non-wildcard names win",
			cert: &x509.Certificate{
				DNSNames: []string{"*.example.com", "www.example.com"},
				Subject:  pkix.Name{CommonName: "example.com"},
			},
			want: []string{"www.example.com", "example.com"},
		},
		{
			name: "only wildcard is stripped",
			cert: &x509.Certificate{
				DNSNames: []string{"*.example.com"},
			},
			want: []string{"example.com"},
		},
		{
			name: "duplicate names are removed",
			cert: &x509.Certificate{
				DNSNames: []string{"example.com"},
				Subject:  pkix.Name{CommonName: "example.com"},
			},
			want: []string{"example.com"},
		},
		{
			name: "IP common name is ignored",
			cert: &x509.Certificate{
				Subject: pkix.Name{CommonName: "127.0.0.1"},
			},
			want: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := extractDomains(test.cert)
			if len(got) != len(test.want) {
				t.Fatalf("got %v, want %v", got, test.want)
			}
			for i := range got {
				if got[i] != test.want[i] {
					t.Fatalf("got %v, want %v", got, test.want)
				}
			}
		})
	}
}

func TestCIDRRange(t *testing.T) {
	tests := []struct {
		cidr      string
		wantCount uint64
		wantStart uint32
		wantEnd   uint32
	}{
		{"192.0.2.0/30", 2, 0xC0000201, 0xC0000202},
		{"192.0.2.0/31", 2, 0xC0000200, 0xC0000201},
		{"192.0.2.5/32", 1, 0xC0000205, 0xC0000205},
		{"0.0.0.0/0", 4294967294, 1, 0xFFFFFFFE},
	}

	for _, test := range tests {
		t.Run(test.cidr, func(t *testing.T) {
			_, ipnet, err := net.ParseCIDR(test.cidr)
			if err != nil {
				t.Fatal(err)
			}
			prefix, _ := ipnet.Mask.Size()
			r := cidrRange(ipnet.IP, prefix)
			if r.count() != test.wantCount {
				t.Fatalf("count = %d, want %d", r.count(), test.wantCount)
			}
			if r.start != test.wantStart || r.end != test.wantEnd {
				t.Fatalf("range = %08x-%08x, want %08x-%08x",
					r.start, r.end, test.wantStart, test.wantEnd)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name string
		r    Result
		want string
	}{
		{"live site", Result{HTTPStatus: 200, BodyBytes: 5000, StaticRefs: 3}, CategoryLiveSite},
		{"stub signature", Result{HTTPStatus: 200, BodyBytes: 5000, StaticRefs: 3, Stub: true}, CategoryStubPage},
		{"small body", Result{HTTPStatus: 200, BodyBytes: 1000, StaticRefs: 3}, CategoryStubPage},
		{"zero static references", Result{HTTPStatus: 200, BodyBytes: 5000, StaticRefs: 0}, CategoryStubPage},
		{"redirect", Result{HTTPStatus: 301}, CategoryRedirect},
		{"http error", Result{HTTPStatus: 404}, CategoryErrorPage},
		{"no response", Result{HTTPStatus: 0}, CategoryErrorPage},
		{"non-200 success", Result{HTTPStatus: 204}, CategoryErrorPage},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := classify(test.r); got != test.want {
				t.Fatalf("classify() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestComputeScore(t *testing.T) {
	base := Result{
		TLS13:    true,
		X25519:   true,
		ALPNH2:   true,
		DNSMatch: DNSExact,
	}

	tests := []struct {
		name string
		r    Result
		want int
	}{
		{
			name: "live exact",
			r: func() Result {
				r := base
				r.Category = CategoryLiveSite
				r.HTTPStatus = 200
				r.BodyBytes = 12000
				r.Title = "Example"
				r.RTTMs = 20
				return r
			}(),
			want: 100,
		},
		{
			name: "live subnet",
			r: func() Result {
				r := base
				r.DNSMatch = DNSSubnet
				r.Category = CategoryLiveSite
				r.HTTPStatus = 200
				r.BodyBytes = 12000
				r.Title = "Example"
				r.RTTMs = 100
				return r
			}(),
			want: 87,
		},
		{
			name: "stub exact",
			r: func() Result {
				r := base
				r.Category = CategoryStubPage
				r.HTTPStatus = 200
				r.BodyBytes = 1000
				r.RTTMs = 20
				return r
			}(),
			want: 50,
		},
		{
			name: "redirect exact",
			r: func() Result {
				r := base
				r.Category = CategoryRedirect
				r.HTTPStatus = 301
				r.RTTMs = 20
				return r
			}(),
			want: 40,
		},
		{
			name: "error page exact",
			r: func() Result {
				r := base
				r.Category = CategoryErrorPage
				r.HTTPStatus = 404
				r.RTTMs = 20
				return r
			}(),
			want: 25,
		},
		{
			name: "self signed exact",
			r: func() Result {
				r := base
				r.Category = CategorySelfSigned
				r.RTTMs = 20
				return r
			}(),
			want: 0,
		},
		{
			name: "foreign reality",
			r: func() Result {
				r := base
				r.DNSMatch = DNSMismatch
				r.Category = CategoryForeignReality
				return r
			}(),
			want: 0,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := computeScore(test.r); got != test.want {
				t.Fatalf("computeScore() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestExtractTitle(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"basic", `<html><head><title> Hello &amp; World </title></head></html>`, "Hello & World"},
		{"missing", `<html><head></head></html>`, ""},
		{"whitespace", "<TITLE class=\"x\">A\n B</TITLE>", "A B"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := extractTitle([]byte(test.body)); got != test.want {
				t.Fatalf("extractTitle() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestCountStaticRefs(t *testing.T) {
	body := []byte(`<script src="a"></script><LINK rel="x"><img src="b">`)
	if got := countStaticRefs(body); got != 3 {
		t.Fatalf("countStaticRefs() = %d, want 3", got)
	}
	if got := countStaticRefs([]byte("plain text")); got != 0 {
		t.Fatalf("countStaticRefs() = %d, want 0", got)
	}
}

func TestHasStubSignature(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		bodyBytes int
		want      bool
	}{
		{"nginx", "Welcome to nginx!", 100, true},
		{"caddy short", "Caddy", 100, true},
		{"caddy long", "Caddy", 4096, false},
		{"russian utf8", "Сайт в разработке", 100, true},
		{"russian cp1251", string([]byte{
			0xE4, 0xEE, 0xEC, 0xE5, 0xED, 0x20,
			0xEF, 0xF0, 0xE8, 0xEF, 0xE0, 0xF0, 0xEA, 0xEE, 0xE2, 0xE0, 0xED,
		}), 100, true},
		{"live", "A complete website with real content", 4096, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasStubSignature([]byte(test.body), "", test.bodyBytes); got != test.want {
				t.Fatalf("hasStubSignature() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestSortResults(t *testing.T) {
	results := []Result{
		{IP: "10.0.0.2", Domain: "b.example", Score: 100, RTTMs: 20},
		{IP: "10.0.0.1", Domain: "a.example", Score: 50, RTTMs: 5},
		{IP: "10.0.0.3", Domain: "c.example", Score: 100, RTTMs: 5},
	}
	sortResults(results)
	if results[0].Domain != "c.example" || results[1].Domain != "b.example" || results[2].Domain != "a.example" {
		t.Fatalf("unexpected order: %+v", results)
	}
}

func TestVisibleResults(t *testing.T) {
	results := []Result{
		{Category: CategoryLiveSite, Score: 100},
		{Category: CategoryStubPage, Score: 50},
		{Category: CategoryRedirect, Score: 40},
		{Category: CategoryErrorPage, Score: 25},
		{Category: CategorySelfSigned, Score: 0},
		{Category: CategoryForeignReality, Score: 0},
	}

	if got := len(visibleResults(results, false, 0)); got != 3 {
		t.Fatalf("visible without --all = %d, want 3", got)
	}
	if got := len(visibleResults(results, true, 0)); got != 6 {
		t.Fatalf("visible with --all = %d, want 6", got)
	}
	if got := len(visibleResults(results, false, 2)); got != 2 {
		t.Fatalf("visible with --top 2 = %d, want 2", got)
	}
}

func TestFormatSize(t *testing.T) {
	tests := []struct {
		n    int
		want string
	}{
		{0, "0KB"},
		{1, "1KB"},
		{1024, "1KB"},
		{1025, "2KB"},
		{49152, "48KB"},
	}
	for _, test := range tests {
		if got := formatSize(test.n); got != test.want {
			t.Fatalf("formatSize(%d) = %q, want %q", test.n, got, test.want)
		}
	}
}
