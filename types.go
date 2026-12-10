package main

// Result is one "IP address + domain name" candidate together with every
// value that the terminal table, the CSV file, and the JSON file need.
type Result struct {
	IP               string `json:"ip"`
	Domain           string `json:"domain"`
	Score            int    `json:"score"`
	Category         string `json:"category"`
	DNSMatch         string `json:"dns_match"`
	HTTPStatus       int    `json:"http_status"`
	RTTMs            int64  `json:"rtt_ms"`
	BodyBytes        int    `json:"body_bytes"`
	Title            string `json:"title"`
	Issuer           string `json:"issuer"`
	RedirectLocation string `json:"redirect_location"`

	// These fields affect the score but are not exported to CSV or JSON.
	TLS13      bool `json:"-"`
	ALPNH2     bool `json:"-"`
	X25519     bool `json:"-"`
	Stub       bool `json:"-"`
	StaticRefs int  `json:"-"`
}

const (
	CategoryForeignReality = "FOREIGN_REALITY"
	CategorySelfSigned     = "SELF_SIGNED"
	CategoryRedirect       = "REDIRECT"
	CategoryErrorPage      = "ERROR_PAGE"
	CategoryStubPage       = "STUB_PAGE"
	CategoryLiveSite       = "LIVE_SITE"

	DNSExact    = "EXACT"
	DNSSubnet   = "SUBNET"
	DNSMismatch = "MISMATCH"
)
