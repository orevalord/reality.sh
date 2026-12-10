package main

// Result is one "IP address + domain name" candidate together with every
// value that the terminal table, the CSV file, and the JSON file need.
type Result struct {
	IP               string `json:"ip"`
	Domain           string `json:"domain"`
	Score            int    `json:"score"`
	Category         string `json:"category"`
	DNSMatch         string `json:"dns_match"`
	HRRDetected      bool   `json:"hrr_detected"`
	HasIPv6          bool   `json:"has_ipv6"`
	HTTPStatus       int    `json:"http_status"`
	RTTMs            int64  `json:"rtt_ms"`
	BodyBytes        int    `json:"body_bytes"`
	Signals          string `json:"signals"`
	Title            string `json:"title"`
	Issuer           string `json:"issuer"`
	RedirectLocation string `json:"redirect_location"`

	// These fields affect the score but are not exported to CSV or JSON.
	RealityCompat bool `json:"-"`
	CertValid     bool `json:"-"`
	SignalL       bool `json:"-"`
	SignalR       bool `json:"-"`
	SignalC       bool `json:"-"`
	SignalK       bool `json:"-"`
	Stub          bool `json:"-"`
	StaticRefs    int  `json:"-"`
}

const (
	CategoryForeignReality = "FOREIGN_REALITY"
	CategorySubnetProxy    = "SUBNET_PROXY"
	CategoryHRRUnsupported = "HRR_UNSUPPORTED"
	CategorySelfSigned     = "SELF_SIGNED"
	CategoryRedirect       = "REDIRECT"
	CategoryErrorPage      = "ERROR_PAGE"
	CategoryStubPage       = "STUB_PAGE"
	CategorySuspectStub    = "SUSPECT_STUB"
	CategoryLiveSite       = "LIVE_SITE"

	DNSExact    = "EXACT"
	DNSSubnet   = "SUBNET"
	DNSMismatch = "MISMATCH"
)
