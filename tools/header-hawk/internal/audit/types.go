package audit

import "time"

const (
	ToolName    = "@toolforge/header-hawk"
	ToolVersion = "1.0.0"
)

type Severity string

const (
	SeverityPass     Severity = "pass"
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type Finding struct {
	Category       string   `json:"category"` // headers | csp | cors | cookies | tls
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Severity       Severity `json:"severity"`
	Passed         bool     `json:"passed"`
	Observed       string   `json:"observed,omitempty"`
	Detail         string   `json:"detail"`
	Recommendation string   `json:"recommendation,omitempty"`
	ScoreImpact    int      `json:"scoreImpact"`
}

type TLSInfo struct {
	Enabled             bool      `json:"enabled"`
	Protocol            string    `json:"protocol,omitempty"`
	CipherSuite         string    `json:"cipherSuite,omitempty"`
	ALPN                string    `json:"alpn,omitempty"`
	Subject             string    `json:"subject,omitempty"`
	Issuer              string    `json:"issuer,omitempty"`
	DNSNames            []string  `json:"dnsNames,omitempty"`
	NotBefore           time.Time `json:"notBefore,omitempty"`
	NotAfter            time.Time `json:"notAfter,omitempty"`
	DaysUntilExpiry     int       `json:"daysUntilExpiry"`
	SelfSignedOrInvalid bool      `json:"selfSignedOrInvalid"`
	HTTPRedirectsToTLS  *bool     `json:"httpRedirectsToTls,omitempty"`
}

type CookieSummary struct {
	Name     string   `json:"name"`
	Secure   bool     `json:"secure"`
	HttpOnly bool     `json:"httpOnly"`
	SameSite string   `json:"sameSite"`
	Domain   string   `json:"domain,omitempty"`
	Path     string   `json:"path,omitempty"`
	Issues   []string `json:"issues,omitempty"`
}

type CORSSummary struct {
	ProbeOrigin         string `json:"probeOrigin"`
	AllowOrigin         string `json:"allowOrigin,omitempty"`
	AllowCredentials    string `json:"allowCredentials,omitempty"`
	AllowMethods        string `json:"allowMethods,omitempty"`
	VaryHeader          string `json:"varyHeader,omitempty"`
	ReflectedProbe      bool   `json:"reflectedProbe"`
	WildcardWithCreds   bool   `json:"wildcardWithCreds"`
	AllowsNullOrigin    bool   `json:"allowsNullOrigin"`
}

type CSPDirective struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

type CSPSummary struct {
	Present    bool           `json:"present"`
	ReportOnly bool           `json:"reportOnly"`
	Raw        string         `json:"raw,omitempty"`
	Directives []CSPDirective `json:"directives,omitempty"`
}

type TargetReport struct {
	Tool          string            `json:"tool"`
	Version       string            `json:"version"`
	TargetURL     string            `json:"targetUrl"`
	FinalURL      string            `json:"finalUrl"`
	StatusCode    int               `json:"statusCode"`
	ScannedAtUTC  time.Time         `json:"scannedAtUtc"`
	DurationMs    int64             `json:"durationMs"`
	Score         int               `json:"score"`
	Grade         string            `json:"grade"`
	TLS           TLSInfo           `json:"tls"`
	CSP           CSPSummary        `json:"csp"`
	CORS          CORSSummary       `json:"cors"`
	Cookies       []CookieSummary   `json:"cookies,omitempty"`
	RawHeaders    map[string]string `json:"rawHeaders"`
	Findings      []Finding         `json:"findings"`
	Recommendations []string        `json:"recommendations"`
}

type ScanOptions struct {
	Timeout         time.Duration
	FollowRedirects bool
	InsecureTLS     bool
	ProbeOrigin     string
	UserAgent       string
}

func DefaultScanOptions() ScanOptions {
	return ScanOptions{
		Timeout:         10 * time.Second,
		FollowRedirects: true,
		InsecureTLS:     false,
		ProbeOrigin:     "https://evil-cors-probe.invalid",
		UserAgent:       "HeaderHawk/" + ToolVersion + " (ToolForge Security Auditor)",
	}
}
