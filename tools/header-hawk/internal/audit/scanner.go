package audit

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func NormalizeTargetURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty URL")
	}
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		trimmed = "https://" + trimmed
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid URL %q", raw)
	}
	return parsed.String(), nil
}

func ScanURL(ctx context.Context, rawURL string, opts ScanOptions) (*TargetReport, error) {
	start := time.Now()
	targetURL, err := NormalizeTargetURL(rawURL)
	if err != nil {
		return nil, err
	}

	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.ProbeOrigin == "" {
		opts.ProbeOrigin = "https://evil-cors-probe.invalid"
	}
	if opts.UserAgent == "" {
		opts.UserAgent = DefaultScanOptions().UserAgent
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.InsecureTLS, //nolint:gosec // explicit opt-in flag for self-signed staging/demo servers
		},
		DisableCompression: false,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
	}
	if !opts.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	// 1. Primary GET request
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", opts.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request to %s failed: %w", targetURL, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()

	finalURL := resp.Request.URL.String()
	isHTTPS := strings.EqualFold(resp.Request.URL.Scheme, "https")

	// 2. Active CORS probe (untrusted origin + null origin)
	corsProbeHeaders := doOriginProbe(ctx, client, finalURL, opts.ProbeOrigin, opts.UserAgent)
	nullProbeHeaders := doOriginProbe(ctx, client, finalURL, "null", opts.UserAgent)

	// 3. Run all audit modules
	csp := parseCSP(resp.Header)
	tlsInfo, tlsFindings := auditTLS(resp.TLS, opts.InsecureTLS)
	headerFindings := auditSecurityHeaders(resp.Header, isHTTPS, csp)
	cspFindings := auditCSP(csp)
	corsSummary, corsFindings := auditCORS(opts.ProbeOrigin, corsProbeHeaders, nullProbeHeaders)
	cookieSummaries, cookieFindings := auditCookies(resp.Cookies(), isHTTPS)

	allFindings := make([]Finding, 0, len(tlsFindings)+len(headerFindings)+len(cspFindings)+len(corsFindings)+len(cookieFindings))
	allFindings = append(allFindings, tlsFindings...)
	allFindings = append(allFindings, headerFindings...)
	allFindings = append(allFindings, cspFindings...)
	allFindings = append(allFindings, corsFindings...)
	allFindings = append(allFindings, cookieFindings...)

	score := 100
	recSeen := map[string]bool{}
	var recommendations []string
	for _, f := range allFindings {
		if !f.Passed {
			score -= f.ScoreImpact
		} else if f.ScoreImpact > 0 {
			score -= f.ScoreImpact
		}
		if f.Recommendation != "" && !recSeen[f.Recommendation] {
			recSeen[f.Recommendation] = true
			recommendations = append(recommendations, f.Recommendation)
		}
	}
	if score < 0 {
		score = 0
	}

	rawHeaders := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		rawHeaders[k] = strings.Join(vals, ", ")
	}

	return &TargetReport{
		Tool:            ToolName,
		Version:         ToolVersion,
		TargetURL:       targetURL,
		FinalURL:        finalURL,
		StatusCode:      resp.StatusCode,
		ScannedAtUTC:    time.Now().UTC(),
		DurationMs:      time.Since(start).Milliseconds(),
		Score:           score,
		Grade:           ScoreToGrade(score),
		TLS:             tlsInfo,
		CSP:             csp,
		CORS:            corsSummary,
		Cookies:         cookieSummaries,
		RawHeaders:      rawHeaders,
		Findings:        allFindings,
		Recommendations: recommendations,
	}, nil
}

func doOriginProbe(ctx context.Context, client *http.Client, targetURL, origin, ua string) http.Header {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return http.Header{}
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("User-Agent", ua)

	resp, err := client.Do(req)
	if err != nil {
		return http.Header{}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return resp.Header
}

func ScoreToGrade(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 88:
		return "A"
	case score >= 78:
		return "B"
	case score >= 65:
		return "C"
	case score >= 50:
		return "D"
	default:
		return "F"
	}
}
