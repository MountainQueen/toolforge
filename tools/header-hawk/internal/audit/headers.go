package audit

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

func auditSecurityHeaders(h http.Header, isHTTPS bool, csp CSPSummary) []Finding {
	var findings []Finding

	// 1. Strict-Transport-Security (HSTS)
	hsts := strings.TrimSpace(h.Get("Strict-Transport-Security"))
	if !isHTTPS {
		findings = append(findings, Finding{
			Category:       "headers",
			ID:             "hsts-over-http",
			Title:          "Strict-Transport-Security (HSTS)",
			Severity:       SeverityHigh,
			Passed:         false,
			Observed:       "Plain HTTP response",
			Detail:         "Site responded over unencrypted HTTP; HSTS is ignored on HTTP.",
			Recommendation: "Serve traffic over HTTPS and add `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
			ScoreImpact:    12,
		})
	} else if hsts == "" {
		findings = append(findings, Finding{
			Category:       "headers",
			ID:             "hsts-missing",
			Title:          "Strict-Transport-Security (HSTS)",
			Severity:       SeverityHigh,
			Passed:         false,
			Detail:         "HSTS header is missing.",
			Recommendation: "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
			ScoreImpact:    12,
		})
	} else {
		maxAge := parseHSTSMaxAge(hsts)
		hasSub := strings.Contains(strings.ToLower(hsts), "includesubdomains")
		if maxAge < 15552000 { // < 6 months
			findings = append(findings, Finding{
				Category:       "headers",
				ID:             "hsts-short-max-age",
				Title:          "Strict-Transport-Security (HSTS)",
				Severity:       SeverityMedium,
				Passed:         false,
				Observed:       hsts,
				Detail:         fmt.Sprintf("HSTS max-age is too short (%d seconds; recommended >= 31536000).", maxAge),
				Recommendation: "Increase HSTS max-age to at least 31536000 (1 year) and include `includeSubDomains`.",
				ScoreImpact:    6,
			})
		} else if !hasSub {
			findings = append(findings, Finding{
				Category:       "headers",
				ID:             "hsts-no-subdomains",
				Title:          "Strict-Transport-Security (HSTS)",
				Severity:       SeverityLow,
				Passed:         true,
				Observed:       hsts,
				Detail:         "HSTS max-age is strong, but `includeSubDomains` is not set.",
				Recommendation: "Consider adding `includeSubDomains` once all subdomains support HTTPS.",
				ScoreImpact:    2,
			})
		} else {
			findings = append(findings, Finding{
				Category: "headers",
				ID:       "hsts-ok",
				Title:    "Strict-Transport-Security (HSTS)",
				Severity: SeverityPass,
				Passed:   true,
				Observed: hsts,
				Detail:   fmt.Sprintf("Strong HSTS policy (max-age=%d with includeSubDomains).", maxAge),
			})
		}
	}

	// 2. X-Content-Type-Options
	xcto := strings.TrimSpace(h.Get("X-Content-Type-Options"))
	if strings.EqualFold(xcto, "nosniff") {
		findings = append(findings, Finding{
			Category: "headers",
			ID:       "xcto-ok",
			Title:    "X-Content-Type-Options",
			Severity: SeverityPass,
			Passed:   true,
			Observed: xcto,
			Detail:   "MIME-sniffing protection enabled (`nosniff`).",
		})
	} else {
		findings = append(findings, Finding{
			Category:       "headers",
			ID:             "xcto-missing",
			Title:          "X-Content-Type-Options",
			Severity:       SeverityMedium,
			Passed:         false,
			Observed:       xcto,
			Detail:         "Missing `X-Content-Type-Options: nosniff`.",
			Recommendation: "Set `X-Content-Type-Options: nosniff` on all responses.",
			ScoreImpact:    7,
		})
	}

	// 3. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
	xfo := strings.TrimSpace(h.Get("X-Frame-Options"))
	hasFrameAncestors := cspHasDirective(csp, "frame-ancestors")
	if strings.EqualFold(xfo, "DENY") || strings.EqualFold(xfo, "SAMEORIGIN") || hasFrameAncestors {
		obs := xfo
		if obs == "" {
			obs = "CSP frame-ancestors"
		}
		findings = append(findings, Finding{
			Category: "headers",
			ID:       "clickjacking-ok",
			Title:    "Clickjacking Protection (X-Frame-Options / frame-ancestors)",
			Severity: SeverityPass,
			Passed:   true,
			Observed: obs,
			Detail:   "Framing restrictions are configured.",
		})
	} else {
		findings = append(findings, Finding{
			Category:       "headers",
			ID:             "clickjacking-missing",
			Title:          "Clickjacking Protection (X-Frame-Options / frame-ancestors)",
			Severity:       SeverityMedium,
			Passed:         false,
			Observed:       xfo,
			Detail:         "Neither `X-Frame-Options` (`DENY`/`SAMEORIGIN`) nor CSP `frame-ancestors` is set.",
			Recommendation: "Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) and CSP `frame-ancestors 'none'`.",
			ScoreImpact:    7,
		})
	}

	// 4. Referrer-Policy
	rp := strings.TrimSpace(h.Get("Referrer-Policy"))
	safeRP := map[string]bool{
		"no-referrer":                     true,
		"same-origin":                     true,
		"strict-origin":                   true,
		"strict-origin-when-cross-origin": true,
	}
	if safeRP[strings.ToLower(rp)] {
		findings = append(findings, Finding{
			Category: "headers",
			ID:       "referrer-policy-ok",
			Title:    "Referrer-Policy",
			Severity: SeverityPass,
			Passed:   true,
			Observed: rp,
			Detail:   "Privacy-preserving Referrer-Policy configured.",
		})
	} else {
		findings = append(findings, Finding{
			Category:       "headers",
			ID:             "referrer-policy-weak",
			Title:          "Referrer-Policy",
			Severity:       SeverityLow,
			Passed:         false,
			Observed:       rp,
			Detail:         "Referrer-Policy is missing or overly permissive.",
			Recommendation: "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
			ScoreImpact:    4,
		})
	}

	// 5. Permissions-Policy
	pp := strings.TrimSpace(h.Get("Permissions-Policy"))
	if pp != "" {
		findings = append(findings, Finding{
			Category: "headers",
			ID:       "permissions-policy-ok",
			Title:    "Permissions-Policy",
			Severity: SeverityPass,
			Passed:   true,
			Observed: truncateString(pp, 90),
			Detail:   "Browser feature permissions policy is declared.",
		})
	} else {
		findings = append(findings, Finding{
			Category:       "headers",
			ID:             "permissions-policy-missing",
			Title:          "Permissions-Policy",
			Severity:       SeverityLow,
			Passed:         false,
			Detail:         "Permissions-Policy header is not set.",
			Recommendation: "Add `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`.",
			ScoreImpact:    3,
		})
	}

	// 6. Cross-Origin Isolation headers (COOP / CORP)
	coop := strings.TrimSpace(h.Get("Cross-Origin-Opener-Policy"))
	if strings.EqualFold(coop, "same-origin") || strings.EqualFold(coop, "same-origin-allow-popups") {
		findings = append(findings, Finding{
			Category: "headers",
			ID:       "coop-ok",
			Title:    "Cross-Origin-Opener-Policy (COOP)",
			Severity: SeverityPass,
			Passed:   true,
			Observed: coop,
			Detail:   "Browsing context group isolation configured.",
		})
	} else {
		findings = append(findings, Finding{
			Category:       "headers",
			ID:             "coop-missing",
			Title:          "Cross-Origin-Opener-Policy (COOP)",
			Severity:       SeverityLow,
			Passed:         false,
			Observed:       coop,
			Detail:         "COOP header not set.",
			Recommendation: "Set `Cross-Origin-Opener-Policy: same-origin` to mitigate cross-origin window attacks.",
			ScoreImpact:    2,
		})
	}

	// 7. Server / Technology fingerprint leakage
	var leaks []string
	if srv := strings.TrimSpace(h.Get("Server")); srv != "" && containsVersionDigits(srv) {
		leaks = append(leaks, "Server: "+srv)
	}
	if xpb := strings.TrimSpace(h.Get("X-Powered-By")); xpb != "" {
		leaks = append(leaks, "X-Powered-By: "+xpb)
	}
	if xasp := strings.TrimSpace(h.Get("X-AspNet-Version")); xasp != "" {
		leaks = append(leaks, "X-AspNet-Version: "+xasp)
	}
	if len(leaks) > 0 {
		findings = append(findings, Finding{
			Category:       "headers",
			ID:             "info-leak-headers",
			Title:          "Server / Stack Version Disclosure",
			Severity:       SeverityLow,
			Passed:         false,
			Observed:       strings.Join(leaks, "; "),
			Detail:         "Response headers disclose backend framework or exact server version.",
			Recommendation: "Strip `X-Powered-By`, `X-AspNet-Version`, and version numbers from the `Server` header.",
			ScoreImpact:    3,
		})
	} else {
		findings = append(findings, Finding{
			Category: "headers",
			ID:       "info-leak-ok",
			Title:    "Server / Stack Version Disclosure",
			Severity: SeverityPass,
			Passed:   true,
			Detail:   "No detailed framework/server version headers leaked.",
		})
	}

	return findings
}

func parseHSTSMaxAge(hsts string) int64 {
	for _, part := range strings.Split(hsts, ";") {
		p := strings.TrimSpace(strings.ToLower(part))
		if strings.HasPrefix(p, "max-age=") {
			raw := strings.Trim(strings.TrimPrefix(p, "max-age="), `"`)
			if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
				return v
			}
		}
	}
	return 0
}

func containsVersionDigits(s string) bool {
	return strings.Contains(s, "/") && strings.ContainsAny(s, "0123456789")
}

func truncateString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}
