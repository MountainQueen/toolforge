package audit

import (
	"net/http"
	"strings"
)

func parseCSP(h http.Header) CSPSummary {
	raw := strings.TrimSpace(h.Get("Content-Security-Policy"))
	reportOnly := false
	if raw == "" {
		raw = strings.TrimSpace(h.Get("Content-Security-Policy-Report-Only"))
		if raw != "" {
			reportOnly = true
		}
	}
	if raw == "" {
		return CSPSummary{Present: false}
	}

	var directives []CSPDirective
	for _, seg := range strings.Split(raw, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		directives = append(directives, CSPDirective{
			Name:   strings.ToLower(fields[0]),
			Values: fields[1:],
		})
	}

	return CSPSummary{
		Present:    true,
		ReportOnly: reportOnly,
		Raw:        raw,
		Directives: directives,
	}
}

func cspHasDirective(csp CSPSummary, name string) bool {
	for _, d := range csp.Directives {
		if d.Name == name {
			return true
		}
	}
	return false
}

func cspGetValues(csp CSPSummary, name string) []string {
	for _, d := range csp.Directives {
		if d.Name == name {
			return d.Values
		}
	}
	return nil
}

func auditCSP(csp CSPSummary) []Finding {
	if !csp.Present {
		return []Finding{{
			Category:       "csp",
			ID:             "csp-missing",
			Title:          "Content-Security-Policy (CSP)",
			Severity:       SeverityHigh,
			Passed:         false,
			Detail:         "No Content-Security-Policy header found.",
			Recommendation: "Define a strict CSP starting with `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`.",
			ScoreImpact:    15,
		}}
	}

	var findings []Finding
	if csp.ReportOnly {
		findings = append(findings, Finding{
			Category:       "csp",
			ID:             "csp-report-only",
			Title:          "CSP Enforcement Mode",
			Severity:       SeverityMedium,
			Passed:         false,
			Observed:       "Content-Security-Policy-Report-Only",
			Detail:         "CSP is deployed in Report-Only mode and does not block XSS execution.",
			Recommendation: "Promote the policy to `Content-Security-Policy` once report telemetry is clean.",
			ScoreImpact:    8,
		})
	}

	scriptSrc := cspGetValues(csp, "script-src")
	if len(scriptSrc) == 0 {
		scriptSrc = cspGetValues(csp, "default-src")
	}

	var scriptIssues []string
	for _, v := range scriptSrc {
		lv := strings.ToLower(v)
		switch {
		case lv == "'unsafe-inline'":
			scriptIssues = append(scriptIssues, "'unsafe-inline'")
		case lv == "'unsafe-eval'":
			scriptIssues = append(scriptIssues, "'unsafe-eval'")
		case lv == "*":
			scriptIssues = append(scriptIssues, "wildcard (*)")
		case lv == "http:" || lv == "data:":
			scriptIssues = append(scriptIssues, lv)
		}
	}

	if len(scriptIssues) > 0 {
		findings = append(findings, Finding{
			Category:       "csp",
			ID:             "csp-unsafe-script-src",
			Title:          "CSP script-src Directives",
			Severity:       SeverityHigh,
			Passed:         false,
			Observed:       strings.Join(scriptSrc, " "),
			Detail:         "Weak script-src tokens weaken XSS protection: " + strings.Join(scriptIssues, ", "),
			Recommendation: "Replace `'unsafe-inline'` / `'unsafe-eval'` / wildcards with nonces or SHA-256 hashes and `'strict-dynamic'`.",
			ScoreImpact:    10,
		})
	} else if len(scriptSrc) > 0 {
		findings = append(findings, Finding{
			Category: "csp",
			ID:       "csp-script-src-ok",
			Title:    "CSP script-src Directives",
			Severity: SeverityPass,
			Passed:   true,
			Observed: strings.Join(scriptSrc, " "),
			Detail:   "No unsafe-inline, unsafe-eval, or wildcard script sources detected.",
		})
	}

	// Check object-src 'none' & base-uri
	objSrc := cspGetValues(csp, "object-src")
	defSrc := cspGetValues(csp, "default-src")
	hasSafeObj := containsToken(objSrc, "'none'") || (len(objSrc) == 0 && containsToken(defSrc, "'none'"))
	if !hasSafeObj {
		findings = append(findings, Finding{
			Category:       "csp",
			ID:             "csp-object-src",
			Title:          "CSP object-src Hardening",
			Severity:       SeverityLow,
			Passed:         false,
			Detail:         "`object-src 'none'` is not set (allows legacy plugin/object injection).",
			Recommendation: "Add `object-src 'none'` to your Content-Security-Policy.",
			ScoreImpact:    3,
		})
	}

	if !cspHasDirective(csp, "base-uri") {
		findings = append(findings, Finding{
			Category:       "csp",
			ID:             "csp-base-uri",
			Title:          "CSP base-uri Hardening",
			Severity:       SeverityLow,
			Passed:         false,
			Detail:         "`base-uri` directive is missing (allows `<base>` tag injection hijacking relative script URLs).",
			Recommendation: "Add `base-uri 'self'` or `base-uri 'none'` to your Content-Security-Policy.",
			ScoreImpact:    2,
		})
	}

	return findings
}

func containsToken(list []string, token string) bool {
	for _, item := range list {
		if strings.EqualFold(item, token) {
			return true
		}
	}
	return false
}
