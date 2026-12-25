package audit

import (
	"net/http"
	"strings"
)

func auditCORS(probeOrigin string, probeHeaders http.Header, nullHeaders http.Header) (CORSSummary, []Finding) {
	acao := strings.TrimSpace(probeHeaders.Get("Access-Control-Allow-Origin"))
	acac := strings.TrimSpace(probeHeaders.Get("Access-Control-Allow-Credentials"))
	acam := strings.TrimSpace(probeHeaders.Get("Access-Control-Allow-Methods"))
	vary := strings.TrimSpace(probeHeaders.Get("Vary"))

	reflected := strings.EqualFold(acao, probeOrigin)
	credsTrue := strings.EqualFold(acac, "true")
	wildcardCreds := acao == "*" && credsTrue
	nullAllowed := strings.EqualFold(strings.TrimSpace(nullHeaders.Get("Access-Control-Allow-Origin")), "null")

	summary := CORSSummary{
		ProbeOrigin:       probeOrigin,
		AllowOrigin:       acao,
		AllowCredentials:  acac,
		AllowMethods:      acam,
		VaryHeader:        vary,
		ReflectedProbe:    reflected,
		WildcardWithCreds: wildcardCreds,
		AllowsNullOrigin:  nullAllowed,
	}

	var findings []Finding

	if reflected && credsTrue {
		findings = append(findings, Finding{
			Category:       "cors",
			ID:             "cors-arbitrary-reflection-creds",
			Title:          "CORS Arbitrary Origin Reflection with Credentials",
			Severity:       SeverityCritical,
			Passed:         false,
			Observed:       "ACAO: " + acao + ", ACAC: " + acac,
			Detail:         "Server blindly reflects an untrusted Origin header while allowing credentials — enables cross-origin data theft.",
			Recommendation: "Validate `Origin` against a strict static allowlist before setting `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true`.",
			ScoreImpact:    25,
		})
	} else if reflected {
		findings = append(findings, Finding{
			Category:       "cors",
			ID:             "cors-arbitrary-reflection",
			Title:          "CORS Arbitrary Origin Reflection",
			Severity:       SeverityHigh,
			Passed:         false,
			Observed:       "ACAO: " + acao,
			Detail:         "Server reflects arbitrary untrusted Origin headers.",
			Recommendation: "Use an explicit origin allowlist or `*` only for strictly public unauthenticated endpoints.",
			ScoreImpact:    12,
		})
	} else if wildcardCreds {
		findings = append(findings, Finding{
			Category:       "cors",
			ID:             "cors-wildcard-creds",
			Title:          "CORS Wildcard with Credentials",
			Severity:       SeverityHigh,
			Passed:         false,
			Observed:       "ACAO: *, ACAC: true",
			Detail:         "Invalid/dangerous combination of `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Credentials: true`.",
			Recommendation: "Never combine `*` with `Access-Control-Allow-Credentials: true`; use an explicit allowlist.",
			ScoreImpact:    15,
		})
	} else if acao == "*" {
		findings = append(findings, Finding{
			Category: "cors",
			ID:       "cors-wildcard-public",
			Title:    "CORS Policy",
			Severity: SeverityInfo,
			Passed:   true,
			Observed: "Access-Control-Allow-Origin: *",
			Detail:   "Public wildcard CORS without credentials — ensure no private user data is exposed here.",
		})
	} else {
		findings = append(findings, Finding{
			Category: "cors",
			ID:       "cors-safe",
			Title:    "CORS Policy",
			Severity: SeverityPass,
			Passed:   true,
			Observed: acao,
			Detail:   "Untrusted cross-origin probe was not reflected.",
		})
	}

	if nullAllowed {
		findings = append(findings, Finding{
			Category:       "cors",
			ID:             "cors-null-origin",
			Title:          "CORS Allows `null` Origin",
			Severity:       SeverityHigh,
			Passed:         false,
			Observed:       "Access-Control-Allow-Origin: null",
			Detail:         "Allowing `Origin: null` can be exploited from sandboxed iframes and local files.",
			Recommendation: "Remove `null` from your CORS origin allowlist.",
			ScoreImpact:    10,
		})
	}

	if acao != "" && acao != "*" && !strings.Contains(strings.ToLower(vary), "origin") {
		findings = append(findings, Finding{
			Category:       "cors",
			ID:             "cors-missing-vary-origin",
			Title:          "CORS Missing `Vary: Origin`",
			Severity:       SeverityLow,
			Passed:         false,
			Observed:       vary,
			Detail:         "Dynamic `Access-Control-Allow-Origin` returned without `Vary: Origin`, risking CDN/proxy cache poisoning.",
			Recommendation: "Include `Vary: Origin` whenever `Access-Control-Allow-Origin` varies per request.",
			ScoreImpact:    3,
		})
	}

	return summary, findings
}
