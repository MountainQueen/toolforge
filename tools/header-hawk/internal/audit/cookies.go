package audit

import (
	"fmt"
	"net/http"
	"strings"
)

func auditCookies(cookies []*http.Cookie, isHTTPS bool) ([]CookieSummary, []Finding) {
	if len(cookies) == 0 {
		return nil, []Finding{{
			Category: "cookies",
			ID:       "cookies-none",
			Title:    "Cookie Security Flags",
			Severity: SeverityPass,
			Passed:   true,
			Detail:   "No Set-Cookie headers returned on this endpoint.",
		}}
	}

	var summaries []CookieSummary
	var findings []Finding

	for _, c := range cookies {
		sameSiteStr := formatSameSite(c.SameSite)
		var issues []string
		impact := 0

		if isHTTPS && !c.Secure {
			issues = append(issues, "missing Secure flag")
			impact += 5
		}
		if !c.HttpOnly && looksSensitiveCookie(c.Name) {
			issues = append(issues, "missing HttpOnly flag on session/auth cookie")
			impact += 6
		} else if !c.HttpOnly {
			issues = append(issues, "missing HttpOnly flag")
			impact += 2
		}
		if c.SameSite == http.SameSiteDefaultMode {
			issues = append(issues, "SameSite attribute omitted")
			impact += 2
		} else if c.SameSite == http.SameSiteNoneMode && !c.Secure {
			issues = append(issues, "SameSite=None requires Secure flag")
			impact += 6
		}
		if strings.HasPrefix(c.Name, "__Host-") {
			if !c.Secure || c.Domain != "" || c.Path != "/" {
				issues = append(issues, "__Host- prefix requires Secure, Path=/, and no Domain attribute")
				impact += 4
			}
		} else if strings.HasPrefix(c.Name, "__Secure-") && !c.Secure {
			issues = append(issues, "__Secure- prefix requires Secure flag")
			impact += 4
		}

		summaries = append(summaries, CookieSummary{
			Name:     c.Name,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
			SameSite: sameSiteStr,
			Domain:   c.Domain,
			Path:     c.Path,
			Issues:   issues,
		})

		if len(issues) > 0 {
			sev := SeverityMedium
			if impact >= 10 {
				sev = SeverityHigh
			}
			findings = append(findings, Finding{
				Category:       "cookies",
				ID:             "cookie-weak-" + sanitizeID(c.Name),
				Title:          fmt.Sprintf("Cookie `%s` Security Flags", c.Name),
				Severity:       sev,
				Passed:         false,
				Observed:       fmt.Sprintf("Secure=%v, HttpOnly=%v, SameSite=%s", c.Secure, c.HttpOnly, sameSiteStr),
				Detail:         strings.Join(issues, "; "),
				Recommendation: fmt.Sprintf("Harden cookie `%s` with `Secure; HttpOnly; SameSite=Lax` (or `Strict`).", c.Name),
				ScoreImpact:    minInt(impact, 12),
			})
		} else {
			findings = append(findings, Finding{
				Category: "cookies",
				ID:       "cookie-ok-" + sanitizeID(c.Name),
				Title:    fmt.Sprintf("Cookie `%s` Security Flags", c.Name),
				Severity: SeverityPass,
				Passed:   true,
				Observed: fmt.Sprintf("Secure=%v, HttpOnly=%v, SameSite=%s", c.Secure, c.HttpOnly, sameSiteStr),
				Detail:   "Cookie flags properly hardened.",
			})
		}
	}

	return summaries, findings
}

func formatSameSite(s http.SameSite) string {
	switch s {
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return "NotSet"
	}
}

func looksSensitiveCookie(name string) bool {
	ln := strings.ToLower(name)
	keywords := []string{"sess", "auth", "token", "jwt", "sid", "csrf", "xsrf", "login", "id"}
	for _, kw := range keywords {
		if strings.Contains(ln, kw) {
			return true
		}
	}
	return false
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
