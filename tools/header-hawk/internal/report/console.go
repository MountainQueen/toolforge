package report

import (
	"fmt"
	"strings"

	"github.com/MountainQueen/toolforge/tools/header-hawk/internal/audit"
)

func FormatConsole(r *audit.TargetReport, useColor bool) string {
	c := func(code string) string {
		if useColor {
			return code
		}
		return ""
	}
	reset := c("\x1b[0m")
	bold := c("\x1b[1m")
	dim := c("\x1b[2m")
	red := c("\x1b[31m")
	green := c("\x1b[32m")
	yellow := c("\x1b[33m")
	cyan := c("\x1b[36m")
	magenta := c("\x1b[35m")

	scoreColor := green
	if r.Score < 65 {
		scoreColor = red
	} else if r.Score < 85 {
		scoreColor = yellow
	}

	var sb strings.Builder
	sb.WriteString("\n")
	sb.WriteString(fmt.Sprintf("%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", cyan, bold, reset))
	sb.WriteString(fmt.Sprintf("%s  HeaderHawk %sv%s%s\n", bold, dim, r.Version, reset))
	sb.WriteString(fmt.Sprintf("%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", cyan, bold, reset))
	sb.WriteString(fmt.Sprintf("  Target   : %s%s%s %s(HTTP %d · %dms)%s\n", bold, r.FinalURL, reset, dim, r.StatusCode, r.DurationMs, reset))
	if r.TLS.Enabled {
		sb.WriteString(fmt.Sprintf("  TLS      : %s · %s %s(expires in %d days)%s\n", r.TLS.Protocol, r.TLS.CipherSuite, dim, r.TLS.DaysUntilExpiry, reset))
	} else {
		sb.WriteString(fmt.Sprintf("  TLS      : %sNONE (unencrypted HTTP)%s\n", red, reset))
	}
	sb.WriteString(fmt.Sprintf("  Security : %s%s%d/100 (Grade %s)%s\n\n", scoreColor, bold, r.Score, r.Grade, reset))

	for _, f := range r.Findings {
		badge := formatSeverityBadge(f.Severity, f.Passed, green, yellow, red, cyan, dim, reset)
		obs := ""
		if f.Observed != "" {
			obs = fmt.Sprintf(" %s[%s]%s", dim, f.Observed, reset)
		}
		sb.WriteString(fmt.Sprintf("  %s  %s%s%s%s\n", badge, bold, f.Title, reset, obs))
		sb.WriteString(fmt.Sprintf("           %s%s%s\n", dim, f.Detail, reset))
	}

	if len(r.Recommendations) > 0 {
		sb.WriteString(fmt.Sprintf("\n  %s%sRecommendations:%s\n", magenta, bold, reset))
		for _, rec := range r.Recommendations {
			sb.WriteString(fmt.Sprintf("    • %s\n", rec))
		}
	}

	sb.WriteString(fmt.Sprintf("\n%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", cyan, bold, reset))
	return sb.String()
}

func formatSeverityBadge(sev audit.Severity, passed bool, green, yellow, red, cyan, dim, reset string) string {
	if passed && sev == audit.SeverityPass {
		return green + " PASS " + reset
	}
	switch sev {
	case audit.SeverityCritical:
		return red + " CRIT " + reset
	case audit.SeverityHigh:
		return red + " HIGH " + reset
	case audit.SeverityMedium:
		return yellow + " MED  " + reset
	case audit.SeverityLow:
		return cyan + " LOW  " + reset
	default:
		return dim + " INFO " + reset
	}
}
