package report

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"

	"github.com/MountainQueen/toolforge/tools/docker-slim/internal/analyzer"
)

func FormatConsole(r *analyzer.SlimReport, useColor bool) string {
	c := func(code string) string {
		if useColor {
			return code
		}
		return ""
	}
	rst, b, d, red, grn, yel, cyn := c("\x1b[0m"), c("\x1b[1m"), c("\x1b[2m"), c("\x1b[31m"), c("\x1b[32m"), c("\x1b[33m"), c("\x1b[36m")
	col := grn
	if r.Score < 65 {
		col = red
	} else if r.Score < 85 {
		col = yel
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("\n%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", cyn, b, rst))
	sb.WriteString(fmt.Sprintf("%s  DockerSlim %sv%s (%s)%s\n", b, d, r.Version, r.Mode, rst))
	sb.WriteString(fmt.Sprintf("%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", cyn, b, rst))
	sb.WriteString(fmt.Sprintf("  Target     : %s%s%s\n", b, r.Target, rst))
	sb.WriteString(fmt.Sprintf("  Efficiency : %s%s%d/100 (Grade %s)%s  |  Est. Savings: %s~%d MB%s\n", col, b, r.Score, r.Grade, rst, grn, r.EstSavingsMB, rst))
	if r.TotalImageBytes > 0 {
		sb.WriteString(fmt.Sprintf("  Image Size : %s  |  Wasted Across Layers: %s%s%s\n", FormatBytes(r.TotalImageBytes), yel, FormatBytes(r.WastedBytes), rst))
	}
	sb.WriteString("\n")

	if len(r.Layers) > 0 {
		sb.WriteString(fmt.Sprintf("  %sLayers (%d):%s\n", b, len(r.Layers), rst))
		for _, l := range r.Layers {
			dup := ""
			if l.DuplicateBytes > 0 {
				dup = fmt.Sprintf(" %s(wasted: %s)%s", yel, FormatBytes(l.DuplicateBytes), rst)
			}
			sb.WriteString(fmt.Sprintf("    • %-34s %9s%s\n", l.ID, FormatBytes(l.SizeBytes), dup))
		}
		sb.WriteString("\n")
	}

	if len(r.Findings) == 0 {
		sb.WriteString(fmt.Sprintf("  %s✓ No optimization or security issues found!%s\n", grn, rst))
	} else {
		sb.WriteString(fmt.Sprintf("  %sFindings (%d):%s\n", b, len(r.Findings), rst))
		for _, f := range r.Findings {
			sc := cyn
			if f.Severity == "critical" || f.Severity == "high" {
				sc = red
			} else if f.Severity == "medium" {
				sc = yel
			}
			lineTag := ""
			if f.Line > 0 {
				lineTag = fmt.Sprintf(" (L%d)", f.Line)
			}
			sb.WriteString(fmt.Sprintf("    %s[%s]%s %s%s%s%s %s\n", sc, strings.ToUpper(f.Severity), rst, b, f.RuleID, rst, lineTag, f.Title))
			sb.WriteString(fmt.Sprintf("      %s%s%s\n", d, f.Detail, rst))
			sb.WriteString(fmt.Sprintf("      %sFix:%s %s\n", grn, rst, f.Recommendation))
		}
	}

	sb.WriteString(fmt.Sprintf("\n%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", cyn, b, rst))
	return sb.String()
}

func RenderHTML(r *analyzer.SlimReport) string {
	var rows strings.Builder
	for _, f := range r.Findings {
		rows.WriteString(fmt.Sprintf(
			`<tr><td><span class="badge %s">%s</span></td><td class="mono">%s</td><td><strong>%s</strong><div class="muted">%s</div></td><td class="fix">%s</td></tr>`,
			html.EscapeString(f.Severity),
			html.EscapeString(strings.ToUpper(f.Severity)),
			html.EscapeString(f.RuleID),
			html.EscapeString(f.Title),
			html.EscapeString(f.Detail),
			html.EscapeString(f.Recommendation),
		))
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>DockerSlim Report — %s</title>
<style>
:root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
body { margin:0; padding:26px; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); }
.wrap { max-width:1120px; margin:0 auto; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
table { width:100%%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); vertical-align:top; }
th { color:var(--muted); }
.muted { color:var(--muted); font-size:12.5px; }
.mono { font-family:ui-monospace,Menlo,monospace; }
.fix { color:#86efac; }
.badge { font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }
.badge.critical, .badge.high { background:rgba(239,68,68,.22); color:#f87171; }
.badge.medium { background:rgba(234,179,8,.22); color:#facc15; }
.badge.low { background:rgba(56,189,248,.2); color:#38bdf8; }
</style></head>
<body><div class="wrap">
<div class="card"><h1>DockerSlim Report — %s</h1><div class="muted">Mode: %s · Score: <strong>%d/100 (Grade %s)</strong> · Estimated Savings: ~%d MB</div></div>
<div class="card"><table><thead><tr><th>Severity</th><th>Rule</th><th>Issue</th><th>Optimization</th></tr></thead><tbody>%s</tbody></table></div>
</div></body></html>`,
		html.EscapeString(r.Target),
		html.EscapeString(r.Target),
		html.EscapeString(r.Mode),
		r.Score,
		html.EscapeString(r.Grade),
		r.EstSavingsMB,
		rows.String(),
	)
}

func WriteJSON(r *analyzer.SlimReport, path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return abs, os.WriteFile(abs, b, 0o644)
}

func WriteHTML(r *analyzer.SlimReport, path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return "", err
	}
	return abs, os.WriteFile(abs, []byte(RenderHTML(r)), 0o644)
}

func FormatBytes(b int64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
