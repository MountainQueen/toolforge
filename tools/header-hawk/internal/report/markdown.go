package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/MountainQueen/toolforge/tools/header-hawk/internal/audit"
)

func RenderMarkdown(reports []*audit.TargetReport) string {
	var sb strings.Builder
	sb.WriteString("# HeaderHawk Security Audit Report\n\n")
	for _, r := range reports {
		sb.WriteString(fmt.Sprintf("## `%s` — **%d/100 (Grade %s)**\n\n", r.FinalURL, r.Score, r.Grade))
		sb.WriteString(fmt.Sprintf("- **HTTP Status:** `%d` (%d ms)\n", r.StatusCode, r.DurationMs))
		if r.TLS.Enabled {
			sb.WriteString(fmt.Sprintf("- **TLS:** `%s` / `%s` (expires in %d days)\n", r.TLS.Protocol, r.TLS.CipherSuite, r.TLS.DaysUntilExpiry))
		} else {
			sb.WriteString("- **TLS:** None (HTTP)\n")
		}
		sb.WriteString("\n| Severity | Category | Check | Detail |\n| :--- | :--- | :--- | :--- |\n")
		for _, f := range r.Findings {
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | %s | %s |\n", strings.ToUpper(string(f.Severity)), f.Category, f.Title, f.Detail))
		}
		if len(r.Recommendations) > 0 {
			sb.WriteString("\n### Recommendations\n\n")
			for _, rec := range r.Recommendations {
				sb.WriteString("- " + rec + "\n")
			}
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

func WriteMarkdown(reports []*audit.TargetReport, filePath string) (string, error) {
	abs, err := filepath.Abs(filePath)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(abs, []byte(RenderMarkdown(reports)), 0o644); err != nil {
		return "", err
	}
	return abs, nil
}
