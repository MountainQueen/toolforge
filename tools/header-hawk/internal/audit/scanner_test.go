package audit_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MountainQueen/toolforge/tools/header-hawk/internal/audit"
	"github.com/MountainQueen/toolforge/tools/header-hawk/internal/demo"
	"github.com/MountainQueen/toolforge/tools/header-hawk/internal/report"
)

func TestScanURL_HardenedVsVulnerableServers(t *testing.T) {
	srv := demo.StartLocalServers()
	defer srv.Close()

	opts := audit.DefaultScanOptions()
	opts.InsecureTLS = true

	hardenedReport, err := audit.ScanURL(context.Background(), srv.HardenedURL, opts)
	if err != nil {
		t.Fatalf("hardened scan failed: %v", err)
	}

	vulnReport, err := audit.ScanURL(context.Background(), srv.VulnerableURL, opts)
	if err != nil {
		t.Fatalf("vulnerable scan failed: %v", err)
	}

	if hardenedReport.Score < 95 {
		t.Fatalf("expected hardened server score >= 95, got %d (%s)", hardenedReport.Score, hardenedReport.Grade)
	}
	if !hardenedReport.TLS.Enabled {
		t.Fatalf("expected TLS enabled on hardened server")
	}

	if vulnReport.Score >= hardenedReport.Score {
		t.Fatalf("expected vulnerable score (%d) < hardened score (%d)", vulnReport.Score, hardenedReport.Score)
	}
	if !vulnReport.CORS.ReflectedProbe {
		t.Fatalf("expected CORS arbitrary origin reflection to be detected")
	}
	if !vulnReport.CORS.AllowsNullOrigin {
		t.Fatalf("expected CORS null origin to be detected")
	}

	hasUnsafeCSP := false
	hasWeakCookie := false
	hasInfoLeak := false
	for _, f := range vulnReport.Findings {
		if f.ID == "csp-unsafe-script-src" && !f.Passed {
			hasUnsafeCSP = true
		}
		if strings.HasPrefix(f.ID, "cookie-weak-") && !f.Passed {
			hasWeakCookie = true
		}
		if f.ID == "info-leak-headers" && !f.Passed {
			hasInfoLeak = true
		}
	}
	if !hasUnsafeCSP {
		t.Fatalf("expected csp-unsafe-script-src finding")
	}
	if !hasWeakCookie {
		t.Fatalf("expected weak cookie finding")
	}
	if !hasInfoLeak {
		t.Fatalf("expected server/stack info leak finding")
	}

	// Verify JSON, HTML, and Markdown writers
	tmpDir := t.TempDir()
	reports := []*audit.TargetReport{hardenedReport, vulnReport}

	jsonPath, err := report.WriteJSON(reports, filepath.Join(tmpDir, "out.json"))
	if err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	htmlPath, err := report.WriteHTML(reports, filepath.Join(tmpDir, "out.html"))
	if err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}
	mdPath, err := report.WriteMarkdown(reports, filepath.Join(tmpDir, "out.md"))
	if err != nil {
		t.Fatalf("WriteMarkdown failed: %v", err)
	}

	for _, p := range []string{jsonPath, htmlPath, mdPath} {
		data, readErr := os.ReadFile(p)
		if readErr != nil || len(data) == 0 {
			t.Fatalf("expected non-empty report at %s", p)
		}
	}
}

func TestNormalizeTargetURL(t *testing.T) {
	got, err := audit.NormalizeTargetURL("example.com")
	if err != nil || got != "https://example.com" {
		t.Fatalf("expected https://example.com, got %q (err=%v)", got, err)
	}
}
