package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/MountainQueen/toolforge/tools/header-hawk/internal/audit"
	"github.com/MountainQueen/toolforge/tools/header-hawk/internal/demo"
	"github.com/MountainQueen/toolforge/tools/header-hawk/internal/report"
)

func main() {
	var (
		timeoutSec      = flag.Int("timeout", 10, "HTTP request timeout in seconds")
		followRedirects = flag.Bool("follow-redirects", true, "Follow HTTP redirects")
		insecureTLS     = flag.Bool("insecure", false, "Skip TLS certificate chain verification (for local/staging self-signed certs)")
		probeOrigin     = flag.String("origin", "https://evil-cors-probe.invalid", "Untrusted Origin header used for CORS reflection testing")
		jsonOut         = flag.String("json", "", "Write JSON report to file")
		htmlOut         = flag.String("html", "", "Write standalone HTML report to file")
		mdOut           = flag.String("md", "", "Write Markdown report to file")
		failUnder       = flag.Int("fail-under", -1, "Exit with code 1 if any target scores below this threshold (0..100)")
		noColor         = flag.Bool("no-color", false, "Disable ANSI terminal colors")
		demoMode        = flag.Bool("demo", false, "Spin up local hardened & misconfigured HTTPS demo servers and audit both")
		showVersion     = flag.Bool("version", false, "Print version")
	)

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `HeaderHawk v%s (ToolForge — Go CLI)
Audits HTTP security headers, CSP, CORS, cookie flags, and TLS configuration
for websites you own/manage and produces actionable fix recommendations.

USAGE:
  header-hawk [flags] <url> [url2 ...]
  header-hawk --demo [--html report.html] [--json report.json]

FLAGS:
`, audit.ToolVersion)
		flag.PrintDefaults()
	}

	flag.Parse()

	if *showVersion {
		fmt.Println(audit.ToolVersion)
		return
	}

	opts := audit.ScanOptions{
		Timeout:         time.Duration(*timeoutSec) * time.Second,
		FollowRedirects: *followRedirects,
		InsecureTLS:     *insecureTLS,
		ProbeOrigin:     *probeOrigin,
	}

	var targets []string
	if *demoMode {
		srv := demo.StartLocalServers()
		defer srv.Close()
		opts.InsecureTLS = true // httptest uses ephemeral self-signed local cert
		targets = []string{srv.HardenedURL, srv.VulnerableURL}
	} else {
		targets = flag.Args()
	}

	if len(targets) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	ctx := context.Background()
	reports := make([]*audit.TargetReport, len(targets))
	errs := make([]error, len(targets))

	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, url string) {
			defer wg.Done()
			r, err := audit.ScanURL(ctx, url, opts)
			reports[idx] = r
			errs[idx] = err
		}(i, target)
	}
	wg.Wait()

	var okReports []*audit.TargetReport
	hadError := false
	for i, err := range errs {
		if err != nil {
			fmt.Fprintf(os.Stderr, "[header-hawk] Error auditing %s: %v\n", targets[i], err)
			hadError = true
			continue
		}
		okReports = append(okReports, reports[i])
		fmt.Print(report.FormatConsole(reports[i], !*noColor))
	}

	if len(okReports) == 0 {
		os.Exit(1)
	}

	if *jsonOut != "" {
		if p, err := report.WriteJSON(okReports, *jsonOut); err != nil {
			fmt.Fprintf(os.Stderr, "[header-hawk] Failed writing JSON: %v\n", err)
			hadError = true
		} else {
			fmt.Fprintf(os.Stderr, "  [header-hawk] JSON report saved to %s\n", p)
		}
	}
	if *htmlOut != "" {
		if p, err := report.WriteHTML(okReports, *htmlOut); err != nil {
			fmt.Fprintf(os.Stderr, "[header-hawk] Failed writing HTML: %v\n", err)
			hadError = true
		} else {
			fmt.Fprintf(os.Stderr, "  [header-hawk] HTML report saved to %s\n", p)
		}
	}
	if *mdOut != "" {
		if p, err := report.WriteMarkdown(okReports, *mdOut); err != nil {
			fmt.Fprintf(os.Stderr, "[header-hawk] Failed writing Markdown: %v\n", err)
			hadError = true
		} else {
			fmt.Fprintf(os.Stderr, "  [header-hawk] Markdown report saved to %s\n", p)
		}
	}

	if *failUnder >= 0 {
		for _, r := range okReports {
			if r.Score < *failUnder {
				fmt.Fprintf(os.Stderr, "[header-hawk] CI gate failed: %s scored %d (< %d)\n", r.FinalURL, r.Score, *failUnder)
				os.Exit(1)
			}
		}
	}
	if hadError {
		os.Exit(1)
	}
}
