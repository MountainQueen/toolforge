package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/MountainQueen/toolforge/tools/net-chaos/internal/proxy"
)

func main() {
	var (
		listenAddr = flag.String("listen", "127.0.0.1:8888", "Proxy listen address")
		adminAddr  = flag.String("admin", "127.0.0.1:8889", "Control & metrics API address for Tauri GUI")
		targetURL  = flag.String("target", "", "Upstream target URL (e.g. http://127.0.0.1:3000)")
		preset     = flag.String("preset", "3g-flaky", "Preset: clean | 3g-flaky | subway | satellite | packet-storm | offline")
		latencyMs  = flag.Int("latency", -1, "Override base latency in ms")
		jitterMs   = flag.Int("jitter", -1, "Override random jitter in ms")
		dropRate   = flag.Float64("drop", -1, "Override packet drop probability (0.0..1.0)")
		bwKbps     = flag.Int("bandwidth", -1, "Override bandwidth limit in KB/s (0 = unlimited)")
		demoMode   = flag.Bool("demo", false, "Run local self-contained chaos proxy simulation & print telemetry")
		showVer    = flag.Bool("version", false, "Print version")
	)

	flag.Parse()
	if *showVer {
		fmt.Println(proxy.ToolVersion)
		return
	}

	cfg, ok := proxy.PresetConfig(*preset)
	if !ok {
		fmt.Fprintf(os.Stderr, "[net-chaos] Unknown preset %q\n", *preset)
		os.Exit(2)
	}
	if *latencyMs >= 0 {
		cfg.LatencyMs = *latencyMs
	}
	if *jitterMs >= 0 {
		cfg.JitterMs = *jitterMs
	}
	if *dropRate >= 0 {
		cfg.DropRate = *dropRate
	}
	if *bwKbps >= 0 {
		cfg.BandwidthKBps = *bwKbps
	}

	if *demoMode {
		runDemo(cfg)
		return
	}

	if *targetURL == "" {
		fmt.Fprintf(os.Stderr, "NetChaos v%s — pass --target http://127.0.0.1:3000 or --demo\n", proxy.ToolVersion)
		flag.Usage()
		os.Exit(2)
	}

	cp, err := proxy.NewChaosProxy(*targetURL, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[net-chaos] Error: %v\n", err)
		os.Exit(1)
	}

	go func() {
		fmt.Fprintf(os.Stderr, "[net-chaos] Admin API listening on http://%s (/metrics, /config)\n", *adminAddr)
		_ = http.ListenAndServe(*adminAddr, cp.AdminHandler())
	}()

	fmt.Fprintf(os.Stderr, "[net-chaos] Chaos Proxy listening on http://%s -> %s (preset=%s)\n", *listenAddr, *targetURL, cfg.Preset)
	if err := http.ListenAndServe(*listenAddr, cp); err != nil {
		fmt.Fprintf(os.Stderr, "[net-chaos] Server error: %v\n", err)
		os.Exit(1)
	}
}

func runDemo(cfg proxy.ChaosConfig) {
	// Use crisp fast timings for demo readability
	if cfg.LatencyMs > 120 {
		cfg.LatencyMs = 60
		cfg.JitterMs = 90
	}
	if cfg.DropRate == 0 {
		cfg.DropRate = 0.25
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","payload":"hello-from-upstream"}`))
	}))
	defer upstream.Close()

	cp, err := proxy.NewChaosProxy(upstream.URL, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "demo error: %v\n", err)
		os.Exit(1)
	}
	chaosSrv := httptest.NewServer(cp)
	defer chaosSrv.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	fmt.Printf("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n")
	fmt.Printf("  NetChaos v%s — Live Proxy Simulation (%s)\n", proxy.ToolVersion, cfg.Preset)
	fmt.Printf("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n")
	for i := 1; i <= 10; i++ {
		t0 := time.Now()
		resp, err := client.Get(chaosSrv.URL + fmt.Sprintf("/api/items/%d", i))
		ms := time.Since(t0).Milliseconds()
		if err != nil {
			fmt.Printf("  #%02d  ERR   (%3dms)  %v\n", i, ms, err)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		fault := resp.Header.Get("X-NetChaos-Fault")
		if fault == "" {
			fault = "ok"
		}
		fmt.Printf("  #%02d  HTTP %d  (%3dms)  [%s]\n", i, resp.StatusCode, ms, fault)
	}

	m := cp.Metrics()
	b, _ := json.MarshalIndent(m, "  ", "  ")
	fmt.Printf("\n  Telemetry Summary:\n  %s\n", string(b))
	fmt.Printf("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n")
}
