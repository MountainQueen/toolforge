package proxy_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MountainQueen/toolforge/tools/net-chaos/internal/proxy"
)

func TestChaosProxy_InjectsLatencyDropsAndLiveAdminConfig(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("X"), 2048))
	}))
	defer upstream.Close()

	cfg := proxy.ChaosConfig{
		Preset:        "custom",
		LatencyMs:     15,
		JitterMs:      10,
		DropRate:      0.5,
		BandwidthKBps: 128,
		Seed:          7,
	}
	cp, err := proxy.NewChaosProxy(upstream.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(cp)
	defer srv.Close()

	for i := 0; i < 12; i++ {
		resp, err := http.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	m := cp.Metrics()
	if m.TotalRequests != 12 {
		t.Fatalf("expected 12 requests, got %d", m.TotalRequests)
	}
	if m.Dropped == 0 || m.Succeeded == 0 {
		t.Fatalf("expected mix of dropped (%d) and succeeded (%d) requests", m.Dropped, m.Succeeded)
	}
	if m.ThrottledBytes == 0 {
		t.Fatalf("expected bandwidth throttling to track bytes")
	}

	// Verify live admin config toggle to Offline
	admin := httptest.NewServer(cp.AdminHandler())
	defer admin.Close()
	body, _ := json.Marshal(proxy.ChaosConfig{Preset: "offline", Offline: true})
	resp, err := http.Post(admin.URL+"/config", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("admin config update failed: %v", err)
	}
	resp.Body.Close()

	offResp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	offResp.Body.Close()
	if offResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 in offline mode, got %d", offResp.StatusCode)
	}
}
