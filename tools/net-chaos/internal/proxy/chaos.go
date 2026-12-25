package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ToolName    = "@toolforge/net-chaos"
	ToolVersion = "1.0.0"
)

type ChaosConfig struct {
	Preset            string  `json:"preset"`
	LatencyMs         int     `json:"latencyMs"`
	JitterMs          int     `json:"jitterMs"`
	DropRate          float64 `json:"dropRate"`          // 0.0 .. 1.0
	TimeoutRate       float64 `json:"timeoutRate"`       // 0.0 .. 1.0
	TimeoutDelayMs    int     `json:"timeoutDelayMs"`
	BandwidthKBps     int     `json:"bandwidthKbps"`     // 0 = unlimited
	Offline           bool    `json:"offline"`
	Seed              int64   `json:"seed"`
}

type MetricsSnapshot struct {
	TotalRequests    int64       `json:"totalRequests"`
	Succeeded        int64       `json:"succeeded"`
	Dropped          int64       `json:"dropped"`
	TimedOut         int64       `json:"timedOut"`
	ThrottledBytes   int64       `json:"throttledBytes"`
	AvgLatencyMs     int64       `json:"avgLatencyMs"`
	ActiveConfig     ChaosConfig `json:"activeConfig"`
}

func PresetConfig(name string) (ChaosConfig, bool) {
	switch name {
	case "clean":
		return ChaosConfig{Preset: "clean"}, true
	case "3g-flaky":
		return ChaosConfig{Preset: "3g-flaky", LatencyMs: 220, JitterMs: 350, DropRate: 0.12, BandwidthKBps: 96, Seed: 42}, true
	case "subway":
		return ChaosConfig{Preset: "subway", LatencyMs: 400, JitterMs: 800, DropRate: 0.35, TimeoutRate: 0.1, TimeoutDelayMs: 1200, BandwidthKBps: 48, Seed: 42}, true
	case "satellite":
		return ChaosConfig{Preset: "satellite", LatencyMs: 650, JitterMs: 150, DropRate: 0.05, BandwidthKBps: 180, Seed: 42}, true
	case "packet-storm":
		return ChaosConfig{Preset: "packet-storm", LatencyMs: 150, JitterMs: 500, DropRate: 0.55, TimeoutRate: 0.15, TimeoutDelayMs: 1000, BandwidthKBps: 32, Seed: 42}, true
	case "offline":
		return ChaosConfig{Preset: "offline", Offline: true, Seed: 42}, true
	default:
		return ChaosConfig{}, false
	}
}

type ChaosProxy struct {
	target  *url.URL
	reverse *httputil.ReverseProxy

	mu   sync.RWMutex
	cfg  ChaosConfig
	rng  *rand.Rand

	totalReqs      atomic.Int64
	succeededReqs  atomic.Int64
	droppedReqs    atomic.Int64
	timedOutReqs   atomic.Int64
	throttledBytes atomic.Int64
	totalLatencyMs atomic.Int64
}

func NewChaosProxy(targetURL string, cfg ChaosConfig) (*ChaosProxy, error) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid target URL %q", targetURL)
	}
	if cfg.Seed == 0 {
		cfg.Seed = 42
	}
	cp := &ChaosProxy{
		target: u,
		cfg:    cfg,
		rng:    rand.New(rand.NewSource(cfg.Seed)),
	}
	cp.reverse = httputil.NewSingleHostReverseProxy(u)
	cp.reverse.ModifyResponse = func(resp *http.Response) error {
		c := cp.GetConfig()
		if c.BandwidthKBps > 0 && resp.Body != nil {
			resp.Body = &throttledReadCloser{
				rc:          resp.Body,
				bytesPerSec: int64(c.BandwidthKBps) * 1024,
				counter:     &cp.throttledBytes,
			}
		}
		return nil
	}
	return cp, nil
}

func (cp *ChaosProxy) GetConfig() ChaosConfig {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	return cp.cfg
}

func (cp *ChaosProxy) SetConfig(cfg ChaosConfig) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cfg.Seed == 0 {
		cfg.Seed = cp.cfg.Seed
	}
	cp.cfg = cfg
}

func (cp *ChaosProxy) nextFloat() float64 {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.rng.Float64()
}

func (cp *ChaosProxy) nextIntn(n int) int {
	if n <= 0 {
		return 0
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.rng.Intn(n)
}

func (cp *ChaosProxy) Metrics() MetricsSnapshot {
	tot := cp.totalReqs.Load()
	avg := int64(0)
	if tot > 0 {
		avg = cp.totalLatencyMs.Load() / tot
	}
	return MetricsSnapshot{
		TotalRequests:  tot,
		Succeeded:      cp.succeededReqs.Load(),
		Dropped:        cp.droppedReqs.Load(),
		TimedOut:       cp.timedOutReqs.Load(),
		ThrottledBytes: cp.throttledBytes.Load(),
		AvgLatencyMs:   avg,
		ActiveConfig:   cp.GetConfig(),
	}
}

func (cp *ChaosProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	cp.totalReqs.Add(1)
	defer func() {
		cp.totalLatencyMs.Add(time.Since(start).Milliseconds())
	}()

	cfg := cp.GetConfig()

	if cfg.Offline {
		cp.droppedReqs.Add(1)
		w.Header().Set("X-NetChaos-Fault", "offline")
		http.Error(w, "NetChaos: simulated network offline", http.StatusBadGateway)
		return
	}

	// Simulate packet drop
	if cfg.DropRate > 0 && cp.nextFloat() < cfg.DropRate {
		cp.droppedReqs.Add(1)
		w.Header().Set("X-NetChaos-Fault", "packet-drop")
		http.Error(w, "NetChaos: simulated packet loss / connection drop", http.StatusServiceUnavailable)
		return
	}

	// Simulate timeout stall
	if cfg.TimeoutRate > 0 && cp.nextFloat() < cfg.TimeoutRate {
		cp.timedOutReqs.Add(1)
		delay := cfg.TimeoutDelayMs
		if delay <= 0 {
			delay = 1000
		}
		select {
		case <-time.After(time.Duration(delay) * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("X-NetChaos-Fault", "timeout")
		http.Error(w, "NetChaos: simulated upstream timeout", http.StatusGatewayTimeout)
		return
	}

	// Inject latency + jitter
	delayMs := cfg.LatencyMs + cp.nextIntn(cfg.JitterMs+1)
	if delayMs > 0 {
		select {
		case <-time.After(time.Duration(delayMs) * time.Millisecond):
		case <-r.Context().Done():
			return
		}
	}

	w.Header().Set("X-NetChaos-Injected-Ms", fmt.Sprintf("%d", delayMs))
	cp.succeededReqs.Add(1)
	cp.reverse.ServeHTTP(w, r)
}

// AdminHandler exposes live JSON metrics & live chaos config updates for the Tauri desktop GUI.
func (cp *ChaosProxy) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cp.Metrics())
	})
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost {
			var nextCfg ChaosConfig
			if err := json.NewDecoder(r.Body).Decode(&nextCfg); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			cp.SetConfig(nextCfg)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cp.GetConfig())
	})
	return mux
}

type throttledReadCloser struct {
	rc          io.ReadCloser
	bytesPerSec int64
	counter     *atomic.Int64
}

func (t *throttledReadCloser) Read(p []byte) (int, error) {
	maxChunk := int(t.bytesPerSec / 20)
	if maxChunk < 256 {
		maxChunk = 256
	}
	if len(p) > maxChunk {
		p = p[:maxChunk]
	}
	n, err := t.rc.Read(p)
	if n > 0 {
		t.counter.Add(int64(n))
		sleepNs := int64(n) * int64(time.Second) / t.bytesPerSec
		if sleepNs > 0 {
			time.Sleep(time.Duration(sleepNs))
		}
	}
	return n, err
}

func (t *throttledReadCloser) Close() error { return t.rc.Close() }
