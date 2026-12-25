package demo

import (
	"net/http"
	"net/http/httptest"
)

type DemoServers struct {
	HardenedURL   string
	VulnerableURL string
	Close         func()
}

// StartLocalServers spins up two local HTTPS test servers:
// 1) a properly hardened site (A+)
// 2) a misconfigured site with missing headers, weak CSP, reflected CORS+credentials, and weak cookies.
func StartLocalServers() *DemoServers {
	hardened := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		http.SetCookie(w, &http.Cookie{
			Name:     "__Host-session",
			Value:    "demo-token",
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<h1>Hardened Site</h1>"))
	}))

	vulnerable := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Intentionally misconfigured headers for demo/testing
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Content-Security-Policy", "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'")
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "auth_session",
			Value:    "weak-cookie",
			Path:     "/",
			Secure:   false,
			HttpOnly: false,
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<h1>Misconfigured Demo Site</h1>"))
	}))

	return &DemoServers{
		HardenedURL:   hardened.URL,
		VulnerableURL: vulnerable.URL,
		Close: func() {
			hardened.Close()
			vulnerable.Close()
		},
	}
}
