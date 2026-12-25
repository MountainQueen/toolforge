package audit

import (
	"crypto/tls"
	"fmt"
	"strings"
	"time"
)

func auditTLS(state *tls.ConnectionState, insecureSkipVerify bool) (TLSInfo, []Finding) {
	if state == nil {
		return TLSInfo{Enabled: false}, []Finding{{
			Category:       "tls",
			ID:             "tls-disabled",
			Title:          "TLS / HTTPS Encryption",
			Severity:       SeverityCritical,
			Passed:         false,
			Detail:         "Target responded over unencrypted HTTP (no TLS).",
			Recommendation: "Enable HTTPS with TLS 1.2+ / TLS 1.3 and redirect all HTTP traffic to HTTPS.",
			ScoreImpact:    25,
		}}
	}

	proto := tlsVersionName(state.Version)
	cipher := tls.CipherSuiteName(state.CipherSuite)
	info := TLSInfo{
		Enabled:             true,
		Protocol:            proto,
		CipherSuite:         cipher,
		ALPN:                state.NegotiatedProtocol,
		SelfSignedOrInvalid: insecureSkipVerify,
	}

	var findings []Finding

	// 1. Protocol version check
	switch state.Version {
	case tls.VersionTLS13:
		findings = append(findings, Finding{
			Category: "tls",
			ID:       "tls-version-ok",
			Title:    "TLS Protocol Version",
			Severity: SeverityPass,
			Passed:   true,
			Observed: proto,
			Detail:   "Modern TLS 1.3 negotiated.",
		})
	case tls.VersionTLS12:
		findings = append(findings, Finding{
			Category:       "tls",
			ID:             "tls-version-12",
			Title:          "TLS Protocol Version",
			Severity:       SeverityPass,
			Passed:         true,
			Observed:       proto,
			Detail:         "TLS 1.2 negotiated (secure, though TLS 1.3 is recommended).",
			Recommendation: "Enable TLS 1.3 alongside TLS 1.2 for improved latency and forward secrecy.",
		})
	default:
		findings = append(findings, Finding{
			Category:       "tls",
			ID:             "tls-version-deprecated",
			Title:          "TLS Protocol Version",
			Severity:       SeverityHigh,
			Passed:         false,
			Observed:       proto,
			Detail:         fmt.Sprintf("Deprecated TLS protocol negotiated (%s).", proto),
			Recommendation: "Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3.",
			ScoreImpact:    15,
		})
	}

	// 2. Cipher suite check
	upperCipher := strings.ToUpper(cipher)
	if strings.Contains(upperCipher, "RC4") || strings.Contains(upperCipher, "3DES") || strings.Contains(upperCipher, "CBC") {
		findings = append(findings, Finding{
			Category:       "tls",
			ID:             "tls-weak-cipher",
			Title:          "TLS Cipher Suite",
			Severity:       SeverityMedium,
			Passed:         false,
			Observed:       cipher,
			Detail:         "Negotiated cipher uses legacy RC4/3DES/CBC mode.",
			Recommendation: "Prefer AEAD ciphers (AES-GCM or ChaCha20-Poly1305) with ECDHE key exchange.",
			ScoreImpact:    8,
		})
	} else {
		findings = append(findings, Finding{
			Category: "tls",
			ID:       "tls-cipher-ok",
			Title:    "TLS Cipher Suite",
			Severity: SeverityPass,
			Passed:   true,
			Observed: cipher,
			Detail:   "Strong AEAD cipher suite negotiated.",
		})
	}

	// 3. Leaf certificate expiration & metadata
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		now := time.Now().UTC()
		daysLeft := int(leaf.NotAfter.Sub(now).Hours() / 24)

		info.Subject = leaf.Subject.CommonName
		info.Issuer = leaf.Issuer.CommonName
		info.DNSNames = leaf.DNSNames
		info.NotBefore = leaf.NotBefore.UTC()
		info.NotAfter = leaf.NotAfter.UTC()
		info.DaysUntilExpiry = daysLeft

		if now.After(leaf.NotAfter) {
			findings = append(findings, Finding{
				Category:       "tls",
				ID:             "tls-cert-expired",
				Title:          "TLS Certificate Validity",
				Severity:       SeverityCritical,
				Passed:         false,
				Observed:       leaf.NotAfter.UTC().Format("2006-01-02"),
				Detail:         "TLS certificate is EXPIRED.",
				Recommendation: "Renew the TLS certificate immediately (automate via ACME / Let's Encrypt).",
				ScoreImpact:    20,
			})
		} else if daysLeft <= 21 {
			findings = append(findings, Finding{
				Category:       "tls",
				ID:             "tls-cert-expiring",
				Title:          "TLS Certificate Validity",
				Severity:       SeverityMedium,
				Passed:         false,
				Observed:       fmt.Sprintf("%d days remaining (expires %s)", daysLeft, leaf.NotAfter.UTC().Format("2006-01-02")),
				Detail:         "TLS certificate expires soon.",
				Recommendation: "Verify automatic renewal is active so the certificate does not lapse.",
				ScoreImpact:    5,
			})
		} else {
			findings = append(findings, Finding{
				Category: "tls",
				ID:       "tls-cert-ok",
				Title:    "TLS Certificate Validity",
				Severity: SeverityPass,
				Passed:   true,
				Observed: fmt.Sprintf("CN=%s, Issuer=%s (%d days left)", info.Subject, info.Issuer, daysLeft),
				Detail:   "Certificate is valid and well within its lifetime.",
			})
		}
	}

	return info, findings
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("Unknown (0x%04x)", v)
	}
}
