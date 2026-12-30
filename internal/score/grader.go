package score

import (
	"github.com/realsandeep1271-ui/pqc-pulse/internal/identity"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/tlsprobe"
)

// Report combines live TLS PQC probe, OAuth/JWKS/A2A identity audit, CNSA 2.0 score, and drop-in fixes.
type Report struct {
	Grade         string              `json:"grade"`
	Score         int                 `json:"score"`
	SummaryVerdict string             `json:"summaryVerdict"`
	CNSA2027Ready bool                `json:"cnsa2027TransportReady"`
	TLS           tlsprobe.ProbeResult `json:"tls"`
	Identity      identity.AuditResult `json:"identity"`
	Breakdown     []ScoreFactor       `json:"breakdown"`
	Remediations  []RemediationGuide  `json:"remediations"`
}

type ScoreFactor struct {
	Dimension string `json:"dimension"`
	Points    int    `json:"points"`
	MaxPoints int    `json:"maxPoints"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
}

type RemediationGuide struct {
	Stack   string `json:"stack"`
	Title   string `json:"title"`
	Snippet string `json:"snippet"`
}

// Evaluate grades an endpoint from A+ (100) to F (0) across Post-Quantum TLS, PKI automation, and Identity/Agent posture.
func Evaluate(tp tlsprobe.ProbeResult, id identity.AuditResult) Report {
	if !tp.Reachable {
		return Report{
			Grade:          "F",
			Score:          0,
			SummaryVerdict: "Endpoint unreachable or TLS handshake failed: " + tp.Error,
			TLS:            tp,
			Identity:       id,
		}
	}

	var factors []ScoreFactor
	total := 0

	// 1. Post-Quantum Key Exchange (50 pts)
	switch {
	case tp.IsPQCKeyExchange && !tp.HelloRetryRequested:
		total += 50
		factors = append(factors, ScoreFactor{
			Dimension: "NIST FIPS 203 Hybrid Key Exchange",
			Points:    50, MaxPoints: 50, Status: "PASS",
			Detail: "Negotiated " + tp.NegotiatedGroup + " on first flight (0-HRR penalty) — protected against Harvest-Now-Decrypt-Later.",
		})
	case tp.IsPQCKeyExchange && tp.HelloRetryRequested:
		total += 44
		factors = append(factors, ScoreFactor{
			Dimension: "NIST FIPS 203 Hybrid Key Exchange",
			Points:    44, MaxPoints: 50, Status: "PASS-HRR",
			Detail: "Negotiated " + tp.NegotiatedGroup + ", but server issued HelloRetryRequest (+1 RTT handshake latency). Prioritize X25519MLKEM768 first in server group list.",
		})
	case tp.StrictPQCSupported:
		total += 32
		factors = append(factors, ScoreFactor{
			Dimension: "NIST FIPS 203 Hybrid Key Exchange",
			Points:    32, MaxPoints: 50, Status: "WARN",
			Detail: "Server supports " + tp.StrictPQCGroup + " when forced, but prefers classical " + tp.NegotiatedGroup + " by default.",
		})
	default:
		factors = append(factors, ScoreFactor{
			Dimension: "NIST FIPS 203 Hybrid Key Exchange",
			Points:    0, MaxPoints: 50, Status: "FAIL",
			Detail: "Classical key exchange only (" + tp.NegotiatedGroup + ") — traffic is exposed to Harvest-Now-Decrypt-Later (HNDL).",
		})
	}

	// 2. TLS 1.3 & Modern AEAD Cipher (20 pts)
	if tp.TLSVersion == "TLS 1.3" {
		total += 20
		factors = append(factors, ScoreFactor{
			Dimension: "TLS 1.3 Transport & AEAD Cipher",
			Points:    20, MaxPoints: 20, Status: "PASS",
			Detail: "TLS 1.3 active with " + tp.CipherSuite + " (AES-256-GCM / ChaCha20-Poly1305 resist Grover's algorithm).",
		})
	} else {
		total += 5
		factors = append(factors, ScoreFactor{
			Dimension: "TLS 1.3 Transport & AEAD Cipher",
			Points:    5, MaxPoints: 20, Status: "FAIL",
			Detail: "Negotiated legacy " + tp.TLSVersion + " — hybrid ML-KEM requires TLS 1.3.",
		})
	}

	// 3. 100-Day PKI Certificate Automation Readiness (15 pts)
	if len(tp.Certificates) > 0 {
		leaf := tp.Certificates[0]
		if leaf.DaysRemaining <= 0 {
			factors = append(factors, ScoreFactor{
				Dimension: "100-Day PKI Lifecycle Automation",
				Points:    0, MaxPoints: 15, Status: "FAIL",
				Detail: "Leaf certificate is EXPIRED.",
			})
		} else if tp.CertAutomationReady {
			total += 15
			factors = append(factors, ScoreFactor{
				Dimension: "100-Day PKI Lifecycle Automation",
				Points:    15, MaxPoints: 15, Status: "PASS",
				Detail: "Short-lived automated PKI detected (<=100-day lifespan) — ready for upcoming 47/100-day CABF limits & PQC cert agility.",
			})
		} else {
			total += 9
			factors = append(factors, ScoreFactor{
				Dimension: "100-Day PKI Lifecycle Automation",
				Points:    9, MaxPoints: 15, Status: "WARN",
				Detail: "Long-lived certificate (>100 days lifespan) — automate ACME renewal ahead of mandatory short-lived cert mandates.",
			})
		}
	}

	// 4. Edge-to-Origin & Application Token / A2A Posture (15 pts)
	if len(id.JWKKeys) > 0 && !id.QuantumSafeTokens {
		total += 8
		factors = append(factors, ScoreFactor{
			Dimension: "OAuth / JWKS & Agentic Identity Agility",
			Points:    8, MaxPoints: 15, Status: "WARN",
			Detail: "OIDC JWKS exposes classical RSA/ECDSA signing keys (" + id.JWKSURL + ") — TLS PQC does not prevent quantum JWT signature forgery.",
		})
	} else if tp.EdgeOriginWarning != "" {
		total += 12
		factors = append(factors, ScoreFactor{
			Dimension: "Edge-to-Origin & Identity Continuity",
			Points:    12, MaxPoints: 15, Status: "INFO",
			Detail: tp.EdgeOriginWarning,
		})
	} else {
		total += 15
		factors = append(factors, ScoreFactor{
			Dimension: "Edge-to-Origin & Identity Continuity",
			Points:    15, MaxPoints: 15, Status: "PASS",
			Detail: "Direct PQC termination verified with no exposed weak JWKS endpoints.",
		})
	}

	grade := computeGrade(total, tp.IsPQCKeyExchange)
	verdict := "Quantum-Vulnerable Transport — Immediate hybrid X25519MLKEM768 upgrade recommended ahead of 2027 CNSA 2.0 milestones."
	if tp.IsPQCKeyExchange {
		verdict = "Post-Quantum Hybrid Transport Active (" + tp.NegotiatedGroupID + ") — Protected against Harvest-Now-Decrypt-Later wire capture."
	}

	return Report{
		Grade:          grade,
		Score:          total,
		SummaryVerdict: verdict,
		CNSA2027Ready:  tp.IsPQCKeyExchange && tp.TLSVersion == "TLS 1.3",
		TLS:            tp,
		Identity:       id,
		Breakdown:      factors,
		Remediations:   buildRemediations(tp),
	}
}

func computeGrade(pts int, hasPQC bool) string {
	switch {
	case hasPQC && pts >= 95:
		return "A+"
	case hasPQC && pts >= 85:
		return "A"
	case hasPQC && pts >= 75:
		return "B"
	case pts >= 60:
		return "C"
	case pts >= 40:
		return "D"
	default:
		return "F"
	}
}

func buildRemediations(tp tlsprobe.ProbeResult) []RemediationGuide {
	guides := []RemediationGuide{
		{
			Stack: "Go 1.24+ / Go 1.27 Server",
			Title: "Enable Hybrid X25519MLKEM768 & Pin TLS 1.3",
			Snippet: `tlsCfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{
        tls.X25519MLKEM768,     // RFC 10024 / NIST FIPS 203 Hybrid
        tls.SecP256r1MLKEM768,  // FIPS-compliant Hybrid Fallback
        tls.X25519,
    },
}`,
		},
		{
			Stack: "Nginx + OpenSSL 3.5+",
			Title: "Prioritize X25519MLKEM768 in TLS 1.3 Groups",
			Snippet: `ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:x25519:secp256r1;
ssl_prefer_server_ciphers on;`,
		},
		{
			Stack: "Cloudflare + Origin + AI/Agent APIs",
			Title: "Close the Edge-to-Origin & Agent JWT Quantum Gap",
			Snippet: `1. Enable Hybrid ML-KEM on your Origin ingress (Go 1.27 / Envoy / OpenSSL 3.5) so Cloudflare's Automatic Post-Quantum Origin Pulls encrypt the backend leg.
2. For OAuth/JWKS & Agent-to-Agent (A2A) tokens: enforce <= 15m TTLs today and adopt crypto-agile dual-header verification (Ed25519 + NIST FIPS 204 ML-DSA-65).`,
		},
	}
	_ = tp
	return guides
}
