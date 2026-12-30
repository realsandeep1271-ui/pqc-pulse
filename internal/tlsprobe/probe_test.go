package tlsprobe_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/realsandeep1271-ui/pqc-pulse/internal/identity"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/score"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/tlsprobe"
)

func generateShortLivedCert(t *testing.T, days int) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa keygen: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startCustomTLSServer(t *testing.T, curves []tls.CurveID, mux http.Handler) string {
	t.Helper()
	cert := generateShortLivedCert(t, 60) // 60-day automated PKI compliant (<100d)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestProbeHybridX25519MLKEM768VsClassical(t *testing.T) {
	mux := http.NewServeMux()
	var baseURL string
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                baseURL,
			"jwks_uri":                              baseURL + "/.well-known/jwks.json",
			"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kty": "RSA", "kid": "auth-rsa-2026", "alg": "RS256", "use": "sig"},
			},
		})
	})
	mux.HandleFunc("/.well-known/agent.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":    "fintech-settlement-agent",
			"version": "1.0",
			"authentication": map[string]any{
				"schemes": []string{"Bearer"},
			},
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// 1. Hybrid Post-Quantum Server (X25519MLKEM768 / 0x11EC)
	baseURL = startCustomTLSServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, mux)
	ctx := context.Background()

	pqcRes := tlsprobe.Probe(ctx, baseURL, tlsprobe.ProbeOptions{
		Timeout:            4 * time.Second,
		InsecureSkipVerify: true,
	})
	if !pqcRes.Reachable {
		t.Fatalf("expected reachable PQC server, got error: %s", pqcRes.Error)
	}
	if !pqcRes.IsPQCKeyExchange || pqcRes.NegotiatedGroupID != "0x11EC" {
		t.Fatalf("expected 0x11EC X25519MLKEM768 negotiation, got %s (%s)", pqcRes.NegotiatedGroup, pqcRes.NegotiatedGroupID)
	}
	if !pqcRes.CertAutomationReady {
		t.Errorf("expected 60-day cert to pass 100-day PKI automation check")
	}

	idRes := identity.Audit(ctx, baseURL, 4*time.Second, true)
	if !idRes.OIDCDiscovered || len(idRes.JWKKeys) != 1 || idRes.QuantumSafeTokens {
		t.Fatalf("expected classical RS256 JWKS finding, got: %+v", idRes)
	}
	if !idRes.A2AAgentCardFound || idRes.A2AAgentName != "fintech-settlement-agent" {
		t.Fatalf("expected A2A agent card discovery, got: %+v", idRes)
	}

	rep := score.Evaluate(pqcRes, idRes)
	if rep.Grade != "A" && rep.Grade != "A+" {
		t.Fatalf("expected Grade A/A+ for hybrid ML-KEM server, got %s (%d)", rep.Grade, rep.Score)
	}

	// 2. Classical-Only Server (X25519 only — HNDL Vulnerable)
	classicalURL := startCustomTLSServer(t, []tls.CurveID{tls.X25519}, http.NewServeMux())
	classRes := tlsprobe.Probe(ctx, classicalURL, tlsprobe.ProbeOptions{
		Timeout:            4 * time.Second,
		InsecureSkipVerify: true,
	})
	if !classRes.Reachable {
		t.Fatalf("expected reachable classical server, got: %s", classRes.Error)
	}
	if classRes.IsPQCKeyExchange || classRes.StrictPQCSupported {
		t.Fatalf("expected classical server NOT to negotiate PQC, got %s", classRes.NegotiatedGroup)
	}
	classRep := score.Evaluate(classRes, identity.AuditResult{})
	if classRep.CNSA2027Ready {
		t.Fatalf("classical X25519 server must not be marked CNSA 2027 ready")
	}
}
