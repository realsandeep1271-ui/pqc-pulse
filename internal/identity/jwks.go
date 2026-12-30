package identity

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// AuditResult reports application-layer Non-Human Identity (NHI), OAuth/OIDC JWKS,
// and Agent-to-Agent (A2A) cryptographic posture against quantum forgery and OWASP ASI03/ASI07.
type AuditResult struct {
	BaseURL             string       `json:"baseUrl"`
	OIDCDiscovered      bool         `json:"oidcDiscovered"`
	JWKSURL             string       `json:"jwksUrl,omitempty"`
	SigningAlgsDeclared []string     `json:"signingAlgsDeclared,omitempty"`
	JWKKeys             []JWKFinding `json:"jwkKeys,omitempty"`
	A2AAgentCardFound   bool         `json:"a2aAgentCardFound"`
	A2AAgentName        string       `json:"a2aAgentName,omitempty"`
	A2AAuthSchemes      []string     `json:"a2aAuthSchemes,omitempty"`
	QuantumSafeTokens   bool         `json:"quantumSafeTokens"`
	Findings            []string     `json:"findings"`
}

// JWKFinding captures an individual JSON Web Key from a JWKS endpoint.
type JWKFinding struct {
	KeyID       string `json:"kid"`
	KeyType     string `json:"kty"`
	Algorithm   string `json:"alg"`
	Curve       string `json:"crv,omitempty"`
	QuantumSafe bool   `json:"quantumSafe"`
	RiskNote    string `json:"riskNote"`
}

type oidcConfig struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

type jwksDoc struct {
	Keys []struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		Alg string `json:"alg"`
		Crv string `json:"crv"`
		Use string `json:"use"`
	} `json:"keys"`
}

type a2aCard struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Authentication struct {
		Schemes []string `json:"schemes"`
	} `json:"authentication"`
}

// Audit inspects OAuth/OIDC discovery, JWKS public signing keys, and A2A Agent Cards on a target origin.
func Audit(ctx context.Context, baseURL string, timeout time.Duration, insecureSkipVerify bool) AuditResult {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	base := strings.TrimRight(baseURL, "/")
	out := AuditResult{BaseURL: base}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecureSkipVerify},
		},
	}

	// 1. Check OIDC /.well-known/openid-configuration
	var cfg oidcConfig
	if fetchJSON(ctx, client, base+"/.well-known/openid-configuration", &cfg) && cfg.JWKSURI != "" {
		out.OIDCDiscovered = true
		out.JWKSURL = cfg.JWKSURI
		out.SigningAlgsDeclared = cfg.IDTokenSigningAlgValuesSupported
	} else {
		// Fallback direct /.well-known/jwks.json check
		var direct jwksDoc
		if fetchJSON(ctx, client, base+"/.well-known/jwks.json", &direct) && len(direct.Keys) > 0 {
			out.JWKSURL = base + "/.well-known/jwks.json"
			parseJWKS(direct, &out)
		}
	}

	if out.JWKSURL != "" && len(out.JWKKeys) == 0 {
		var doc jwksDoc
		if fetchJSON(ctx, client, out.JWKSURL, &doc) {
			parseJWKS(doc, &out)
		}
	}

	// 2. Check Agent-to-Agent (A2A) /.well-known/agent.json discovery (OWASP Agentic ASI07)
	var card a2aCard
	if fetchJSON(ctx, client, base+"/.well-known/agent.json", &card) && card.Name != "" {
		out.A2AAgentCardFound = true
		out.A2AAgentName = card.Name
		out.A2AAuthSchemes = card.Authentication.Schemes
		out.Findings = append(out.Findings, fmt.Sprintf(
			"OWASP ASI07 (A2A Protocol): Discovered live A2A Agent Card %q (schemes: %v) — verify inter-agent messages use short-lived mTLS or hybrid Ed25519+ML-DSA attestation rather than static bearer keys.",
			card.Name, card.Authentication.Schemes,
		))
	}

	// Summarize token quantum safety
	if len(out.JWKKeys) > 0 {
		allSafe := true
		for _, k := range out.JWKKeys {
			if !k.QuantumSafe {
				allSafe = false
				break
			}
		}
		out.QuantumSafeTokens = allSafe
		if !allSafe {
			out.Findings = append(out.Findings,
				"Application-Layer Token Gap (OWASP NHI / ASI03): Even if TLS uses X25519MLKEM768, JWKS publishes classical RSA/ECDSA/EdDSA signing keys. Plan crypto-agility for NIST FIPS 204 ML-DSA JOSE/COSE signatures and enforce <=60m short-lived tokens.",
			)
		}
	} else {
		out.Findings = append(out.Findings,
			"No public OIDC/JWKS or A2A agent card exposed at root well-known paths (verify internal API gateways & service-account JWT issuers separately via `pqc-pulse scan-repo`).",
		)
	}

	return out
}

func parseJWKS(doc jwksDoc, out *AuditResult) {
	for _, k := range doc.Keys {
		algUpper := strings.ToUpper(k.Alg)
		ktyUpper := strings.ToUpper(k.Kty)
		isPQ := strings.Contains(algUpper, "ML-DSA") || strings.Contains(algUpper, "DILITHIUM") || strings.Contains(algUpper, "SLH-DSA")
		note := "NIST FIPS 204 / 205 Post-Quantum signature key"
		if !isPQ {
			note = fmt.Sprintf("Classical %s/%s (%s) — vulnerable to quantum key recovery (Shor's algorithm); enforce short token TTL & crypto-agile key rotation", ktyUpper, algUpper, k.Crv)
		}
		out.JWKKeys = append(out.JWKKeys, JWKFinding{
			KeyID:       k.Kid,
			KeyType:     k.Kty,
			Algorithm:   k.Alg,
			Curve:       k.Crv,
			QuantumSafe: isPQ,
			RiskNote:    note,
		})
	}
}

func fetchJSON(ctx context.Context, client *http.Client, targetURL string, dest any) bool {
	reqCtx, cancel := context.WithTimeout(ctx, client.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "PQC-Pulse-Auditor/1.0")
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return false
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return false
	}
	return json.Unmarshal(body, dest) == nil
}
