package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/realsandeep1271-ui/pqc-pulse/internal/cbom"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/identity"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/score"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/tlsprobe"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/vault"
)

//go:embed ui/index.html
var dashboardHTML []byte

// Config controls the embedded PQC-Pulse HTTP server & SSRF boundaries.
type Config struct {
	Addr         string
	SafeScanRoot string
	AllowPrivate bool
}

// NewHandler wires the embedded Web Scorecard UI and JSON API endpoints with SSRF protection.
func NewHandler(cfg Config) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		_, _ = w.Write(dashboardHTML)
	})

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"service":   "pqc-pulse",
			"version":   "1.0.0",
			"goVersion": runtime.Version(),
			"pqcGroups": []string{"X25519MLKEM768 (0x11EC)", "SecP256r1MLKEM768 (0x11EB)", "SecP384r1MLKEM1024 (0x11ED)", "MLKEM1024 (0x0202)"},
		})
	})

	mux.HandleFunc("POST /api/probe", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Target string `json:"target"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		host, _, baseURL, err := tlsprobe.NormalizeTarget(req.Target)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		// SSRF Defense: Resolve DNS and block loopback, RFC1918, link-local, and cloud IMDS (169.254.169.254)
		if !cfg.AllowPrivate {
			if err := validatePublicHost(r.Context(), host); err != nil {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "SSRF Guard: " + err.Error()})
				return
			}
		}

		ctx, cancel := context.WithTimeout(r.Context(), 14*time.Second)
		defer cancel()

		tp := tlsprobe.Probe(ctx, req.Target, tlsprobe.ProbeOptions{Timeout: 7 * time.Second})
		id := identity.Audit(ctx, baseURL, 5*time.Second, false)
		rep := score.Evaluate(tp, id)
		writeJSON(w, http.StatusOK, rep)
	})

	mux.HandleFunc("POST /api/scan-repo", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ShelfLifeYears int `json:"shelfLifeYears"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)

		root := cfg.SafeScanRoot
		if root == "" {
			root = "."
		}
		cleanRoot, err := filepath.Abs(root)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		sum, err := cbom.ScanDirectory(cleanRoot, cbom.MoscaParams{
			ShelfLifeYears: req.ShelfLifeYears,
			MigrationYears: 2,
			CRQCHorizon:    6,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"summary":   sum,
			"cyclonedx": cbom.ToCycloneDX(sum),
		})
	})

	mux.HandleFunc("POST /api/vault-demo", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Payload string `json:"payload"`
			AAD     string `json:"aad"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		if strings.TrimSpace(req.Payload) == "" {
			req.Payload = "RAG Vector Chunk #42: Customer SSN & Proprietary LLM Prompt Context"
		}
		if strings.TrimSpace(req.AAD) == "" {
			req.AAD = "tenant:enterprise-prod|agent:rag-indexer-01"
		}

		dk, ekBytes, err := vault.GenerateKeyPair768()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		env, err := vault.Seal(ekBytes, []byte(req.Payload), []byte(req.AAD))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		opened, err := vault.Open(dk, env, []byte(req.AAD))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		bench, err := vault.RunBenchmark(150)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"envelope":          env,
			"decryptedVerified": string(opened) == req.Payload,
			"decryptedPreview":  string(opened),
			"benchmark":         bench,
		})
	})

	return mux
}

func validatePublicHost(ctx context.Context, host string) error {
	resCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIPAddr(resCtx, host)
	if err != nil {
		return fmt.Errorf("DNS lookup failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IP records for %q", host)
	}
	for _, ipAddr := range ips {
		ip := ipAddr.IP
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("target %q resolves to non-public IP %s (use CLI or --allow-private for internal VPC targets)", host, ip.String())
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
