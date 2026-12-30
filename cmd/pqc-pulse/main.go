package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/realsandeep1271-ui/pqc-pulse/internal/cbom"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/identity"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/score"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/server"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/tlsprobe"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/vault"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "probe":
		runProbeCmd(os.Args[2:])
	case "scan":
		runScanCmd(os.Args[2:])
	case "bench-kem":
		runBenchCmd(os.Args[2:])
	case "serve":
		runServeCmd(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`PQC-Pulse v1.0.0 — Full-Stack Post-Quantum, Cloud & Agentic API Readiness Auditor (Go 1.27)

Usage:
  pqc-pulse probe <domain-or-url> [--json] [--timeout 8s]
      Audit live TLS 1.3 X25519MLKEM768 (0x11EC) wire handshakes, 100-day PKI, Edge-vs-Origin & OIDC/A2A tokens.

  pqc-pulse scan <repo-dir> [--cbom cbom.json] [--sarif pqc.sarif] [--shelf-life 10] [--fail-on-critical]
      Scan Go AST, Python, JS/TS, & Cloud IaC to output OWASP CycloneDX v1.6 CBOM & Mosca HNDL risk scores.

  pqc-pulse bench-kem [--iter 300]
      Benchmark native Go 1.27 NIST FIPS 203 ML-KEM-768 + AES-256-GCM envelope encapsulation.

  pqc-pulse serve [--addr 127.0.0.1:8090] [--scan-root .]
      Launch the interactive PQC-Pulse Web Scorecard & CBOM Dashboard.`)
}

func runProbeCmd(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	timeout := fs.Duration("timeout", 8*time.Second, "Per-pass network timeout")
	insecure := fs.Bool("insecure", false, "Skip X.509 chain verification (testing only)")
	_ = fs.Parse(reorderArgs(args, map[string]bool{"json": true, "insecure": true}))

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Error: target domain or URL required (e.g. `pqc-pulse probe cloudflare.com`)")
		os.Exit(1)
	}
	target := fs.Arg(0)
	_, _, baseURL, err := tlsprobe.NormalizeTarget(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid target: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), (*timeout)*3)
	defer cancel()

	tp := tlsprobe.Probe(ctx, target, tlsprobe.ProbeOptions{Timeout: *timeout, InsecureSkipVerify: *insecure})
	id := identity.Audit(ctx, baseURL, *timeout, *insecure)
	rep := score.Evaluate(tp, id)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}

	fmt.Printf("\n=== PQC-PULSE WIRE & IDENTITY AUDIT: %s:%s ===\n", tp.Host, tp.Port)
	if !tp.Reachable {
		fmt.Printf("Status         : UNREACHABLE (%s)\n", tp.Error)
		os.Exit(2)
	}
	fmt.Printf("Readiness Grade: %s (%d / 100) | CNSA 2.0 Transport Ready: %v\n", rep.Grade, rep.Score, rep.CNSA2027Ready)
	fmt.Printf("Verdict        : %s\n", rep.SummaryVerdict)
	fmt.Printf("TLS & Cipher   : %s | %s | ALPN: %s\n", tp.TLSVersion, tp.CipherSuite, tp.ALPN)
	fmt.Printf("Key Exchange   : %s [%s] (HRR Penalty: %v)\n", tp.NegotiatedGroup, tp.NegotiatedGroupID, tp.HelloRetryRequested)
	fmt.Printf("Handshake Time : %.2f ms (Classical Baseline: %.2f ms | Delta: %+.2f ms)\n", tp.HandshakeMs, tp.ClassicalBaselineMs, tp.PQCLatencyDeltaMs)
	fmt.Printf("MTU Risk       : %s\n", tp.MTUFragmentRisk)
	if tp.EdgeProvider != "" {
		fmt.Printf("Edge CDN       : %s\n", tp.EdgeProvider)
	}
	if tp.EdgeOriginWarning != "" {
		fmt.Printf("Origin Gap     : %s\n", tp.EdgeOriginWarning)
	}
	if len(tp.Certificates) > 0 {
		leaf := tp.Certificates[0]
		fmt.Printf("Leaf Cert      : %s | %s | Lifespan: %dd (%dd left)\n", leaf.Subject, leaf.KeySizeOrCurve, leaf.LifespanDays, leaf.DaysRemaining)
	}
	if len(id.JWKKeys) > 0 {
		fmt.Printf("OIDC JWKS Keys : %d key(s) at %s (Quantum-Safe: %v)\n", len(id.JWKKeys), id.JWKSURL, id.QuantumSafeTokens)
	}
	fmt.Println("\nScore Breakdown:")
	for _, b := range rep.Breakdown {
		fmt.Printf("  [%s] %-40s %2d/%2d — %s\n", b.Status, b.Dimension, b.Points, b.MaxPoints, b.Detail)
	}
	fmt.Println()
}

func runScanCmd(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	cbomOut := fs.String("cbom", "", "Write OWASP CycloneDX v1.6 CBOM JSON to file")
	sarifOut := fs.String("sarif", "", "Write GitHub Code Scanning SARIF v2.1.0 to file")
	shelfLife := fs.Int("shelf-life", 10, "Confidentiality shelf-life in years (Mosca X parameter)")
	migrationYrs := fs.Int("migration-years", 2, "Estimated migration duration in years (Mosca Y parameter)")
	crqcHorizon := fs.Int("crqc-horizon", 6, "Planning years to CRQC (Mosca Z parameter)")
	failCrit := fs.Bool("fail-on-critical", false, "Exit code 1 if HNDL-CRITICAL findings exist")
	_ = fs.Parse(reorderArgs(args, map[string]bool{"fail-on-critical": true}))

	dir := "."
	if fs.NArg() >= 1 {
		dir = fs.Arg(0)
	}

	sum, err := cbom.ScanDirectory(dir, cbom.MoscaParams{
		ShelfLifeYears: *shelfLife,
		MigrationYears: *migrationYrs,
		CRQCHorizon:    *crqcHorizon,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\n=== PQC-PULSE REPOSITORY CBOM SCAN (%s) ===\n", dir)
	fmt.Printf("Files Scanned : %d | Total Crypto Assets: %d\n", sum.FilesScanned, sum.TotalFindings)
	fmt.Printf("HNDL-Critical : %d | Quantum-Vulnerable : %d | Verified Quantum-Safe: %d\n",
		sum.HNDLCritical, sum.QuantumVulnerable, sum.QuantumSafe)
	fmt.Printf("Mosca Window  : X(%dy) + Y(%dy) > Z(%dy) => Urgent HNDL Breach: %v\n\n",
		sum.Mosca.ShelfLifeYears, sum.Mosca.MigrationYears, sum.Mosca.CRQCHorizon, sum.MoscaBreached)

	for _, f := range sum.Findings {
		fmt.Printf("  %-8s [%-16s] %s:%d — %s (NIST PQ L%d)\n",
			f.ID, f.HNDLPriority, f.File, f.Line, f.Algorithm, f.NISTQuantumSecurityLevel)
	}

	if *cbomOut != "" {
		doc := cbom.ToCycloneDX(sum)
		if err := writeFormattedJSON(*cbomOut, doc); err != nil {
			fmt.Fprintf(os.Stderr, "Failed writing CBOM: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n[+] Wrote OWASP CycloneDX v1.6 CBOM -> %s\n", *cbomOut)
	}
	if *sarifOut != "" {
		doc := cbom.ToSARIF(sum)
		if err := writeFormattedJSON(*sarifOut, doc); err != nil {
			fmt.Fprintf(os.Stderr, "Failed writing SARIF: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Wrote SARIF v2.1.0 report       -> %s\n", *sarifOut)
	}

	if *failCrit && sum.HNDLCritical > 0 {
		os.Exit(1)
	}
}

func runBenchCmd(args []string) {
	fs := flag.NewFlagSet("bench-kem", flag.ExitOnError)
	iter := fs.Int("iter", 300, "Benchmark iterations")
	_ = fs.Parse(args)

	res, err := vault.RunBenchmark(*iter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Benchmark error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("\n=== NIST FIPS 203 ML-KEM-768 NATIVE GO 1.27 BENCHMARK (%d iterations) ===\n", res.Iterations)
	fmt.Printf("Encapsulation Key : %d bytes | Ciphertext: %d bytes | Shared Secret: %d bytes\n",
		res.EncapsulationKeySize, res.CiphertextSize, res.SharedSecretSize)
	fmt.Printf("Avg KeyGen        : %.2f µs\n", res.AvgKeyGenUs)
	fmt.Printf("Avg Encapsulate   : %.2f µs\n", res.AvgEncapsUs)
	fmt.Printf("Avg Decapsulate   : %.2f µs\n\n", res.AvgDecapsUs)
}

func runServeCmd(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8090", "HTTP listen address")
	scanRoot := fs.String("scan-root", ".", "Allowed local directory for CBOM UI scan")
	allowPriv := fs.Bool("allow-private", false, "Allow probing RFC1918/loopback hosts from Web UI")
	_ = fs.Parse(args)

	handler := server.NewHandler(server.Config{
		Addr:         *addr,
		SafeScanRoot: *scanRoot,
		AllowPrivate: *allowPriv,
	})
	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	fmt.Printf("PQC-Pulse Web Scorecard listening on http://%s (SSRF public-only guard: %v)\n", *addr, !*allowPriv)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
		os.Exit(1)
	}
}

func writeFormattedJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0644)
}

// reorderArgs moves flag tokens ahead of positional arguments so both
// `pqc-pulse scan . --cbom out.json` and `pqc-pulse scan --cbom out.json .` work naturally.
func reorderArgs(args []string, boolFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			name := a
			for len(name) > 0 && name[0] == '-' {
				name = name[1:]
			}
			hasEq := false
			for j := 0; j < len(name); j++ {
				if name[j] == '=' {
					hasEq = true
					break
				}
			}
			if !hasEq && !boolFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}
