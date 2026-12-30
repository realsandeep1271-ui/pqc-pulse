package cbom

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Finding represents a discovered cryptographic primitive, Cloud KMS resource,
// or AI/Agent token configuration mapped to NIST quantum security levels & Mosca's HNDL model.
type Finding struct {
	ID                       string `json:"id"`
	File                     string `json:"file"`
	Line                     int    `json:"line"`
	Algorithm                string `json:"algorithm"`
	Primitive                string `json:"primitive"` // kem, pke, signature, hash, block-cipher, protocol, agent-auth
	OID                      string `json:"oid,omitempty"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"` // 0 = Quantum Vulnerable, 1/3/5 = NIST PQC / AES-256
	HNDLPriority             string `json:"hndlPriority"`             // HNDL-CRITICAL, HIGH-CNSA2-2027, MEDIUM, QUANTUM-SAFE
	MoscaUrgent              bool   `json:"moscaUrgent"`
	Category                 string `json:"category"` // PQC-Asymmetric, Cloud-KMS, AI-Agent-Auth, Legacy-Broken, Quantum-Safe
	Evidence                 string `json:"evidence"`
	Remediation              string `json:"remediation"`
}

// MoscaParams models Mosca's Inequality: X (shelf-life yrs) + Y (migration yrs) > Z (CRQC horizon yrs).
type MoscaParams struct {
	ShelfLifeYears int `json:"shelfLifeYears"`
	MigrationYears int `json:"migrationYears"`
	CRQCHorizon    int `json:"crqcHorizonYears"`
}

// ScanSummary aggregates repository CBOM findings and Mosca HNDL risk scores.
type ScanSummary struct {
	RootPath          string      `json:"rootPath"`
	ScannedAt         time.Time   `json:"scannedAt"`
	FilesScanned      int         `json:"filesScanned"`
	TotalFindings     int         `json:"totalFindings"`
	QuantumVulnerable int         `json:"quantumVulnerable"`
	QuantumSafe       int         `json:"quantumSafe"`
	HNDLCritical      int         `json:"hndlCritical"`
	Mosca             MoscaParams `json:"mosca"`
	MoscaBreached     bool        `json:"moscaBreached"`
	Findings          []Finding   `json:"findings"`
}

// CycloneDXBOM represents an OWASP CycloneDX v1.6 Cryptographic Bill of Materials (CBOM).
type CycloneDXBOM struct {
	BOMFormat    string               `json:"bomFormat"`
	SpecVersion  string               `json:"specVersion"`
	SerialNumber string               `json:"serialNumber"`
	Version      int                  `json:"version"`
	Metadata     CycloneDXMetadata    `json:"metadata"`
	Components   []CycloneDXComponent `json:"components"`
}

type CycloneDXMetadata struct {
	Timestamp string          `json:"timestamp"`
	Tools     []CycloneDXTool `json:"tools"`
}

type CycloneDXTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type CycloneDXComponent struct {
	Type             string                 `json:"type"`
	BOMRef           string                 `json:"bom-ref"`
	Name             string                 `json:"name"`
	Description      string                 `json:"description"`
	CryptoProperties *CycloneDXCryptoProps  `json:"cryptoProperties"`
	Evidence         *CycloneDXOccurrenceEv `json:"evidence,omitempty"`
}

type CycloneDXCryptoProps struct {
	AssetType           string                 `json:"assetType"`
	OID                 string                 `json:"oid,omitempty"`
	AlgorithmProperties *CycloneDXAlgProps     `json:"algorithmProperties"`
}

type CycloneDXAlgProps struct {
	Primitive                string `json:"primitive"`
	ExecutionEnvironment     string `json:"executionEnvironment"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
}

type CycloneDXOccurrenceEv struct {
	Occurrences []CycloneDXLocation `json:"occurrences"`
}

type CycloneDXLocation struct {
	Location string `json:"location"`
	Line     int    `json:"line"`
}

type rule struct {
	re          *regexp.Regexp
	alg         string
	primitive   string
	oid         string
	qLevel      int
	priority    string
	category    string
	remediation string
}

var multiLangRules = []rule{
	// Quantum-Safe Primitives (Positive Inventory!)
	{
		re:          regexp.MustCompile(`(?i)\b(X25519MLKEM768|ML-KEM-768|MLKEM768|mlkem\.GenerateKey768|Kyber768)\b`),
		alg:         "ML-KEM-768",
		primitive:   "kem",
		oid:         "2.16.840.1.101.3.4.4.2",
		qLevel:      3,
		priority:    "QUANTUM-SAFE",
		category:    "Quantum-Safe",
		remediation: "Compliant with NIST FIPS 203 (Security Category 3) & RFC 10024 hybrid key encapsulation.",
	},
	{
		re:          regexp.MustCompile(`(?i)\b(ML-KEM-1024|MLKEM1024|SecP384r1MLKEM1024|mlkem\.GenerateKey1024)\b`),
		alg:         "ML-KEM-1024",
		primitive:   "kem",
		oid:         "2.16.840.1.101.3.4.4.3",
		qLevel:      5,
		priority:    "QUANTUM-SAFE",
		category:    "Quantum-Safe",
		remediation: "Compliant with NIST FIPS 203 & NSA CNSA 2.0 Category 5 key encapsulation.",
	},
	{
		re:          regexp.MustCompile(`(?i)\b(ML-DSA-65|ML-DSA-87|MLDSA65|Dilithium3|SLH-DSA)\b`),
		alg:         "ML-DSA",
		primitive:   "signature",
		oid:         "2.16.840.1.101.3.4.3.18",
		qLevel:      3,
		priority:    "QUANTUM-SAFE",
		category:    "Quantum-Safe",
		remediation: "Compliant with NIST FIPS 204 / 205 post-quantum digital signatures.",
	},
	// Asymmetric Quantum-Vulnerable (Shor's Algorithm — HNDL & Forgery)
	{
		re:          regexp.MustCompile(`(?i)\b(rsa\.GenerateKey|RSA_2048|RSA_3072|RSA_4096|generate_private_key\s*\(\s*public_exponent|generateKeyPair\s*\(\s*['"]rsa['"]|BEGIN RSA PRIVATE KEY)\b`),
		alg:         "RSA-2048/4096",
		primitive:   "pke",
		oid:         "1.2.840.113549.1.1.1",
		qLevel:      0,
		priority:    "HNDL-CRITICAL",
		category:    "PQC-Asymmetric",
		remediation: "Migrate key encapsulation to NIST FIPS 203 ML-KEM-768 and signatures to hybrid Ed25519+ML-DSA-65.",
	},
	{
		re:          regexp.MustCompile(`(?i)\b(ecdsa\.GenerateKey|elliptic\.P256|elliptic\.P384|SECP256R1|SECP256K1|ECC_NIST_P256|prime256v1)\b`),
		alg:         "ECDSA / ECDH (P-256/P-384)",
		primitive:   "signature",
		oid:         "1.2.840.10045.2.1",
		qLevel:      0,
		priority:    "HIGH-CNSA2-2027",
		category:    "PQC-Asymmetric",
		remediation: "Vulnerable to Shor's algorithm; adopt hybrid X25519MLKEM768 for transit and crypto-agile ML-DSA for signing.",
	},
	// JWT / OAuth / Agentic A2A Signatures
	{
		re:          regexp.MustCompile(`\b(RS256|RS384|RS512|PS256|ES256|ES384|ES512|SigningMethodRS256|SigningMethodES256)\b`),
		alg:         "JOSE/JWT Classical Signature (RS256/ES256)",
		primitive:   "signature",
		oid:         "1.2.840.113549.1.1.11",
		qLevel:      0,
		priority:    "HIGH-CNSA2-2027",
		category:    "AI-Agent-Auth",
		remediation: "OWASP NHI / ASI03: Classical JWT algorithms are not protected by PQC TLS. Enforce <=60m token TTLs and abstract verifier for FIPS 204 ML-DSA JOSE migration.",
	},
	// Cloud IaC & TLS Downgrades
	{
		re:          regexp.MustCompile(`(?i)\b(VersionTLS10|VersionTLS11|VersionTLS12|TLSv1\.1|TLSv1\.2|TLS_RSA_WITH_)\b`),
		alg:         "Legacy TLS (<1.3) Configuration",
		primitive:   "protocol",
		qLevel:      0,
		priority:    "HNDL-CRITICAL",
		category:    "Cloud-KMS",
		remediation: "Hybrid Post-Quantum groups (X25519MLKEM768 / RFC 10024) require TLS 1.3; set MinVersion to TLS 1.3.",
	},
	// Broken Classical Hashes / Ciphers
	{
		re:          regexp.MustCompile(`\b(md5\.New|md5\.Sum|sha1\.New|sha1\.Sum|hashlib\.md5|hashlib\.sha1|createHash\(['"](md5|sha1)['"]\))\b`),
		alg:         "MD5 / SHA-1 Weak Hash",
		primitive:   "hash",
		oid:         "1.3.14.3.2.26",
		qLevel:      0,
		priority:    "MEDIUM",
		category:    "Legacy-Broken",
		remediation: "Replace collision-broken MD5/SHA-1 with SHA-256, SHA-384 (CNSA 2.0), or SHA3-256.",
	},
}

var allowedExts = map[string]bool{
	".go": true, ".py": true, ".js": true, ".ts": true, ".tsx": true,
	".java": true, ".rs": true, ".tf": true, ".yaml": true, ".yml": true,
	".json": true, ".conf": true, ".pem": true, ".toml": true,
}

// ScanDirectory audits a source repository / Cloud IaC folder and builds a Mosca-prioritized cryptographic inventory.
func ScanDirectory(root string, mosca MoscaParams) (ScanSummary, error) {
	if mosca.ShelfLifeYears <= 0 {
		mosca.ShelfLifeYears = 7
	}
	if mosca.MigrationYears <= 0 {
		mosca.MigrationYears = 2
	}
	if mosca.CRQCHorizon <= 0 {
		mosca.CRQCHorizon = 6 // ~2032 conservative planning baseline
	}

	moscaBreached := (mosca.ShelfLifeYears + mosca.MigrationYears) > mosca.CRQCHorizon
	summary := ScanSummary{
		RootPath:      root,
		ScannedAt:     time.Now().UTC(),
		Mosca:         mosca,
		MoscaBreached: moscaBreached,
	}

	seen := make(map[string]bool)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == ".cloudflare" || name == "dist-pages" {
				return filepath.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(d.Name()))
		if !allowedExts[ext] && d.Name() != "Dockerfile" {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2*1024*1024 {
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		summary.FilesScanned++

		// Run dedicated Go AST cryptographic analysis on .go files (skipping *_test.go noise if not target)
		if ext == ".go" {
			astFindings := scanGoAST(path, rel, moscaBreached)
			for _, f := range astFindings {
				key := fmt.Sprintf("%s:%d:%s", f.File, f.Line, f.Algorithm)
				if !seen[key] {
					seen[key] = true
					summary.Findings = append(summary.Findings, f)
				}
			}
		}

		// Multi-language & IaC line scanner
		lineFindings := scanFileLines(path, rel, moscaBreached)
		for _, f := range lineFindings {
			key := fmt.Sprintf("%s:%d:%s", f.File, f.Line, f.Algorithm)
			if !seen[key] {
				seen[key] = true
				summary.Findings = append(summary.Findings, f)
			}
		}
		return nil
	})
	if err != nil {
		return summary, err
	}

	sort.Slice(summary.Findings, func(i, j int) bool {
		if summary.Findings[i].File == summary.Findings[j].File {
			return summary.Findings[i].Line < summary.Findings[j].Line
		}
		return summary.Findings[i].File < summary.Findings[j].File
	})

	for i := range summary.Findings {
		summary.Findings[i].ID = fmt.Sprintf("CBOM-%03d", i+1)
		if summary.Findings[i].NISTQuantumSecurityLevel == 0 {
			summary.QuantumVulnerable++
		} else {
			summary.QuantumSafe++
		}
		if summary.Findings[i].HNDLPriority == "HNDL-CRITICAL" {
			summary.HNDLCritical++
		}
	}
	summary.TotalFindings = len(summary.Findings)
	return summary, nil
}

func scanGoAST(fullPath, relPath string, moscaBreached bool) []Finding {
	fset := token.NewFileSet()
	node, err := parser.ParseFile(fset, fullPath, nil, 0)
	if err != nil {
		return nil
	}

	var out []Finding
	for _, imp := range node.Imports {
		pkg := strings.Trim(imp.Path.Value, `"`)
		pos := fset.Position(imp.Pos())
		switch pkg {
		case "crypto/mlkem":
			out = append(out, Finding{
				File: relPath, Line: pos.Line,
				Algorithm: "ML-KEM (Go stdlib crypto/mlkem)", Primitive: "kem",
				OID: "2.16.840.1.101.3.4.4.2", NISTQuantumSecurityLevel: 3,
				HNDLPriority: "QUANTUM-SAFE", MoscaUrgent: false, Category: "Quantum-Safe",
				Evidence:    `import "crypto/mlkem"`,
				Remediation: "Verified Go 1.27 NIST FIPS 203 ML-KEM implementation.",
			})
		case "crypto/rsa":
			out = append(out, Finding{
				File: relPath, Line: pos.Line,
				Algorithm: "RSA (Go crypto/rsa)", Primitive: "pke",
				OID: "1.2.840.113549.1.1.1", NISTQuantumSecurityLevel: 0,
				HNDLPriority: "HNDL-CRITICAL", MoscaUrgent: moscaBreached, Category: "PQC-Asymmetric",
				Evidence:    `import "crypto/rsa"`,
				Remediation: "Audit RSA usage: if used for key transport/encryption, migrate to crypto/mlkem (FIPS 203); if verifying peer X.509 certs only, track CABF ML-DSA transition.",
			})
		case "crypto/ecdsa", "crypto/ed25519":
			out = append(out, Finding{
				File: relPath, Line: pos.Line,
				Algorithm: fmt.Sprintf("Elliptic Curve (%s)", pkg), Primitive: "signature",
				OID: "1.2.840.10045.2.1", NISTQuantumSecurityLevel: 0,
				HNDLPriority: "HIGH-CNSA2-2027", MoscaUrgent: moscaBreached, Category: "PQC-Asymmetric",
				Evidence:    fmt.Sprintf(`import %q`, pkg),
				Remediation: "Quantum-vulnerable under Shor's algorithm; pair with ML-DSA-65 hybrid verification for long-lived artifacts or A2A agent tokens.",
			})
		case "crypto/des", "crypto/rc4", "crypto/md5", "crypto/sha1":
			out = append(out, Finding{
				File: relPath, Line: pos.Line,
				Algorithm: fmt.Sprintf("Deprecated Crypto (%s)", pkg), Primitive: "hash",
				NISTQuantumSecurityLevel: 0,
				HNDLPriority: "MEDIUM", MoscaUrgent: true, Category: "Legacy-Broken",
				Evidence:    fmt.Sprintf(`import %q`, pkg),
				Remediation: "Classically broken primitive; replace with crypto/sha256 or AES-256-GCM.",
			})
		}
	}

	// Inspect composite literals for tls.Config missing PQC or TLS 1.3
	ast.Inspect(node, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := cl.Type.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Config" {
			return true
		}
		pkgIdent, ok := sel.X.(*ast.Ident)
		if !ok || pkgIdent.Name != "tls" {
			return true
		}
		hasMinVer := false
		for _, elt := range cl.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if kIdent, ok := kv.Key.(*ast.Ident); ok && kIdent.Name == "MinVersion" {
					hasMinVer = true
				}
			}
		}
		if !hasMinVer {
			pos := fset.Position(cl.Pos())
			out = append(out, Finding{
				File: relPath, Line: pos.Line,
				Algorithm: "tls.Config (Default MinVersion)", Primitive: "protocol",
				NISTQuantumSecurityLevel: 0,
				HNDLPriority: "HIGH-CNSA2-2027", MoscaUrgent: moscaBreached, Category: "Cloud-KMS",
				Evidence:    "tls.Config{...} without explicit MinVersion: tls.VersionTLS13",
				Remediation: "Pin MinVersion: tls.VersionTLS13 so Go 1.27 negotiates X25519MLKEM768 by default without TLS 1.2 downgrade risk.",
			})
		}
		return true
	})

	return out
}

func scanFileLines(fullPath, relPath string, moscaBreached bool) []Finding {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []Finding
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Skip regex rule definitions inside our own scanner source
		if strings.Contains(trimmed, "regexp.MustCompile") {
			continue
		}
		for _, r := range multiLangRules {
			if r.re.MatchString(line) {
				ev := trimmed
				if len(ev) > 120 {
					ev = ev[:120] + "..."
				}
				urgent := moscaBreached && r.qLevel == 0
				out = append(out, Finding{
					File:                     relPath,
					Line:                     lineNo,
					Algorithm:                r.alg,
					Primitive:                r.primitive,
					OID:                      r.oid,
					NISTQuantumSecurityLevel: r.qLevel,
					HNDLPriority:             r.priority,
					MoscaUrgent:              urgent,
					Category:                 r.category,
					Evidence:                 ev,
					Remediation:              r.remediation,
				})
			}
		}
	}
	return out
}

// ToCycloneDX converts a ScanSummary into an official OWASP CycloneDX v1.6 CBOM document.
func ToCycloneDX(sum ScanSummary) CycloneDXBOM {
	var randBytes [16]byte
	_, _ = rand.Read(randBytes[:])
	serial := fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s",
		hex.EncodeToString(randBytes[0:4]),
		hex.EncodeToString(randBytes[4:6]),
		hex.EncodeToString(randBytes[6:8]),
		hex.EncodeToString(randBytes[8:10]),
		hex.EncodeToString(randBytes[10:16]),
	)

	bom := CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: serial,
		Version:      1,
		Metadata: CycloneDXMetadata{
			Timestamp: sum.ScannedAt.Format(time.RFC3339),
			Tools: []CycloneDXTool{
				{
					Vendor:  "Sandeep Security Engineering",
					Name:    "pqc-pulse",
					Version: "1.0.0",
				},
			},
		},
	}

	for _, f := range sum.Findings {
		bom.Components = append(bom.Components, CycloneDXComponent{
			Type:        "cryptographic-asset",
			BOMRef:      f.ID,
			Name:        f.Algorithm,
			Description: fmt.Sprintf("[%s] %s — %s", f.HNDLPriority, f.Category, f.Remediation),
			CryptoProperties: &CycloneDXCryptoProps{
				AssetType: "algorithm",
				OID:       f.OID,
				AlgorithmProperties: &CycloneDXAlgProps{
					Primitive:                f.Primitive,
					ExecutionEnvironment:     "software-plain-ram",
					NISTQuantumSecurityLevel: f.NISTQuantumSecurityLevel,
				},
			},
			Evidence: &CycloneDXOccurrenceEv{
				Occurrences: []CycloneDXLocation{
					{Location: f.File, Line: f.Line},
				},
			},
		})
	}
	return bom
}

// ToSARIF exports findings in GitHub Code Scanning SARIF v2.1.0 format for CI/CD PR annotations.
func ToSARIF(sum ScanSummary) map[string]any {
	var results []map[string]any
	for _, f := range sum.Findings {
		if f.NISTQuantumSecurityLevel > 0 {
			continue // Do not fail CI on verified quantum-safe ML-KEM / ML-DSA assets
		}
		level := "warning"
		if f.HNDLPriority == "HNDL-CRITICAL" {
			level = "error"
		}
		results = append(results, map[string]any{
			"ruleId": f.Category,
			"level":  level,
			"message": map[string]any{
				"text": fmt.Sprintf("[%s] %s detected (%s). Fix: %s", f.HNDLPriority, f.Algorithm, f.Evidence, f.Remediation),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": f.File},
						"region":           map[string]any{"startLine": f.Line},
					},
				},
			},
		})
	}

	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "PQC-Pulse CBOM & Post-Quantum Auditor",
						"version":        "1.0.0",
						"informationUri": "https://github.com/realsandeep1271-ui/pqc-pulse",
					},
				},
				"results": results,
			},
		},
	}
}
