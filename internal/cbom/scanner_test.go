package cbom_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/realsandeep1271-ui/pqc-pulse/internal/cbom"
	"github.com/realsandeep1271-ui/pqc-pulse/internal/server"
	"net/http"
	"net/http/httptest"
	"strings"
)

func TestCBOMScannerAndCycloneDX16Export(t *testing.T) {
	tmp := t.TempDir()

	goSample := `package sample
import (
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/tls"
)
func demo() {
	_, _ = mlkem.GenerateKey768()
	_ = &tls.Config{}
	_ = rsa.PublicKey{}
}
`
	pySample := `import jwt
token = jwt.encode({"sub": "agent-1"}, key, algorithm="RS256")
`
	tfSample := `resource "aws_kms_key" "legacy" {
  customer_master_key_spec = "RSA_2048"
}
`
	_ = os.WriteFile(filepath.Join(tmp, "service.go"), []byte(goSample), 0644)
	_ = os.WriteFile(filepath.Join(tmp, "agent_auth.py"), []byte(pySample), 0644)
	_ = os.WriteFile(filepath.Join(tmp, "kms.tf"), []byte(tfSample), 0644)

	sum, err := cbom.ScanDirectory(tmp, cbom.MoscaParams{
		ShelfLifeYears: 10,
		MigrationYears: 2,
		CRQCHorizon:    6,
	})
	if err != nil {
		t.Fatalf("scan directory: %v", err)
	}
	if !sum.MoscaBreached {
		t.Fatalf("expected 10+2 > 6 to breach Mosca HNDL inequality")
	}
	if sum.QuantumSafe < 1 || sum.HNDLCritical < 1 || sum.QuantumVulnerable < 3 {
		t.Fatalf("unexpected CBOM counts: %+v", sum)
	}

	bom := cbom.ToCycloneDX(sum)
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" || len(bom.Components) != sum.TotalFindings {
		t.Fatalf("invalid CycloneDX v1.6 output: %+v", bom)
	}

	sarif := cbom.ToSARIF(sum)
	if sarif["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF version: %v", sarif["version"])
	}
}

func TestWebServerSSRFGuardBlocksLoopbackAndMetadata(t *testing.T) {
	h := server.NewHandler(server.Config{
		SafeScanRoot: t.TempDir(),
		AllowPrivate: false,
	})

	for _, blocked := range []string{"127.0.0.1:443", "169.254.169.254", "localhost"} {
		req := httptest.NewRequest(http.MethodPost, "/api/probe", strings.NewReader(`{"target":"`+blocked+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected SSRF guard 403 Forbidden for %q, got %d (%s)", blocked, rec.Code, rec.Body.String())
		}
	}
}
