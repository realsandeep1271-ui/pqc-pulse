package vault_test

import (
	"bytes"
	"testing"

	"github.com/realsandeep1271-ui/pqc-pulse/internal/vault"
)

func TestMLKEM768VaultSealOpenAndTamperRejection(t *testing.T) {
	dk, ekBytes, err := vault.GenerateKeyPair768()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	if len(ekBytes) != 1184 {
		t.Fatalf("expected FIPS 203 ML-KEM-768 encapsulation key size 1184B, got %d", len(ekBytes))
	}

	msg := []byte("Confidential AI Vector Embedding & Agent Session Secret")
	aad := []byte("tenant:bank-01|agent:treasury")

	env, err := vault.Seal(ekBytes, msg, aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	opened, err := vault.Open(dk, env, aad)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(opened, msg) {
		t.Fatalf("round-trip mismatch: got %q, want %q", opened, msg)
	}

	// Tampered AAD must deterministically fail AEAD authentication
	if _, err := vault.Open(dk, env, []byte("tenant:attacker|agent:rogue")); err == nil {
		t.Fatalf("expected tampered AAD to fail decryption")
	}

	bench, err := vault.RunBenchmark(25)
	if err != nil {
		t.Fatalf("benchmark: %v", err)
	}
	if bench.CiphertextSize != 1088 || bench.SharedSecretSize != 32 {
		t.Fatalf("unexpected FIPS 203 sizes: %+v", bench)
	}
}
