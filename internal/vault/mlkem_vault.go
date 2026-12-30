package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"
)

// Envelope encapsulates a payload (such as a sensitive Cloud RAG embedding chunk
// or an Agent-to-Agent A2A state message) using NIST FIPS 203 ML-KEM-768 + AES-256-GCM.
type Envelope struct {
	Algorithm      string `json:"alg"`
	KEMCiphertext  string `json:"kemCiphertextB64"`
	Nonce          string `json:"nonceB64"`
	AEADCiphertext string `json:"aeadCiphertextB64"`
	Authenticated  string `json:"aad,omitempty"`
}

// BenchmarkResult captures live NIST FIPS 203 ML-KEM-768 cryptographic performance metrics.
type BenchmarkResult struct {
	Standard             string  `json:"standard"`
	ParameterSet         string  `json:"parameterSet"`
	Iterations           int     `json:"iterations"`
	EncapsulationKeySize int     `json:"encapsulationKeyBytes"`
	CiphertextSize       int     `json:"ciphertextBytes"`
	SharedSecretSize     int     `json:"sharedSecretBytes"`
	AvgKeyGenUs          float64 `json:"avgKeyGenMicroseconds"`
	AvgEncapsUs          float64 `json:"avgEncapsMicroseconds"`
	AvgDecapsUs          float64 `json:"avgDecapsMicroseconds"`
}

// GenerateKeyPair768 creates a fresh NIST FIPS 203 ML-KEM-768 decapsulation key and public encapsulation key bytes.
func GenerateKeyPair768() (*mlkem.DecapsulationKey768, []byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return dk, dk.EncapsulationKey().Bytes(), nil
}

// Seal encrypts plaintext under a recipient's ML-KEM-768 public encapsulation key with domain-separated HKDF-SHA256 + AES-256-GCM.
func Seal(encapsKeyBytes, plaintext, aad []byte) (Envelope, error) {
	ek, err := mlkem.NewEncapsulationKey768(encapsKeyBytes)
	if err != nil {
		return Envelope{}, fmt.Errorf("invalid ML-KEM-768 encapsulation key: %w", err)
	}

	sharedSecret, kemCT := ek.Encapsulate()
	aesKey := deriveAES256Key(sharedSecret, kemCT)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, err
	}

	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	return Envelope{
		Algorithm:      "ML-KEM-768+HKDF-SHA256+AES-256-GCM",
		KEMCiphertext:  base64.StdEncoding.EncodeToString(kemCT),
		Nonce:          base64.StdEncoding.EncodeToString(nonce),
		AEADCiphertext: base64.StdEncoding.EncodeToString(sealed),
		Authenticated:  string(aad),
	}, nil
}

// Open decapsulates and authenticates an ML-KEM-768 + AES-256-GCM envelope.
func Open(dk *mlkem.DecapsulationKey768, env Envelope, aad []byte) ([]byte, error) {
	kemCT, err := base64.StdEncoding.DecodeString(env.KEMCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decode KEM ciphertext: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	aeadCT, err := base64.StdEncoding.DecodeString(env.AEADCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decode AEAD ciphertext: %w", err)
	}

	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 decapsulation failed: %w", err)
	}

	aesKey := deriveAES256Key(sharedSecret, kemCT)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid GCM nonce size %d", len(nonce))
	}

	return gcm.Open(nil, nonce, aeadCT, aad)
}

// RunBenchmark measures native Go 1.27 NIST FIPS 203 ML-KEM-768 keygen, encaps, and decaps latency.
func RunBenchmark(iterations int) (BenchmarkResult, error) {
	if iterations <= 0 {
		iterations = 200
	}
	var keyGenTotal, encapsTotal, decapsTotal time.Duration
	var ekSize, ctSize, ssSize int

	for i := 0; i < iterations; i++ {
		t0 := time.Now()
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return BenchmarkResult{}, err
		}
		keyGenTotal += time.Since(t0)

		ek := dk.EncapsulationKey()
		ekSize = len(ek.Bytes())

		t1 := time.Now()
		ss, ct := ek.Encapsulate()
		encapsTotal += time.Since(t1)
		ctSize = len(ct)
		ssSize = len(ss)

		t2 := time.Now()
		if _, err := dk.Decapsulate(ct); err != nil {
			return BenchmarkResult{}, err
		}
		decapsTotal += time.Since(t2)
	}

	n := float64(iterations)
	return BenchmarkResult{
		Standard:             "NIST FIPS 203",
		ParameterSet:         "ML-KEM-768 (NIST Security Category 3)",
		Iterations:           iterations,
		EncapsulationKeySize: ekSize,
		CiphertextSize:       ctSize,
		SharedSecretSize:     ssSize,
		AvgKeyGenUs:          float64(keyGenTotal.Nanoseconds()) / 1000.0 / n,
		AvgEncapsUs:          float64(encapsTotal.Nanoseconds()) / 1000.0 / n,
		AvgDecapsUs:          float64(decapsTotal.Nanoseconds()) / 1000.0 / n,
	}, nil
}

// RFC 5869 HKDF-Extract + HKDF-Expand (32 bytes) binding the KEM ciphertext into the info context.
func deriveAES256Key(ikm, kemCT []byte) []byte {
	salt := []byte("pqc-pulse-fips203-hkdf-v1")
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write([]byte("aes-256-gcm-envelope"))
	if len(kemCT) >= 32 {
		expand.Write(kemCT[:32])
	}
	expand.Write([]byte{0x01})
	return expand.Sum(nil)
}
