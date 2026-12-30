package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ProbeResult captures transport-layer Post-Quantum Cryptography (PQC), PKI lifecycle,
// MTU fragmentation risk, and Edge-vs-Origin termination telemetry for a target endpoint.
type ProbeResult struct {
	Target              string       `json:"target"`
	Host                string       `json:"host"`
	Port                string       `json:"port"`
	ProbedAt            time.Time    `json:"probedAt"`
	Reachable           bool         `json:"reachable"`
	Error               string       `json:"error,omitempty"`
	TLSVersion          string       `json:"tlsVersion"`
	CipherSuite         string       `json:"cipherSuite"`
	NegotiatedGroup     string       `json:"negotiatedGroup"`
	NegotiatedGroupID   string       `json:"negotiatedGroupId"`
	IsPQCKeyExchange    bool         `json:"isPqcKeyExchange"`
	IsHybridPQC         bool         `json:"isHybridPqc"`
	StrictPQCSupported  bool         `json:"strictPqcSupported"`
	StrictPQCGroup      string       `json:"strictPqcGroup,omitempty"`
	HelloRetryRequested bool         `json:"helloRetryRequested"`
	ECHAccepted         bool         `json:"echAccepted"`
	ALPN                string       `json:"alpn"`
	HandshakeMs         float64      `json:"handshakeMs"`
	ClassicalBaselineMs float64      `json:"classicalBaselineMs,omitempty"`
	PQCLatencyDeltaMs   float64      `json:"pqcLatencyDeltaMs,omitempty"`
	EstimatedHelloBytes int          `json:"estimatedClientHelloKeyShareBytes"`
	MTUFragmentRisk     string       `json:"mtuFragmentRisk"`
	EdgeProvider        string       `json:"edgeProvider,omitempty"`
	EdgeOriginWarning   string       `json:"edgeOriginWarning,omitempty"`
	Certificates        []CertDetail `json:"certificates"`
	CertAutomationReady bool         `json:"certAutomation100DayReady"`
}

// CertDetail summarizes quantum resistance and 100-day PKI readiness of an X.509 certificate.
type CertDetail struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	IsCA               bool      `json:"isCA"`
	PublicKeyAlgorithm string    `json:"publicKeyAlgorithm"`
	KeySizeOrCurve     string    `json:"keySizeOrCurve"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	QuantumSafeCert    bool      `json:"quantumSafeCert"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	LifespanDays       int       `json:"lifespanDays"`
	DaysRemaining      int       `json:"daysRemaining"`
}

// NormalizeTarget extracts host, port, and base HTTPS URL from user input.
func NormalizeTarget(raw string) (host, port, baseURL string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", "", fmt.Errorf("empty target")
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid target %q: %w", raw, err)
	}
	host = u.Hostname()
	if host == "" {
		return "", "", "", fmt.Errorf("missing hostname in %q", raw)
	}
	port = u.Port()
	if port == "" {
		port = "443"
	}
	baseURL = fmt.Sprintf("https://%s:%s", host, port)
	if port == "443" {
		baseURL = "https://" + host
	}
	return host, port, baseURL, nil
}

// ClassifyCurve maps a Go 1.27 tls.CurveID to its human name, hex IANA code, PQC flag, and key-share byte size.
func ClassifyCurve(id tls.CurveID) (name, hexID string, isPQC, isHybrid bool, keyShareBytes int) {
	hexID = fmt.Sprintf("0x%04X", uint16(id))
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768 (RFC 10024 / FIPS 203)", hexID, true, true, 1216 // 32B X25519 + 1184B ML-KEM-768
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768 (FIPS 203 Hybrid)", hexID, true, true, 1249 // 65B P-256 + 1184B ML-KEM-768
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024 (CNSA 2.0 Hybrid)", hexID, true, true, 1665 // 97B P-384 + 1568B ML-KEM-1024
	case tls.MLKEM1024:
		return "MLKEM1024 (Pure NIST FIPS 203)", hexID, true, false, 1568
	case tls.X25519:
		return "X25519 (Classical ECDHE — Quantum Vulnerable)", hexID, false, false, 32
	case tls.CurveP256:
		return "secp256r1 / P-256 (Classical ECDHE — Quantum Vulnerable)", hexID, false, false, 65
	case tls.CurveP384:
		return "secp384r1 / P-384 (Classical ECDHE — Quantum Vulnerable)", hexID, false, false, 97
	case tls.CurveP521:
		return "secp521r1 / P-521 (Classical ECDHE — Quantum Vulnerable)", hexID, false, false, 133
	default:
		return fmt.Sprintf("CurveID(%d)", uint16(id)), hexID, false, false, 64
	}
}

// ProbeOptions configures timeouts and TLS verification (InsecureSkipVerify is only used for local loopback tests).
type ProbeOptions struct {
	Timeout            time.Duration
	InsecureSkipVerify bool
}

// Probe executes a 3-pass differential TLS 1.3 PQC audit plus HTTP edge-termination inspection.
func Probe(ctx context.Context, rawTarget string, opts ProbeOptions) ProbeResult {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	res := ProbeResult{
		Target:   rawTarget,
		ProbedAt: time.Now().UTC(),
	}

	host, port, baseURL, err := NormalizeTarget(rawTarget)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Host = host
	res.Port = port

	addr := net.JoinHostPort(host, port)

	// Pass 1: Default PQC-leading handshake
	pqcCurves := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
	}
	cs, dur, err := dialTLS(ctx, addr, host, pqcCurves, opts)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Reachable = true
	res.HandshakeMs = float64(dur.Microseconds()) / 1000.0
	res.TLSVersion = tls.VersionName(cs.Version)
	res.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	res.HelloRetryRequested = cs.HelloRetryRequest
	res.ECHAccepted = cs.ECHAccepted
	res.ALPN = cs.NegotiatedProtocol

	name, hexID, isPQC, isHybrid, ksBytes := ClassifyCurve(cs.CurveID)
	res.NegotiatedGroup = name
	res.NegotiatedGroupID = hexID
	res.IsPQCKeyExchange = isPQC
	res.IsHybridPQC = isHybrid
	res.EstimatedHelloBytes = ksBytes + 320 // base TLS 1.3 ClientHello extensions + key_share payload

	if res.EstimatedHelloBytes > 1460 {
		res.MTUFragmentRisk = "HIGH — Multi-packet ClientHello (>1460B TCP MSS); verify middleboxes/firewalls do not drop fragmented PQC handshakes"
	} else if isPQC {
		res.MTUFragmentRisk = "MODERATE — Fits single 1500B Ethernet frame (~1.5KB), but monitor VPN/GRE tunnels with <1380B MTU"
	} else {
		res.MTUFragmentRisk = "LOW (Classical small key share, but exposed to Harvest-Now-Decrypt-Later)"
	}

	// Pass 2: Strict PQC-only handshake to catch servers that support ML-KEM but prefer X25519
	strictCurves := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
	}
	if isPQC {
		res.StrictPQCSupported = true
		res.StrictPQCGroup = name
	} else if strictCS, _, strictErr := dialTLS(ctx, addr, host, strictCurves, opts); strictErr == nil {
		sName, _, sPQC, _, _ := ClassifyCurve(strictCS.CurveID)
		res.StrictPQCSupported = sPQC
		res.StrictPQCGroup = sName
	}

	// Pass 3: Classical baseline handshake for latency overhead comparison
	if classCS, classDur, classErr := dialTLS(ctx, addr, host, []tls.CurveID{tls.X25519, tls.CurveP256}, opts); classErr == nil && classCS.HandshakeComplete {
		res.ClassicalBaselineMs = float64(classDur.Microseconds()) / 1000.0
		res.PQCLatencyDeltaMs = res.HandshakeMs - res.ClassicalBaselineMs
	}

	// Parse X.509 Certificate Chain & 100-day PKI automation readiness
	now := time.Now().UTC()
	res.CertAutomationReady = true
	for i, cert := range cs.PeerCertificates {
		cd := inspectCert(cert, now)
		if i == 0 && cd.LifespanDays > 100 {
			// Upcoming CABF 100-day / 47-day max validity readiness signal
			res.CertAutomationReady = false
		}
		res.Certificates = append(res.Certificates, cd)
	}

	// Edge CDN vs Origin Gap Detection via lightweight HEAD request
	detectEdgeTermination(ctx, baseURL, opts, &res)

	return res
}

func dialTLS(ctx context.Context, addr, serverName string, curves []tls.CurveID, opts ProbeOptions) (tls.ConnectionState, time.Duration, error) {
	dialCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: opts.Timeout}
	cfg := &tls.Config{
		ServerName:         serverName,
		CurvePreferences:   curves,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: opts.InsecureSkipVerify,
		MinVersion:         tls.VersionTLS12,
	}

	start := time.Now()
	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, 0, err
	}
	tlsConn := tls.Client(rawConn, cfg)
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		return tls.ConnectionState{}, 0, err
	}
	dur := time.Since(start)
	return tlsConn.ConnectionState(), dur, nil
}

func inspectCert(c *x509.Certificate, now time.Time) CertDetail {
	lifespan := int(c.NotAfter.Sub(c.NotBefore).Hours() / 24)
	remaining := int(c.NotAfter.Sub(now).Hours() / 24)
	keyInfo := "Unknown"
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		keyInfo = fmt.Sprintf("RSA-%d (Quantum Vulnerable via Shor's Algorithm)", pub.N.BitLen())
	case *ecdsa.PublicKey:
		keyInfo = fmt.Sprintf("ECDSA-%s (Quantum Vulnerable via Shor's Algorithm)", pub.Curve.Params().Name)
	case ed25519.PublicKey:
		keyInfo = "Ed25519 (Quantum Vulnerable via Shor's Algorithm)"
	default:
		keyInfo = fmt.Sprintf("%T", c.PublicKey)
	}

	return CertDetail{
		Subject:            c.Subject.CommonName,
		Issuer:             c.Issuer.CommonName,
		IsCA:               c.IsCA,
		PublicKeyAlgorithm: c.PublicKeyAlgorithm.String(),
		KeySizeOrCurve:     keyInfo,
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		QuantumSafeCert:    false, // Classical X.509 WebPKI leaf certs remain RSA/ECDSA pending ML-DSA CABF rollout
		NotBefore:          c.NotBefore,
		NotAfter:           c.NotAfter,
		LifespanDays:       lifespan,
		DaysRemaining:      remaining,
	}
}

func detectEdgeTermination(ctx context.Context, baseURL string, opts ProbeOptions, res *ProbeResult) {
	reqCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.InsecureSkipVerify},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodHead, baseURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "PQC-Pulse-Auditor/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	serverHdr := strings.ToLower(resp.Header.Get("Server"))
	switch {
	case resp.Header.Get("CF-Ray") != "" || strings.Contains(serverHdr, "cloudflare"):
		res.EdgeProvider = "Cloudflare Edge CDN"
	case resp.Header.Get("X-Amz-Cf-Id") != "" || strings.Contains(strings.ToLower(resp.Header.Get("Via")), "cloudfront"):
		res.EdgeProvider = "AWS CloudFront CDN"
	case strings.Contains(serverHdr, "akamaighost") || resp.Header.Get("X-Akamai-Transformed") != "":
		res.EdgeProvider = "Akamai Edge"
	case resp.Header.Get("X-Served-By") != "" && strings.Contains(strings.ToLower(resp.Header.Get("Via")), "varnish"):
		res.EdgeProvider = "Fastly CDN"
	case resp.Header.Get("X-Vercel-Id") != "":
		res.EdgeProvider = "Vercel Edge"
	}

	if res.EdgeProvider != "" && res.IsPQCKeyExchange {
		res.EdgeOriginWarning = fmt.Sprintf(
			"%s terminates X25519MLKEM768 at the CDN edge, but the Edge-to-Origin hop and internal Kubernetes/service-mesh mTLS may still negotiate classical X25519/RSA unless Origin PQC is explicitly enabled.",
			res.EdgeProvider,
		)
	}
}
