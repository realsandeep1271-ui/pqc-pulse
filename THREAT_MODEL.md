# Threat Model & Security Architecture — `PQC-Pulse`

## 1. System Scope & Purpose
`PQC-Pulse` is an offensive-informed defensive verification engine designed for the **2027–2030 Post-Quantum, Cloud, and Agentic AI transition**. It bridges three layers that traditional single-purpose scanners evaluate in isolation:
1. **Transport Wire Plane (`internal/tlsprobe`):** Differential TLS 1.3 handshake testing for `X25519MLKEM768` (`RFC 10024` / `0x11EC`), `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (CNSA 2.0), `HelloRetryRequest` latency penalties, MTU packet-fragmentation thresholds, 100-day PKI automation readiness, and **CDN Edge-vs-Origin quantum termination gaps**.
2. **Application & Agentic Identity Plane (`internal/identity`):** OIDC/JWKS (`RS256`/`ES256`) and Agent-to-Agent (`/.well-known/agent.json` — **OWASP Agentic Top 10 `ASI03` / `ASI07`**) public key auditing.
3. **Codebase, Cloud IaC & Data Plane (`internal/cbom`, `internal/vault`):** Go AST + multi-language cryptographic inventory generating **OWASP CycloneDX v1.6 `CBOM`** prioritized by **Mosca's HNDL Theorem (`X + Y > Z`)**, plus a reference **NIST FIPS 203 `ML-KEM-768` + `HKDF-SHA256` + `AES-256-GCM`** envelope vault for Cloud RAG / Agent state protection.

---

## 2. Trust Boundaries & STRIDE Analysis

```mermaid
flowchart LR
    User["Security Engineer / CI Runner"] -->|"CLI / Local Web UI"| Server["PQC-Pulse Engine (Go 1.27)"]
    Server -->|"DNS + SSRF IP Guard"| Edge["Target CDN / Cloud API (TLS 1.3 0x11EC)"]
    Server -->|"Read-Only AST / Line Parse"| Repo["Local Source & Cloud IaC"]
    Server -->|"CycloneDX 1.6 JSON / SARIF"| CI["GitHub Code Scanning / GRC"]
```

| Threat Vector (STRIDE / OWASP) | Attack Scenario Against Scanner / Target | Mitigation Implemented in `PQC-Pulse` |
| :--- | :--- | :--- |
| **SSRF via Web Prober (`Tampering / Info Disclosure`)** | Attacker supplies `169.254.169.254` (cloud IMDS) or `10.0.0.5:8443` to `POST /api/probe` on a shared web instance. | `validatePublicHost()` resolves DNS before dialing and rejects loopback, RFC1918 private, link-local, multicast, and unspecified IPs unless `--allow-private` is explicitly set by an internal VPC operator. |
| **False Sense of Quantum Safety at CDN Edge (`Spoofing / HNDL`)** | Enterprise enables Cloudflare `X25519MLKEM768` at edge, leaving Edge-to-Origin TLS on classical `X25519` and JWTs on `RS256`. | `detectEdgeTermination()` & `identity.Audit()` explicitly detect CDN headers + OIDC `jwks_uri` classical keys and deduct readiness points with origin/JOSE migration guidance. |
| **Resource Exhaustion via Oversized Responses (`DoS`)** | Malicious target serves a 10 GB body on `/.well-known/jwks.json` or huge binary blobs in repo scan. | `io.LimitReader(..., 512 KiB)` caps remote HTTP reads; `http.MaxBytesReader` caps API payloads; `ScanDirectory` skips files `> 2 MiB` and enforces hard context timeouts. |
| **AEAD Context Confusion in RAG/Agent Vault (`ASI06`)** | Attacker swaps an `ML-KEM-768` encrypted vector chunk from Tenant A into Tenant B's RAG store. | `vault.Seal` binds `kemCT[:32]` into `HKDF-SHA256` key derivation *and* enforces `tenant|agent` Authenticated Associated Data (`AAD`) in `AES-256-GCM`. |
| **Supply-Chain Dependency Poisoning (`ASI04`)** | Compromised third-party npm/Go transitive package inside security tooling. | **Zero external Go dependencies** (`go.mod` uses 100% audited Go 1.27 standard library `crypto/mlkem`, `crypto/tls`, `go/ast`). |

---

## 3. Known Limitations & Honest Engineering Trade-Offs
- **WebPKI X.509 Leaf Signatures:** Public browsers and CAs still issue classical RSA/ECDSA X.509 leaf certificates while hybridizing *ephemeral key exchange* (`X25519MLKEM768`) first because **Harvest-Now, Decrypt-Later (HNDL)** threatens recorded transit confidentiality *today*, whereas online active MITM signature forgery requires a live CRQC at handshake time. `PQC-Pulse` grades accordingly rather than raising false-positive failures on standard WebPKI leaf certs.
- **DNS Rebinding Window:** `validatePublicHost` checks resolved IPs immediately prior to `Probe()`. High-security multi-tenant internet deployments should additionally bind a custom `net.Dialer.Control` socket check at connect time.
- **Static Line Rules Outside Go:** Go files undergo real `go/ast` parsing (`import` + `tls.Config` composite-literal analysis), while Python/JS/Terraform files use curated high-signal regex signatures and may not trace multi-file variable aliasing.
