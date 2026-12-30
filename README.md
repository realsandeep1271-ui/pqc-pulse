# PQC-Pulse ⚡🔐

**Full-Stack Post-Quantum Cryptography (PQC), Cloud Origin & Agentic AI Identity Readiness Auditor + OWASP CycloneDX v1.6 CBOM Engine**  
*Built in pure, zero-dependency **Go 1.27** (`crypto/mlkem` NIST FIPS 203 + `crypto/tls` `X25519MLKEM768` RFC 10024).*

---

## Why `PQC-Pulse` Exists (The 2027 Engineering Gap)

1. **Hard 2027 CNSA 2.0 & 100-Day PKI Milestones:** Enterprises are racing against **"Harvest-Now, Decrypt-Later" (HNDL)** wire capture and sub-100-day public TLS certificate lifespans.
2. **The CDN Edge vs. Origin & Agentic JWT Trap:** Enabling hybrid `X25519MLKEM768` (`0x11EC`) on an edge CDN protects only the browser-to-edge hop — leaving **Edge-to-Origin traffic**, **Kubernetes service meshes**, and **Application-Layer OAuth / OIDC JWKS & Agent-to-Agent (`A2A` / `ASI03` / `ASI07`) `RS256`/`ES256` tokens** exposed.
3. **Zero-Friction Developer & CI Alternative:** Commercial PQC discovery platforms lock Cryptographic Bills of Materials (**CBOMs**) behind opaque enterprise sales cycles. `PQC-Pulse` runs in **1 single binary** with zero third-party dependencies.

```mermaid
flowchart TD
    Target["Domain / Cloud API / AI Agent Endpoint"] --> Probe["3-Pass Differential TLS 1.3 Prober<br/>X25519MLKEM768 (0x11EC) · HRR · MTU Risk · 100d PKI"]
    Target --> ID["Application & Agentic Identity Auditor<br/>OIDC JWKS (RS256/ES256) · A2A /.well-known/agent.json"]
    Code["Source Code & Cloud IaC<br/>(Go AST · Python · JS/TS · Terraform)"] --> CBOM["Mosca HNDL Prioritizer<br/>OWASP CycloneDX v1.6 CBOM + GitHub SARIF v2.1.0"]
    Probe & ID --> Grade["Readiness Grade (A+ to F) + Drop-In Remediations"]
```

---

## Key Capabilities

- **3-Pass Differential TLS 1.3 PQC Wire Prober:**
  - Verifies default negotiation of **`X25519MLKEM768` (`0x11EC`)**, `SecP256r1MLKEM768` (`0x11EB`), `SecP384r1MLKEM1024` (`0x11ED`), and pure `MLKEM1024` (`0x0202`).
  - Detects **`HelloRetryRequest` (HRR)** extra-RTT penalties, **MTU packet fragmentation risks** (`>1460B` ClientHello), **100-day certificate automation readiness**, and **Cloudflare/CloudFront/Fastly Edge-vs-Origin termination gaps**.
- **OAuth / OIDC JWKS & Agentic (`A2A`) Identity Quantum Auditor:**
  - Automatically inspects `/.well-known/openid-configuration`, `jwks_uri`, and `/.well-known/agent.json` mapped to **OWASP Agentic Top 10 (`ASI03`, `ASI07`)** and **OWASP Non-Human Identities (NHI)**.
- **Go AST + Multi-Language `CycloneDX v1.6 CBOM` & `SARIF` Scanner:**
  - Prioritizes findings using **Mosca's HNDL Inequality** ($X_{\text{shelf-life}} + Y_{\text{migration}} > Z_{\text{CRQC}}$) so teams fix urgent public-key HNDL exposure before low-risk legacy warnings.
- **Native NIST FIPS 203 `ML-KEM-768` + `AES-256-GCM` Envelope Vault:**
  - Built-in microsecond benchmark & reference hybrid envelope encryptor for Cloud Vector DB / RAG chunks (`ASI06`) and A2A state payloads.
- **SSRF-Hardened Interactive Web Scorecard (`pqc-pulse serve`):**
  - Self-contained web UI with DNS/IP SSRF guard blocking loopback, RFC1918, and cloud metadata (`169.254.169.254`) probes by default.

---

## Quick Start (1 Command, Zero Dependencies)

```bash
# 1. Run deterministic unit, SSRF & loopback X25519MLKEM768 TLS 1.3 tests
go test -v ./...

# 2. Build single binary
go build -o pqc-pulse ./cmd/pqc-pulse

# 3. Audit live domains & OIDC providers
./pqc-pulse probe cloudflare.com
./pqc-pulse probe accounts.google.com

# 4. Generate OWASP CycloneDX v1.6 CBOM & GitHub SARIF for any repository
./pqc-pulse scan . --cbom cbom-cyclonedx-1.6.json --sarif pqc-pulse.sarif --shelf-life 10

# 5. Benchmark native Go 1.27 NIST FIPS 203 ML-KEM-768
./pqc-pulse bench-kem --iter 500

# 6. Launch interactive Web Scorecard Dashboard
./pqc-pulse serve --addr 127.0.0.1:8090
```

---

## Security & Threat Model
See [THREAT_MODEL.md](./THREAT_MODEL.md) for full STRIDE analysis, SSRF defenses, AEAD context binding, and known architectural trade-offs.

---

## Author
Designed and engineered by **Sandeep** ([sandeepsec.pages.dev](https://sandeepsec.pages.dev) · [GitHub](https://github.com/realsandeep1271-ui) · [LinkedIn](https://www.linkedin.com/in/sandeepsec)).
