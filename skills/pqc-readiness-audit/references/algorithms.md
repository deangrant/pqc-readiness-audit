# Algorithms and sizes

Load this file when choosing a target algorithm, checking fixed-size limits, or
citing runtime support.

## Classification cheat sheet

| Class | Examples | Audit treatment |
| ----- | -------- | --------------- |
| Classical public-key (vulnerable to cryptanalytically relevant quantum computers) | RSA, ECDSA (P-256), ECDH, X25519, Ed25519, secp256k1, DH, DSA | Inventory; tier by lifetime and role |
| Symmetric / hashes (no known PQ break at standard sizes) | AES-256, ChaCha20-Poly1305, SHA-256/384, HMAC, Argon2, bcrypt | NO KNOWN PQ EXPOSURE unless keys wrap through classical public-key |
| NIST PQC standards | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | Target algorithms; still require hybrid transition planning |

## Target algorithms

### Key encapsulation (KEM)

- **ML-KEM** (FIPS 203), formerly Kyber.
- Prefer security category 3 for general use: **ML-KEM-768**.
- For web/TLS: prefer hybrid **X25519MLKEM768** (classical X25519 + ML-KEM-768).

### Signatures

- **ML-DSA** (FIPS 204), formerly Dilithium. Common parameter sets: ML-DSA-44, ML-DSA-65, ML-DSA-87.
- **SLH-DSA** (FIPS 205), formerly SPHINCS+. Use when hash-based signatures fit the threat model (larger signatures, conservative assumptions).

## Size table (P1 agility checks)

Sizes below are **raw binary**. When you audit JWTs, cookies, headers, or text
columns, compare the limit against the **serialized** form (base64url / PEM /
hex) plus envelope overhead. Example: an ML-DSA-65 signature is 3,309 B raw ≈
4,412 base64url characters before the JWS header, payload, and separators
(RFC 7515).

| Material | Classical size (raw) | PQC size (raw) | Notes |
| -------- | -------------------- | -------------- | ----- |
| ECDSA P-256 signature | ~64 B | — | Common JWT/WebPKI baseline |
| ML-DSA-44 signature | — | 2,420 B | FIPS 204 |
| ML-DSA-65 signature | — | 3,309 B | Default planning target for many apps |
| ML-DSA-87 signature | — | 4,627 B | Higher category |
| SLH-DSA-SHA2-128s signature | — | 7,856 B | Small/slow parameter set |
| SLH-DSA-SHA2-128f signature | — | 17,088 B | Fast parameter set; large |
| X25519 key share | 32 B | — | TLS 1.3 classical |
| ML-KEM-768 encapsulation key | — | 1,184 B | Public key |
| ML-KEM-768 ciphertext | — | 1,088 B | Encapsulated secret |
| X25519MLKEM768 client key share | — | ~1,216 B | Hybrid TLS ClientHello share |
| X25519MLKEM768 server key share | — | ~1,120 B | Hybrid TLS ServerHello share |

Rule of thumb: any store or buffer capped near 255–512 bytes (raw or encoded)
will reject ML-DSA signatures and hybrid TLS shares.

## Runtime support (verify before citing)

Confirm the exact version in the target environment. Mark unverified claims as
unverified in the report.

| Stack | PQC-related support | Source checked |
| ----- | ------------------- | -------------- |
| **OpenSSL 3.5+** | ML-KEM, ML-DSA, SLH-DSA; TLS 1.3 hybrids including X25519MLKEM768 (default preferred group); also SecP256r1MLKEM768, SecP384r1MLKEM1024 | [OpenSSL 3.5 notes](https://openssl.org/news/openssl-3.5-notes/), [SSL_CONF_cmd](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/) |
| **Go 1.24+ `crypto/tls`** | `X25519MLKEM768` enabled by default when `CurvePreferences` is nil; disable with `GODEBUG=tlsmlkem=0`. Go 1.26+ also defaults SecP256r1MLKEM768 / SecP384r1MLKEM1024 | [Go 1.24 notes](https://go.dev/doc/go1.24), [pkg.go.dev/crypto/tls](https://pkg.go.dev/crypto/tls) |
| **OpenSSH** | `sntrup761x25519-sha512` since 9.0 (default from 9.0); `mlkem768x25519-sha256` since 9.9, default in 10.0; 10.1 warns on non-PQ KEX | [openssh.org/pq.html](https://www.openssh.org/pq.html) |
| **BoringSSL / rustls / JDK** | Support varies by release train | Verify against current vendor docs before citing a flag |

### Example config hints (re-verify)

Prefer hybrid groups first while **retaining** the classical groups existing
peers still need (X25519, P-256, and other previously offered groups). Replacing
the full list with only hybrid + X25519 breaks P-256-only peers.

OpenSSL 3.5 groups (illustrative — keep prior classical groups as fallbacks):

```text
Groups = X25519MLKEM768:X25519:P-256:P-384
```

Go: leave `CurvePreferences` nil to use defaults (hybrid preferred, classical
retained). If you set an explicit allow list, include every classical group your
peers still negotiate:

```go
cfg := &tls.Config{
    CurvePreferences: []tls.CurveID{
        tls.X25519MLKEM768,
        tls.X25519,
        tls.CurveP256,
        tls.CurveP384,
    },
}
```

OpenSSH client preference — prefix with `^` so these groups are preferred while
the rest of the OpenSSH default set remains available as fallback:

```text
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512
```

## Migration preference order

1. Fix FIX NOW broken classical crypto.
2. Enable TLS 1.3 everywhere; prefer hybrid X25519MLKEM768 on each hop.
3. Expand schemas and buffers for PQC sizes (Phase 2 agility).
4. Move long-lived asymmetric wrapping and signing to ML-KEM / ML-DSA (or SLH-DSA where required).
5. Rotate short-lived auth (JWTs, WebPKI) once IdP and clients negotiate PQC or hybrid.
