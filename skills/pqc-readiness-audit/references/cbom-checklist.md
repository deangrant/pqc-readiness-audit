# CBOM manual checklist

Load this file after `scripts/cbom_scan.py`. Cover surfaces static scanning
misses: configs, IaC, CI/CD, managed services, and vendor docs.

Promote an item to the CBOM table only when you have a concrete
`component + evidence` pair (file path, console setting, or ticket).

## Transport and network

- [ ] Edge / load balancer / CDN TLS termination (version, cipher suites, groups)
- [ ] Origin / backend TLS (CDN→origin, LB→app) — hybrid negotiation is **per hop**
- [ ] mTLS between services (cert algorithms, rotation)
- [ ] Database and cache TLS (Postgres, MySQL, Redis, Mongo)
- [ ] VPN and SSH (OpenSSH KEX; prefer `mlkem768x25519-sha256` where available)
- [ ] Service mesh sidecars (Envoy/Linkerd TLS settings)
- [ ] Record runtime: OpenSSL, BoringSSL, Go `crypto/tls`, rustls, JDK, SChannel

Manual ripgrep leads:

```bash
rg -n -i 'tls|ssl_protocols|minversion|curves|groups|x25519|cipher' \
  --glob '!**/node_modules/**' --glob '!**/.git/**'
rg -n -i 'KexAlgorithms|HostKeyAlgorithms|Ciphers' \
  --glob '*ssh*' --glob '*.conf'
```

## Auth and tokens

- [ ] JWT signing alg (RS*/ES*/EdDSA vs HS*) and key rotation (`kid`)
- [ ] OAuth / OIDC IdP token signing and JWKS publishing
- [ ] Session cookies (signing vs encryption; size caps)
- [ ] Passkeys / WebAuthn (algorithms offered)
- [ ] Webhook HMAC secrets (symmetric → usually NO KNOWN PQ EXPOSURE)
- [ ] Firmware, container, and release signing (long-lived → often P0)
- [ ] Code-signing certs and Sigstore / cosign setup

```bash
rg -n -i 'RS256|ES256|EdDSA|HS256|jwks|jsonwebtoken|jose|oidc' \
  --glob '!**/node_modules/**'
rg -n -i 'cosign|sigstore|codesign|firmware.*sign' \
  --glob '!**/node_modules/**'
```

## Data at rest

- [ ] Application-level encryption libraries and wrapping keys
- [ ] KMS / HSM key specs (RSA wrap vs AES symmetric)
- [ ] Disk / volume encryption (usually AES → NO KNOWN PQ EXPOSURE)
- [ ] Backup and object-storage encryption (who holds the KEK?)
- [ ] Hardcoded keys, PEMs, or certs in-repo
- [ ] Secrets managers (algorithm of envelope encryption)

```bash
rg -n -i 'RSA_2048|ECC_NIST|GenerateDataKey|encrypt\(|AES[_-]?GCM|Fernet|kms' \
  --glob '!**/node_modules/**'
rg -n 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' -g '!**/.git/**'
```

## Obsolete primitives (FIX NOW candidates)

- [ ] RSA modulus < 2048
- [ ] SHA-1 or MD5 used for security (signatures, password storage, certs)
- [ ] TLS 1.0 / 1.1 still offered
- [ ] Legacy finite-field DH with weak groups
- [ ] `InsecureSkipVerify`, `verify=False`, `rejectUnauthorized: false` in production paths

## Crypto-agility blockers (P1)

- [ ] Hardcoded `alg` / single `kid` with no rotation path
- [ ] Certificate or public-key pinning without an emergency unpin plan
- [ ] Runtime older than the version that ships hybrid TLS (see algorithms.md)
- [ ] `VARCHAR(255)` / fixed buffers for signatures, tokens, or key material
- [ ] Protobuf / Thrift fields with tiny `bytes` size limits for keys
- [ ] API gateways that reject ClientHello records large enough for hybrid shares

```bash
rg -n -i 'VARCHAR\s*\(\s*255\s*\)' -g '*.sql' -g '*.prisma' -g '*.go'
rg -n -i 'pinning|PublicKeyPins|certificate.?pinn'
```

## CI/CD and supply chain

- [ ] Pipeline signing and artifact attestation algorithms
- [ ] Dependency compilers / base images that pin OpenSSL or Go versions
- [ ] Secrets scanned into git history (rotate; treat as P0 if asymmetric wrap keys)

## Vendors to question (feeds Phase 3)

For each cloud, CDN, KMS, IdP, and mobile push provider, capture:

1. Do you offer hybrid TLS (X25519MLKEM768) on customer-facing and origin hops?
2. Which ML-KEM / ML-DSA parameter sets can customers select in KMS/HSM?
3. What is your published PQC roadmap date for signatures used in your API tokens?
4. Do size limits on headers, cookies, or metadata grow to fit ML-DSA signatures?
5. Can we disable classical-only algorithms without a global outage?

## Recording template

| Component | Evidence | Algorithm / lib | Notes |
| --------- | -------- | --------------- | ----- |
| e.g. CloudFront→origin | console screenshot / IaC path | TLS 1.3 / X25519 | Hybrid not confirmed |
