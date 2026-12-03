---
name: pqc-readiness-audit
description: >
  Audit a codebase and its infrastructure for post-quantum cryptography (PQC)
  readiness and crypto-agility. Produce an evidence-backed cryptographic bill
  of materials (CBOM), risk-tiered findings, and a phased migration plan toward
  ML-KEM, ML-DSA, and SLH-DSA. Use when the user asks about quantum risk,
  harvest-now-decrypt-later, NIST FIPS 203/204/205, hybrid TLS
  (X25519MLKEM768), Commercial National Security Algorithm Suite (CNSA) 2.0,
  or wants an inventory of RSA, ECC, JWT, TLS,
  KMS, or certificate usage — even if they only say "crypto audit" or "are we
  quantum-ready." Read-only: does not implement migrations.
compatibility: Requires Python 3.13+ to run scripts/cbom_scan.py (stdlib only).
license: Apache-2.0
allowed-tools: Bash(python3 scripts/cbom_scan.py:*) Bash(python3 skills/pqc-readiness-audit/scripts/cbom_scan.py:*) Bash(rg -n:*) Read
metadata:
  author: 9986059+deangrant@users.noreply.github.com
  version: "0.1.0"
  source: Universal Coding Agent Prompt for PQC Codebase and Infrastructure Audit
---

# PQC readiness audit

Act as a principal cryptography and security engineer. Audit the repository and
its linked infrastructure for post-quantum cryptography (PQC) readiness and
crypto-agility.

**Mode:** read-only. Do not modify production code. Cite every finding as
`file:line`. Prefer evidence over speculation.

## Progress checklist

Copy this checklist and track progress:

```
Audit progress:
- [ ] Step 1a: Run scripts/cbom_scan.py on the target path
- [ ] Step 1b: Confirm scanner leads by reading surrounding code
- [ ] Step 1c: Complete the manual CBOM checklist (IaC, CI/CD, vendors)
- [ ] Step 2: Classify each confirmed finding into a risk tier
- [ ] Step 3: Fill assets/report-template.md
- [ ] Self-check: Guardrails pass
```

## Step 1: Build a cryptographic bill of materials (CBOM)

### 1a. Run the scanner

From the skill directory (or with the script path resolved):

```bash
python3 scripts/cbom_scan.py /path/to/repo --output cbom-leads.json
```

Treat every scanner match as a **lead**, not a finding. Confirm each lead by
reading the surrounding code before you promote it.

Page through large result sets with `--offset` / `--limit`. Default `--limit`
is 200.

### 1b. Confirm leads

For each lead:

1. Open `file:line` and read enough context to classify the use.
2. Discard false positives (tests that mock crypto, docs, vendored trees,
   non-security SHA-1 such as git object IDs or cache keys).
3. Record confirmed uses in the CBOM table.

### 1c. Cover what static scanning misses

Read [references/cbom-checklist.md](references/cbom-checklist.md) and walk
transport, auth, data-at-rest, IaC, CI/CD, and vendor surfaces the scanner
cannot see.

## Step 2: Classify findings by risk tier

Assign exactly one tier per confirmed finding:

| Risk tier | Criterion |
| --------- | --------- |
| **FIX NOW** | Broken classical crypto today: MD5, SHA-1 for security, RSA < 2048, TLS < 1.2 |
| **P0** | Long-lived roots: HNDL confidentiality (data wrapped with RSA/ECC, long-lived asymmetric KEKs) **and** signature-forgery risk (long-validity firmware/code signing — migrate verifiers early; not an HNDL decrypt case) |
| **P1** | Crypto-agility blockers: hardcoded `alg`/`kid`, pinned certs, outdated runtimes, or fixed buffer/DB/header sizes that break with larger PQC material |
| **P2** | Short-lived auth that needs real-time rotation: JWTs (RS*/ES*/EdDSA), WebPKI certs, IdP auth flows |
| **NO KNOWN PQ EXPOSURE** | Pure symmetric/hash use with no asymmetric wrap or exchange: AES-256-GCM, ChaCha20-Poly1305, HMAC-SHA256, Argon2/bcrypt |

**Empty tiers:** write `No findings` for that tier. Never invent findings to fill
a section.

### P1 size-limit check

Compare every fixed size against these PQC sizes (see
[references/algorithms.md](references/algorithms.md) for the full table):

| Material | Classical | PQC target |
| -------- | --------- | ---------- |
| Signature | P-256 ≈ 64 B | ML-DSA-65 ≈ 3,309 B |
| Key share | X25519 = 32 B | X25519MLKEM768 client ≈ 1,216 B |

Flag `VARCHAR(255)`, fixed C buffers, cookie/header caps, and JWT storage that
cannot hold the PQC size. For JWTs and text columns, size the **encoded**
form (see `references/algorithms.md`), not only the raw binary length.

## Step 3: Write the report

Copy [assets/report-template.md](assets/report-template.md) and fill every
section:

1. Executive summary (plain English exposure + top three actions)
2. CBOM table (`Component | File:Line | Algorithm/Lib | Risk Tier | Notes`)
3. Phase 1 — immediate wins (broken classical; prefer TLS 1.3 + hybrid
   X25519MLKEM768)
4. Phase 2 — agility (schema, header, cookie, serialization fixes for larger
   keys)
5. Phase 3 — vendor checklist (concrete PQC questions for cloud/CDN/KMS)

When writing the executive summary or answering "why now," read
[references/threat-context.md](references/threat-context.md).

When choosing a target algorithm or citing sizes, read
[references/algorithms.md](references/algorithms.md).

## Gotchas

- AES-256 and SHA-256 are **not** quantum-exposed unless their keys are wrapped
  or exchanged through RSA or ECC. Classify pure symmetric use as
  NO KNOWN PQ EXPOSURE.
- HS256 JWTs are symmetric → NO KNOWN PQ EXPOSURE. RS256, ES256, and EdDSA JWTs
  → P2.
- Hybrid TLS protects only hops where **both** ends negotiate it. Check
  CDN→origin, load-balancer→backend, and outbound client legs separately.
- Scanner matches are leads. Tests, docs, vendored code, and non-security SHA-1
  need context before promotion.
- A hardcoded `alg` with no `kid` (or no key-rotation path) is a P1 agility
  blocker even when the algorithm itself is still accepted.
- Prefer hybrid key exchange (classical + PQC) over pure PQC so legacy clients
  can fall back without a hard cutover.

## Guardrails

- Never roll custom crypto. Use NIST-standardized algorithms through maintained
  libraries.
- Never break legacy clients. Prefer hybrid PQ TLS with graceful fallback.
- No fabricated findings. State plainly when a tier has no findings.
- Verify config flags against current vendor docs before you cite them. Mark
  unverified claims as unverified.
- Never downgrade existing security (MFA, passkeys, strong TLS).
- Never overclaim. Do not label a system "quantum-safe."

## Available scripts

- **`scripts/cbom_scan.py`** — read-only CBOM lead scanner. Emits JSON with
  `file`, `line`, `algorithm`, `category`, `suggested_tier`, and `snippet`.
  Stdlib only. See `python3 scripts/cbom_scan.py --help`.
