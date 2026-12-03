# Post-quantum cryptography readiness audit

This repository packages an [Agent Skills](https://agentskills.io/specification)-compatible skill that runs a **read-only** post-quantum cryptography (PQC) readiness and crypto-agility audit. The skill builds a cryptographic bill of materials (CBOM), classifies confirmed uses into risk tiers, and fills a phased migration report aimed at ML-KEM, ML-DSA, and SLH-DSA (with hybrid TLS such as X25519MLKEM768). It does **not** modify production code and does **not** declare any system “quantum-safe.”

Skill version: **0.1.0** (see [`skills/pqc-readiness-audit/SKILL.md`](skills/pqc-readiness-audit/SKILL.md) frontmatter). License: [Apache-2.0](LICENSE).

## Table of contents

- [Audience, prerequisites, and scope](#audience-prerequisites-and-scope)
- [Repository layout](#repository-layout)
- [Architecture and workflow](#architecture-and-workflow)
- [Install the skill](#install-the-skill)
- [Quick start](#quick-start)
- [Audit methodology](#audit-methodology)
- [Risk tiers](#risk-tiers)
- [P1 size-limit check](#p1-size-limit-check)
- [`cbom_scan.py` reference](#cbom_scanpy-reference)
- [Reference documents](#reference-documents)
- [Report template](#report-template)
- [Gotchas](#gotchas)
- [Guardrails](#guardrails)
- [Glossary](#glossary)
- [Development and validation](#development-and-validation)
- [License](#license)

## Audience, prerequisites, and scope

**Primary readers:** security engineers and cryptography practitioners who need an evidence-backed PQC readiness review of a codebase and its linked infrastructure.

**Secondary readers:** agent authors who install or extend the skill; platform engineers who run `cbom_scan.py` without an agent.

### Prerequisites

- Python **3.13+** (standard library only for the scanner)
- An Agent Skills–compatible agent if you want the full guided workflow (for example Cursor or another client that loads `SKILL.md`)
- Optional: [`rg`](https://github.com/BurntSushi/ripgrep) (ripgrep) for the manual patterns in the CBOM checklist

### In scope

- Inventory of classical public-key, deprecated, JWT, PEM, KMS, agility, and PQC algorithm leads in source and config trees
- Manual checklist coverage for transport, auth, data at rest, infrastructure as code (IaC), CI/CD, and vendors
- Risk-tier classification and a structured remediation report

### Out of scope (non-goals)

- Implementing migrations or patching production code
- Labeling a system “quantum-safe,” “quantum-resistant,” or “post-quantum ready” without hop-by-hop evidence
- Treating scanner matches as confirmed findings without human or agent review of surrounding code
- Asserting unverified threat claims from marketing or infographic sources (see [threat context](skills/pqc-readiness-audit/references/threat-context.md))

## Repository layout

```text
.
├── LICENSE
├── README.md
└── skills/
    └── pqc-readiness-audit/
        ├── SKILL.md                 # Agent instructions + frontmatter
        ├── scripts/
        │   └── cbom_scan.py         # Read-only CBOM lead scanner
        ├── references/
        │   ├── threat-context.md    # Why now; HNDL vs forgery clocks
        │   ├── algorithms.md        # FIPS sizes; hybrid TLS hints
        │   └── cbom-checklist.md    # Manual inventory beyond static scan
        └── assets/
            └── report-template.md   # Deliverable report skeleton
```

| Path | Role |
| ---- | ---- |
| [`SKILL.md`](skills/pqc-readiness-audit/SKILL.md) | Skill metadata and the mandatory audit procedure |
| [`scripts/cbom_scan.py`](skills/pqc-readiness-audit/scripts/cbom_scan.py) | Stdlib-only scanner that emits JSON **leads** |
| [`references/`](skills/pqc-readiness-audit/references/) | Progressive disclosure: load only when the task needs them |
| [`assets/report-template.md`](skills/pqc-readiness-audit/assets/report-template.md) | Report sections the auditor must fill |
| [`LICENSE`](LICENSE) | Full Apache License 2.0 text |

The skill directory name must match the frontmatter `name`: `pqc-readiness-audit`.

## Architecture and workflow

```mermaid
flowchart LR
  scan["1a Run cbom_scan.py"] --> confirm["1b Confirm leads at file:line"]
  confirm --> manual["1c Manual CBOM checklist"]
  manual --> classify["2 Assign risk tier"]
  classify --> report["3 Fill report template"]
  report --> guard["Guardrail self-check"]
  guard -->|fails| classify
```

Progressive disclosure (when the agent should open each file):

| File | Load when |
| ---- | --------- |
| [`references/threat-context.md`](skills/pqc-readiness-audit/references/threat-context.md) | Writing the executive summary or answering “why now” |
| [`references/algorithms.md`](skills/pqc-readiness-audit/references/algorithms.md) | Choosing a target algorithm or checking size limits |
| [`references/cbom-checklist.md`](skills/pqc-readiness-audit/references/cbom-checklist.md) | After the scan, for IaC, CI/CD, vendors, and multi-hop TLS |
| [`assets/report-template.md`](skills/pqc-readiness-audit/assets/report-template.md) | Producing the deliverable |

**Lead vs finding:** every scanner match is a **lead**. Promote a lead to a **finding** only after you read surrounding code and discard false positives (tests, docs, vendored trees, non-security SHA-1 such as git object IDs or cache keys).

## Install the skill

Copy or symlink the skill directory into a location your agent discovers at session start. Common layouts:

| Client convention | Example path |
| ----------------- | ------------ |
| Project skill (this repo) | `skills/pqc-readiness-audit/` |
| Cursor project skills | `.cursor/skills/pqc-readiness-audit/` |
| agentskills.io / VS Code-style | `.agents/skills/pqc-readiness-audit/` |
| Personal Cursor skills | `~/.cursor/skills/pqc-readiness-audit/` |

Example (project-local Cursor skills directory):

```bash
mkdir -p .cursor/skills
ln -s ../../skills/pqc-readiness-audit .cursor/skills/pqc-readiness-audit
```

Confirm the directory name remains `pqc-readiness-audit` so it matches `name` in `SKILL.md`.

Frontmatter fields of note:

| Field | Value |
| ----- | ----- |
| `name` | `pqc-readiness-audit` |
| `compatibility` | Requires Python 3.13+ to run `scripts/cbom_scan.py` (stdlib only) |
| `license` | `Apache-2.0` |
| `allowed-tools` | `Bash(python3 scripts/cbom_scan.py:*) Bash(python3 skills/pqc-readiness-audit/scripts/cbom_scan.py:*) Bash(rg -n:*) Read` (experimental; clients may ignore) |
| `metadata.version` | `0.1.0` |

## Quick start

### Standalone scanner

From the skill directory:

```bash
cd skills/pqc-readiness-audit
python3 scripts/cbom_scan.py /path/to/repo --output cbom-leads.json
```

Diagnostics go to stderr (file and lead counts). JSON goes to stdout or `--output`.

### Agent-invoked audit

In an agent chat that has the skill installed, ask for a full PQC readiness review. Example prompts:

- “Run a post-quantum cryptography readiness audit on this repository.”
- “Build a CBOM and risk-tiered PQC migration plan; do not modify code.”
- “Are we quantum-ready? Inventory RSA, ECC, JWT, TLS, and KMS usage.”

The agent should load `SKILL.md`, run the scanner, confirm leads, complete the manual checklist, and fill the report template.

## Audit methodology

Copy this checklist and track progress:

```text
Audit progress:
- [ ] Step 1a: Run scripts/cbom_scan.py on the target path
- [ ] Step 1b: Confirm scanner leads by reading surrounding code
- [ ] Step 1c: Complete the manual CBOM checklist (IaC, CI/CD, vendors)
- [ ] Step 2: Classify each confirmed finding into a risk tier
- [ ] Step 3: Fill assets/report-template.md
- [ ] Self-check: Guardrails pass
```

### Step 1a — Run the scanner

```bash
python3 scripts/cbom_scan.py /path/to/repo --output cbom-leads.json
```

Page large result sets with `--offset` / `--limit`. Default `--limit` is **200**.

### Step 1b — Confirm leads

For each lead:

1. Open `file:line` and read enough context to classify the use.
2. Discard false positives (mock crypto in tests, documentation, vendored trees, non-security hashes).
3. Record confirmed uses in the CBOM table.

### Step 1c — Manual CBOM coverage

Static scanning misses edge TLS hops, managed KMS console settings, and vendor roadmaps. Follow [`references/cbom-checklist.md`](skills/pqc-readiness-audit/references/cbom-checklist.md) for transport, auth, data at rest, obsolete primitives, agility blockers, CI/CD, and vendor questions.

### Step 2 — Classify by risk tier

Assign **exactly one** risk tier per confirmed finding. If a tier has nothing confirmed, write `No findings` for that tier. Never invent findings to fill a section.

### Step 3 — Write the report

Copy [`assets/report-template.md`](skills/pqc-readiness-audit/assets/report-template.md) and complete every section (executive summary, CBOM table, findings by tier, Phases 1–3, self-check).

## Risk tiers

| Risk tier | Criterion |
| --------- | --------- |
| **FIX NOW** | Broken classical crypto today: MD5, SHA-1 used for security, RSA &lt; 2048, TLS &lt; 1.2 |
| **P0** | Long-lived roots: harvest now, decrypt later (**HNDL**) confidentiality (data wrapped with RSA/ECC, long-lived asymmetric key-encryption keys) **and** signature-forgery risk (long-validity firmware/code signing — migrate verifiers early; not an HNDL decrypt case) |
| **P1** | Crypto-agility blockers: hardcoded `alg`/`kid`, pinned certificates, outdated runtimes, or fixed buffer/DB/header sizes that break with larger PQC material |
| **P2** | Short-lived auth that needs real-time rotation: JWTs (RS\*/ES\*/EdDSA), WebPKI certificates, identity-provider auth flows |
| **NO KNOWN PQ EXPOSURE** | Pure symmetric/hash use with no asymmetric wrap or exchange: AES-256-GCM, ChaCha20-Poly1305, HMAC-SHA256, Argon2/bcrypt |

### Risk clocks (threat model)

| Clock | Affects | Migration style |
| ----- | ------- | --------------- |
| **HNDL** | Long-lived **confidentiality**: archived TLS captures, encrypted backups, RSA/ECC wrapping | Start now; broken confidentiality cannot be restored |
| **Long-lived signature forgery** | Firmware, release, and code-signing roots | Migrate verifiers (then signers) before classical signatures become forgeable; keep early P0 priority |
| **Agility first** | Short-lived auth: logins, tokens, session certificates | Build rotation and algorithm negotiation for real-time cutover |

Prioritize FIX NOW, then P0 (HNDL and long-lived signing), then P1 agility, then P2 short-lived auth. Do not describe firmware or code signatures as HNDL disclosure.

Verified public context for “why now” (2 Dec 2026 CISA / NSA / ONCD joint statement) lives in [`references/threat-context.md`](skills/pqc-readiness-audit/references/threat-context.md). Mark infographic-only claims as unverified.

## P1 size-limit check

Sizes below are **raw binary**. For JSON Web Tokens (JWTs), cookies, headers, and text columns, compare limits against the **serialized** form (base64url / PEM / hex) plus envelope overhead. Example: an ML-DSA-65 signature is 3,309 B raw ≈ 4,412 base64url characters before the JWS header, payload, and separators ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html)).

| Material | Classical (raw) | PQC target (raw) |
| -------- | --------------- | ---------------- |
| Signature | P-256 ≈ 64 B | ML-DSA-65 ≈ 3,309 B |
| Key share | X25519 = 32 B | X25519MLKEM768 client ≈ 1,216 B |

Flag `VARCHAR(255)`, fixed C buffers, cookie/header caps, and JWT storage that cannot hold the PQC (or encoded) size. Full parameter-set table: [`references/algorithms.md`](skills/pqc-readiness-audit/references/algorithms.md).

## `cbom_scan.py` reference

Path: [`skills/pqc-readiness-audit/scripts/cbom_scan.py`](skills/pqc-readiness-audit/scripts/cbom_scan.py).

### Behavior

- **Read-only:** never writes into the scan tree except the optional `--output` report file you name
- **Dependencies:** Python 3 standard library only
- **Output:** JSON on stdout by default; use `--output FILE` to write the report to disk
- **Diagnostics:** progress and warnings on stderr
- **Idempotent:** safe to re-run; when `--output` points inside the scan root, that file is excluded from discovery so prior reports do not pollute pagination

### Command-line interface

```text
usage: cbom_scan.py [-h] [--output FILE] [--limit N] [--offset N]
                    [--exclude GLOB]
                    [path]
```

| Argument | Default | Description |
| -------- | ------- | ----------- |
| `path` | `.` | Directory or file to scan |
| `--output`, `-o` | (stdout) | Write JSON to `FILE` instead of stdout |
| `--limit N` | `200` | Maximum leads to return after offset |
| `--offset N` | `0` | Skip the first N leads before applying `--limit` |
| `--exclude GLOB` | (none) | Glob relative to the scan root; repeatable; supports `**` across path segments |

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Scan completed |
| `2` | Validation or setup failure (see below) |

Exit `2` cases include:

- Scan `path` does not exist
- `--limit` or `--offset` &lt; 0
- `--output` refers to the same file as the scan input (resolved path or hard-link inode)
- Scan root directory cannot be enumerated (permissions)

Errors name the entity and how to fix it. Example (tested):

```text
Error: path '/tmp/nope-pqc-x' was not found. Pass an existing directory or file, for example: python3 scripts/cbom_scan.py .
```

```text
Error: --output '.../sample.py' refers to the same file as the scan input '.../sample.py'. Pass a different report path, for example: python3 scripts/cbom_scan.py ... --output cbom-leads.json
```

### Discovery rules

The walker skips:

| Kind | Examples |
| ---- | -------- |
| Directories | `.git`, `node_modules`, `vendor`, `dist`, `build`, `.venv`, `venv`, `__pycache__`, `.next`, `target`, `Pods`, and other VCS/cache names listed in the script |
| Binary / media suffixes | `.png`, `.pdf`, `.zip`, `.so`, `.wasm`, `.pyc`, `.lock`, and related suffixes in `SKIP_SUFFIXES` |
| Large files | Larger than **1,000,000** bytes |
| Non-text | Unknown extensions that contain a NUL byte in the first 8 KiB |

`--exclude` uses a custom `**`-aware matcher so `**/testdata/**` excludes nested paths such as `src/testdata/nested/key.pem` (pathlib `match` is not sufficient for those recursive globs). Leading dots on names like `.env` are preserved when matching `*.env`.

Exclusions run **before** `Path.resolve()` so excluded symlink loops cannot abort the scan. Unusable entries that raise `OSError` or `RuntimeError` on resolve are skipped.

### JSON report schema

Top-level object:

| Field | Type | Description |
| ----- | ---- | ----------- |
| `root` | string | Resolved scan root |
| `offset` | number | Requested offset |
| `limit` | number | Requested limit |
| `returned` | number | Length of `findings` in this page |
| `total_matches` | number | Total leads before paging |
| `summary` | object | `total`, `by_algorithm`, `by_tier` for the **returned** page |
| `findings` | array | Lead objects (see below) |
| `notes` | string[] | Reminder that matches are leads; tiers are hints |

Each `findings[]` element:

| Field | Type | Description |
| ----- | ---- | ----------- |
| `file` | string | Path relative to the scan root when possible |
| `line` | number | 1-based line number |
| `algorithm` | string | Rule id (for example `MD5`, `JWT-RS`) |
| `category` | string | `deprecated`, `transport`, `auth`, `data_at_rest`, or `agility` |
| `suggested_tier` | string | Starting risk-tier hint |
| `snippet` | string | Collapsed line text (max ~160 characters) |
| `note` | string | Optional rule note (often set for positive PQC evidence) |

### Detection rules

| Algorithm id | Category | Suggested tier | What it targets (summary) |
| ------------ | -------- | -------------- | ------------------------- |
| `MD5` | deprecated | FIX NOW | `md5` / Java `MessageDigest` MD5 |
| `SHA-1` | deprecated | FIX NOW | `sha1` / `SHA-1` digests |
| `TLS<1.2` | deprecated | FIX NOW | Bare `TLSv1` / `TLSv1.0` / `TLSv1.1`; Go `VersionTLS10`/`11` (not `TLSv1.2`/`1.3`) |
| `InsecureSkipVerify` | deprecated | FIX NOW | TLS verify disabled |
| `RSA<2048` | deprecated | FIX NOW | 512/1024-bit RSA generation hints |
| `RSA` | data_at_rest | P0 | RSA-2048+ and related APIs |
| `ECDSA/P-256` | auth | P2 | P-256 / ECDSA / ES256 |
| `X25519` | transport | P2 | Classical X25519 (not X25519MLKEM768) |
| `Ed25519` | auth | P2 | Ed25519 / EdDSA |
| `secp256k1` | auth | P2 | secp256k1 / ES256K |
| `DH/DSA` | transport | P0 | Diffie–Hellman / DSA patterns |
| `JWT-RS` | auth | P2 | RS256/384/512 |
| `JWT-ES` | auth | P2 | ES256/384/512 |
| `JWT-EdDSA` | auth | P2 | EdDSA JWT alg |
| `JWT-HS` | auth | NO KNOWN PQ EXPOSURE | HS256/384/512 (symmetric) |
| `PEM-private-key` | data_at_rest | P0 | PEM private key headers |
| `PEM-certificate` | transport | P2 | PEM certificate headers |
| `KMS-RSA` | data_at_rest | P0 | Cloud KMS RSA key specs / RSAES-OAEP |
| `KMS-ECC` | data_at_rest | P0 | Cloud KMS ECC / ECDSA_SHA\_\* |
| `KMS-symmetric` | data_at_rest | NO KNOWN PQ EXPOSURE | `SYMMETRIC_DEFAULT` / AES_256-style specs |
| `VARCHAR-255-near-crypto` | agility | P1 | `VARCHAR(255)` near key/sig/token columns |
| `hardcoded-alg` | agility | P1 | Hardcoded RS256/ES256/EdDSA/PS256 |
| `ML-KEM` | transport | NO KNOWN PQ EXPOSURE | ML-KEM / X25519MLKEM768 / mlkem768x25519 (verify every hop) |
| `ML-DSA` | auth | NO KNOWN PQ EXPOSURE | ML-DSA / Dilithium (confirm production use) |
| `SLH-DSA` | auth | NO KNOWN PQ EXPOSURE | SLH-DSA / SPHINCS+ |

Multiple rules may match the same line (for example `JWT-RS` and `hardcoded-alg`). Re-classify after context review.

### Tested examples

Show help:

```bash
python3 skills/pqc-readiness-audit/scripts/cbom_scan.py --help
```

Scan a tree and write a report (stderr shows counts; JSON is the report):

```bash
python3 skills/pqc-readiness-audit/scripts/cbom_scan.py /path/to/repo \
  --output cbom-leads.json
```

Paginate:

```bash
python3 skills/pqc-readiness-audit/scripts/cbom_scan.py /path/to/repo \
  --limit 50 --offset 50
```

Exclude nested fixtures:

```bash
python3 skills/pqc-readiness-audit/scripts/cbom_scan.py /path/to/repo \
  --exclude '**/testdata/**'
```

Illustrative JSON from a fixture scan (`--limit 3`; verified against the live script):

```json
{
  "root": "/tmp/pqc-readme-fixture",
  "offset": 0,
  "limit": 3,
  "returned": 3,
  "total_matches": 3,
  "summary": {
    "total": 3,
    "by_algorithm": {
      "JWT-RS": 1,
      "MD5": 1,
      "hardcoded-alg": 1
    },
    "by_tier": {
      "FIX NOW": 1,
      "P1": 1,
      "P2": 1
    }
  },
  "findings": [
    {
      "file": "src/sample.py",
      "line": 2,
      "algorithm": "MD5",
      "category": "deprecated",
      "suggested_tier": "FIX NOW",
      "snippet": "hashlib.md5(b\"x\")",
      "note": ""
    },
    {
      "file": "src/sample.py",
      "line": 3,
      "algorithm": "JWT-RS",
      "category": "auth",
      "suggested_tier": "P2",
      "snippet": "alg = \"RS256\"",
      "note": ""
    },
    {
      "file": "src/sample.py",
      "line": 3,
      "algorithm": "hardcoded-alg",
      "category": "agility",
      "suggested_tier": "P1",
      "snippet": "alg = \"RS256\"",
      "note": ""
    }
  ],
  "notes": [
    "Treat every match as a lead. Confirm by reading surrounding code before promoting to a finding.",
    "suggested_tier is a starting hint; re-classify after context review."
  ]
}
```

## Reference documents

| Document | Purpose |
| -------- | ------- |
| [`references/threat-context.md`](skills/pqc-readiness-audit/references/threat-context.md) | Verified Dec 2026 joint-statement facts; HNDL vs forgery vs agility clocks; phrasing rules |
| [`references/algorithms.md`](skills/pqc-readiness-audit/references/algorithms.md) | Classical vs PQC classification; FIPS 203/204/205 sizes; OpenSSL / Go / OpenSSH hybrid hints (re-verify before citing) |
| [`references/cbom-checklist.md`](skills/pqc-readiness-audit/references/cbom-checklist.md) | Manual inventory checklists and `rg` patterns for surfaces the scanner cannot see |

Target algorithms the skill plans toward:

- **Key encapsulation:** ML-KEM (FIPS 203); prefer ML-KEM-768; for web/TLS prefer hybrid **X25519MLKEM768**
- **Signatures:** ML-DSA (FIPS 204); SLH-DSA (FIPS 205) when hash-based signatures fit the threat model

Prefer hybrid key exchange (classical + PQC) over pure PQC so legacy clients can fall back without a hard cutover. Retain classical groups peers still need (for example P-256) when you configure preference lists. See algorithms.md for OpenSSL `Groups`, Go `CurvePreferences`, and OpenSSH `KexAlgorithms ^…` examples.

## Report template

Deliverable skeleton: [`assets/report-template.md`](skills/pqc-readiness-audit/assets/report-template.md).

Required sections:

1. Executive summary (verdict, top three actions, scope metadata)
2. CBOM table (`Component | File:Line | Algorithm / Lib | Risk Tier | Notes`)
3. Findings by risk tier (FIX NOW, P0, P1, P2, NO KNOWN PQ EXPOSURE)
4. Phase 1 — immediate wins (broken classical; TLS 1.3; hybrid X25519MLKEM768 with fallback)
5. Phase 2 — agility (schemas, headers, cookies, serialization for PQC sizes)
6. Phase 3 — vendor checklist (CDN, load balancer, KMS/HSM, IdP, object storage, SDKs)
7. Self-check (evidence citations, empty tiers, no custom crypto, no “quantum-safe” label)

## Gotchas

- AES-256 and SHA-256 are **not** quantum-exposed unless keys wrap or exchange through RSA or ECC. Classify pure symmetric use as NO KNOWN PQ EXPOSURE.
- HS256 JWTs are symmetric → NO KNOWN PQ EXPOSURE. RS256, ES256, and EdDSA JWTs → P2.
- Hybrid TLS protects only hops where **both** ends negotiate it. Check CDN→origin, load-balancer→backend, and outbound client legs separately.
- Scanner matches are leads. Tests, docs, vendored code, and non-security SHA-1 need context before promotion.
- A hardcoded `alg` with no `kid` (or no key-rotation path) is a P1 agility blocker even when the algorithm itself is still accepted.
- Prefer hybrid key exchange over pure PQC so legacy clients can fall back.

## Guardrails

- Never roll custom crypto. Use NIST-standardized algorithms through maintained libraries.
- Never break legacy clients. Prefer hybrid PQ TLS with graceful fallback.
- No fabricated findings. State plainly when a tier has no findings.
- Verify config flags against current vendor docs before you cite them. Mark unverified claims as unverified.
- Never downgrade existing security (MFA, passkeys, strong TLS).
- Never overclaim. Do not label a system “quantum-safe.”

## Glossary

| Term | Definition |
| ---- | ---------- |
| **PQC** | Post-quantum cryptography — public-key algorithms designed to resist cryptanalytically relevant quantum computers |
| **CBOM** | Cryptographic bill of materials — inventory of cryptographic components, libraries, and configurations |
| **Lead** | Unconfirmed scanner (or checklist) match; not yet a finding |
| **Finding** | Confirmed cryptographic use with evidence (`file:line` or equivalent) and an assigned risk tier |
| **HNDL** | Harvest now, decrypt later — store ciphertext today; break confidentiality when cryptanalysis allows |
| **KEM** | Key encapsulation mechanism — public-key construction that establishes a shared secret (for example ML-KEM) |
| **Hybrid key exchange** | Combine classical and PQC KEMs (for example X25519MLKEM768) so the session remains safe if either component holds |
| **Crypto-agility** | Ability to change algorithms, keys, and sizes (negotiation, `kid`, schema width) without a brittle cutover |
| **CNSA** | Commercial National Security Algorithm Suite (mentioned in skill triggers as CNSA 2.0) |

## Development and validation

Validate skill frontmatter against the Agent Skills reference library:

```bash
uvx --from skills-ref agentskills validate skills/pqc-readiness-audit
uvx --from skills-ref agentskills read-properties skills/pqc-readiness-audit
```

Exercise the scanner locally:

```bash
python3 skills/pqc-readiness-audit/scripts/cbom_scan.py --help
python3 skills/pqc-readiness-audit/scripts/cbom_scan.py /path/to/fixture --limit 10
```

When you extend `RULES` in `cbom_scan.py`:

1. Keep patterns specific enough to avoid obvious false positives (see the `TLS<1.2` negative lookahead for `TLSv1.2`).
2. Set `suggested_tier` to a starting hint only; documentation must still require human confirmation.
3. Update the detection-rules table in this README to match.
4. Re-run `agentskills validate` if you change `SKILL.md` frontmatter.

Running the script may create a local `scripts/__pycache__/` directory; treat it as build residue, not part of the published skill layout.

## License

This project is licensed under the Apache License 2.0. See [`LICENSE`](LICENSE) for the complete terms.
