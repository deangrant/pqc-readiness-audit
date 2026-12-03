# PQC readiness audit report

Fill every section. Cite evidence as `file:line` (or vendor-console / IaC path).
Write `No findings` for any empty risk tier. Do **not** call the system
"quantum-safe."

---

## 1. Executive summary

*Audience: engineering lead or CISO scanning for exposure and next actions.*

**One-paragraph verdict** (what is exposed, to which clock — HNDL vs agility):

> …

**Top three actions** (do these first):

1. …
2. …
3. …

**Scope**

| Field | Value |
| ----- | ----- |
| Repository / system | |
| Audit date | |
| Auditor | |
| Skill version | 1.1 |
| Code modified? | No (read-only) |

---

## 2. CBOM table

*Audience: security engineer tracking every cryptographic dependency.*

| Component | File:Line | Algorithm / Lib | Risk Tier | Notes |
| --------- | --------- | --------------- | --------- | ----- |
| | | | | |

Add rows as needed. Scanner output alone is not enough — every row must be a
confirmed finding.

---

## 3. Findings by risk tier

### FIX NOW — broken classical

*Audience: on-call / platform owner who can patch this sprint.*

| Finding | Evidence | Remediation |
| ------- | -------- | ----------- |
| No findings | — | — |

### P0 — HNDL confidentiality and long-lived signing roots

*Audience: security architecture; HNDL disclosure and signature-forgery risk that need early migration.*

| Finding | Evidence | Remediation |
| ------- | -------- | ----------- |
| No findings | — | — |

### P1 — crypto-agility blockers

*Audience: engineers changing schemas, buffers, and negotiation code.*

| Finding | Evidence | Remediation |
| ------- | -------- | ----------- |
| No findings | — | — |

### P2 — short-lived auth

*Audience: identity / IdP owners planning rotation.*

| Finding | Evidence | Remediation |
| ------- | -------- | ----------- |
| No findings | — | — |

### NO KNOWN PQ EXPOSURE

*Audience: reviewers confirming symmetric-only paths stay correctly classified.*

| Component | Evidence | Notes |
| --------- | -------- | ----- |
| No findings | — | — |

---

## 4. Phase 1 — immediate wins

*Audience: engineering lead deciding this quarter's scope.*

Goals:

- Eliminate FIX NOW broken classical crypto.
- Prefer TLS 1.3 everywhere.
- Enable or negotiate hybrid **X25519MLKEM768** on hops that already support it
  (with classical fallback).

| Action | Owner | Evidence / flag to verify | Done? |
| ------ | ----- | ------------------------- | ----- |
| | | | [ ] |

---

## 5. Phase 2 — agility

*Audience: tech leads unblocking PQC key sizes before algorithm cutover.*

Goals: make schemas, headers, cookies, JWTs, protobuf fields, and fixed buffers
accept PQC sizes (see `references/algorithms.md`).

| Constraint found | Current limit | Required for target alg | Change |
| ---------------- | ------------- | ----------------------- | ------ |
| | | | |

---

## 6. Phase 3 — vendor checklist

*Audience: vendor managers and cloud architects.*

Ask each provider concrete questions. Record answers; mark unverified claims.

| Vendor / product | Question | Answer / date | Verified? |
| ---------------- | -------- | ------------- | --------- |
| CDN / edge | Hybrid TLS (X25519MLKEM768) on client and origin hops? | | [ ] |
| Load balancer | Configurable TLS groups including hybrid KEMs? | | [ ] |
| KMS / HSM | ML-KEM / ML-DSA parameter sets available to customers? | | [ ] |
| IdP | Roadmap for PQC or hybrid token signatures? | | [ ] |
| Object storage | Envelope encryption KEK algorithms; PQ roadmap? | | [ ] |
| Mobile push / SDK | Client TLS stack version; hybrid support? | | [ ] |

---

## 7. Self-check

- [ ] Every finding cites evidence (`file:line` or equivalent).
- [ ] Empty tiers say `No findings`.
- [ ] No custom crypto recommended.
- [ ] Hybrid + fallback preferred over hard cutover.
- [ ] Vendor flags verified or marked unverified.
- [ ] Report never calls the system "quantum-safe."
- [ ] MFA / passkeys / strong TLS were not weakened.
