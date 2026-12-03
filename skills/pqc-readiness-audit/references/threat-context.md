# Threat context (why now)

Load this file when writing the executive summary or answering "why now."

## Verified: CISA / NSA / ONCD joint statement (2 Dec 2026)

Source: [Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)

Facts confirmed from that page:

- Frontier "super intelligence" (SI) models from U.S. companies have solved hard math problems with implications for cryptographic systems.
- U.S. SI companies disclosed discoveries that affect some cryptography in use today.
- Current agency assessment: these advances do **not** present an immediate and widespread threat.
- Executive Order 14412 ("Securing the Nation Against Advanced Cryptographic Attacks") accelerates the transition to a post-quantum cryptography (PQC) readiness posture.
- Agencies call for expedited upgrades across industry and critical infrastructure.

## Unverified (source infographic only)

Treat these claims as **unverified** unless you confirm them independently:

- A separate NSA advisory named in the source prompt
- A specific count of SI companies that disclosed findings
- A 30 Nov lattice cryptanalysis report

When you cite these, write: "per source infographic, unverified."

## Two risk clocks

| Clock | Affects | Migration style |
| ----- | ------- | --------------- |
| **Harvest now, decrypt later (HNDL)** | Long-lived **confidentiality**: archived TLS captures, encrypted backups, data wrapped with RSA/ECC, long-lived asymmetric key-encryption keys | Start now; confidentiality once broken cannot be restored |
| **Long-lived signature forgery** | Long-lived **authenticity** roots: firmware signing, release/code signing, trust anchors. Breaking the signing algorithm enables forgery; it does not decrypt past payloads | Migrate verifiers (and then signers) before classical signatures become forgeable; keep early P0 priority |
| **Agility first** | Short-lived auth: logins, tokens, session certs | Build rotation and algorithm negotiation so you can cut over in real time |

Prioritize HNDL confidentiality roots and long-lived signing roots (both P0)
ahead of short-lived auth (P2), after you clear FIX NOW broken classical crypto.
Do not describe firmware or code signatures as HNDL disclosure.

## How to phrase exposure

Do:

- "This system relies on RSA-2048 for key wrapping of backups retained 7+ years — HNDL exposure."
- "TLS terminates at the CDN with classical X25519; origin hop not verified for hybrid negotiation."

Do not:

- Call the system "quantum-safe," "quantum-resistant," or "post-quantum ready" without evidence of negotiated PQC on every relevant hop.
- Claim an immediate break of production crypto based solely on the Dec 2026 statement.
