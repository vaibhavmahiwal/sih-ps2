# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Navy officers** (primary, everyday): sign in with Navy ID + keystore password, send a classified PDF to named colleagues, open documents sent to them. Non-technical; must never see cryptography jargon.
- **Forensic Authority** (investigations): manages officer identities (create / renew / revoke), opens leak investigations, files leaked copies as evidence, gathers 2-of-3 escrow approvals, runs the trace and exports the attribution report, watches ledger health.
- **Engineers / judges** (Lab): attack matrix, raw ledger feed, tamper and node-kill drills.
- Evaluation audience: Smart India Hackathon 2026 judges (problem SIH26237, Ministry of Defence / Indian Navy, WESEE) watching a live, projected demo.

## Product Purpose

TraceSeal distributes sensitive documents offline so that every decrypted copy carries an invisible, per-recipient, per-session forensic watermark, and every decryption is signed by the recipient's own post-quantum key and committed to a replicated offline ledger before a single pixel is released. If a copy leaks, the authority recovers the watermark and produces a verifiable attribution report. Success: a leak traces back to one officer's authenticated session with proof, and never falsely accuses anyone (UNATTRIBUTED is a first-class outcome).

## Positioning

Attribution is born at decryption time, not at distribution: one ciphertext for everyone, but each opening mints a unique fingerprint signed by the reader and ledger-acknowledged before render. Neighbouring DRM/watermark products stamp static copies and keep admin-alterable logs.

## Operating Context

Air-gapped: loopback-only networking, zero CDN, zero web fonts, zero telemetry (a static test scans every source file for external URLs). One laptop runs the FastAPI app, officer clients and three ledger node processes during the demo. UI is plain HTML/CSS/JS in `app/static/`, served by FastAPI.

## Capabilities and Constraints

- ML-KEM-768 / ML-DSA-65 (real implementations), AES-256-GCM, Koch–Zhao DCT watermark, fair re-sync tracer with 6σ threshold, 3-node quorum ledger with Merkle checkpoints, Shamir 2-of-3 escrow, render gate, officer lifecycle (365-day expiry, renew, revoke), policy engine.
- Terminology: "offline permissioned replicated ledger", never "blockchain makes everything immutable"; attribution is a "cryptographically verified association", never physical proof.
- Every API call the current UIs make must keep working.

## Brand Commitments

- Name: TraceSeal. Existing mark: the ⛨ shield glyph.
- Honest-disclosure voice: limitations stated before a judge asks.

## Evidence on Hand

- Real test suite (`tests/`), headless acceptance (`demo/run_demo.py`), benchmarks referenced in ARCHITECTURE_V3.1.md.
- No customers, deployments or endorsements exist; none may be implied.

## Product Principles

1. Officers see documents, not cryptography.
2. Never falsely accuse: an uncertain trace says UNATTRIBUTED, visibly and proudly.
3. Prove, don't claim: every security property shown in the UI is a live reading from the system.
4. Offline is a feature, not a limitation.
