# ⛨ TraceSeal — SIH 2026 · SIH26237

TraceSeal is an offline, post-quantum secure document distribution
and forensic attribution system for multi-recipient sensitive documents.
Every authorized officer can send and receive protected documents.
When an officer decrypts a document, TraceSeal creates a unique,
invisible forensic fingerprint for that recipient and that specific
decryption session.
The decryption event is signed using the recipient's own ML-DSA
private key (unlocked only by their password) and committed to an
offline replicated ledger before any pixel is released.
If a copy later leaks, an authorized forensic authority can recover
the fingerprint and produce a cryptographically verifiable attribution
report.

## The two apps

```bash
python -m venv .venv && ./.venv/bin/pip install -r requirements.txt
./.venv/bin/python -m uvicorn app.server:app --port 8000
# open http://127.0.0.1:8000
```

| App | URL | Who | Flow |
|---|---|---|---|
| Officer | `/officer` | Navy officers | Sign in (Navy ID) → Send → Receive → Decrypt. No jargon. |
| Authority | `/authority` | Forensic Authority | Officers → Investigations → Documents → Ledger health |
| Guide | `/guide` | Everyone | Step-by-step runbook |
| Lab | `/lab` | Engineers | Attack matrix, raw ledger feed, checkpoints |

Officer story: **A sends → B receives → B decrypts (signed, ledger-ACKed) → leak → two custodians release escrow → Authority traces → B identified with proof.**

Demo logins (development credentials created on first boot; change them in the
console under *My password*, which also re-seals the matching custodian key):

| Account | Password | Role |
|---|---|---|
| `authority_head` | `authority_head_pass` | Forensic Authority console, escrow custodian AUT2 |
| `authority` | `authority_pass` | escrow custodian AUT1 (second approver) |
| `admin` | `admin_pass` | system owner, escrow custodian AUT3 |
| `IN04471` · `IN05102` · `IN03318` | `anchor-4471` · `anchor-5102` · `anchor-3318` | Officer station (created by `demo/seed_demo.py`) |

Seed the demo cast once the server runs: `python demo/seed_demo.py 8000`.
The full click-by-click walkthrough, with screenshots, is served at `/guide`.

## Architecture (one picture)

```
OFFICER A: login → SEND (AES-256-GCM, one ciphertext, ML-KEM-768 wrap each)
                                   ▼
LEDGER ×3 processes: SHA3 chain · majority-agreed appends (≥2 ack)
                     Merkle checkpoints signed by 2-of-3 NODE keys
                     HMAC-authenticated node RPC · heal from the majority
                                   ▼
OFFICER B: login (password unlocks own sealed keys) → DECRYPT
           → session PN = HKDF(ss_i, doc‖session) → keyed DCT watermark
           → sign (own ML-DSA key) → ⛔ RENDER GATE: no pixels until ledger ACKs
                                   ▼
AUTHORITY: leak → case → 2 custodians approve with their own passwords
           (each opens only their Shamir share) → tracer (T = 6σ)
           → ATTRIBUTED + proof | UNATTRIBUTED (never false-accuse)
```

## What is real here

| Layer | Status |
|---|---|
| ML-KEM-768 (FIPS 203) key encapsulation | real (kyber-py reference implementation), ct 1088 B |
| ML-DSA-65 (FIPS 204) signatures | real (dilithium-py reference implementation): attestations, custodian approvals, node checkpoints, station receipts |
| Officer keys | private keys exist on disk **only** sealed under the officer's password (scrypt + AES-256-GCM, `clients/<id>/keystore.json`); unlocked into memory by the officer's own sign-in, locked at sign-out; without it decrypt is refused (HTTP 423), including for `admin` |
| Escrow (ss_i + DEK-seal secret) | Shamir 2-of-3 with a fresh polynomial per nibble; **share i is sealed to custodian i's ML-KEM key**; each custodian key is sealed under that person's password. Release needs two different custodians typing their passwords; the reconstructed secrets live in memory only (8 h, dropped when the case closes) and every use is recorded on the ledger |
| Trace gate | every trace path (case trace, Lab trace, attack matrix, batch, heat-map) refuses to run without a live two-custodian release |
| AES-256-GCM content encryption | real (pycryptodome); DEK sealed at rest under the station vault key (`TRACESEAL_VAULT_PASSPHRASE` seals that key too) |
| Watermark | keyed DCT coefficient pairs: SHAKE-256-expanded, non-repeating pattern; secret pair selection per block; additive and capped so it never flips a coefficient; only glyph edges are marked (plain background is bit-identical); PSNR ≈ 50 dB |
| Tracer | leak aligned once per page (±2 px) before any candidate is scored, exact null model, T = 6σ plus a 2σ margin over the runner-up, UNATTRIBUTED otherwise |
| 3-node ledger (separate OS processes, loopback RPC) | appends build on the majority chain (one rogue node cannot block writes); heal copies only the chain ≥2 nodes agree on; each node signs a checkpoint only after recomputing the Merkle root over its own rows; node keys pinned in a roster; RPC authenticated with HMAC, nonce and time window; **kill -9 one node → quorum holds → restart + heal** |
| Render gate | no pixels leave before the ledger acknowledges the signed attestation |
| Officer lifecycle | 365-day expiry, renew/revoke as new events; history never rewritten |
| Policy engine | classification/recipients/window/session caps enforced at decrypt; export gated |

Measured on the 2-page demo brief (20 random sessions each):
JPEG quality 30 → z min 27 / median 28 (threshold 6); crop 50 % → z ≈ 83;
screenshot 1080p → max z 3 (UNATTRIBUTED, as intended); worst wrong session
over 2,000 trials → z 3.5. A single-copy estimate-and-subtract attack, even
with the secret pair positions handed to the attacker, still leaves the
copy ATTRIBUTED (`tests/test_watermark_hardening.py`).

## Verify it yourself

```bash
./.venv/bin/python -m pytest tests/          # full suite: crypto, custody, ledger
                                             # majority + RPC auth, watermark attacks,
                                             # officers, security, acceptance story
./.venv/bin/python demo/run_demo.py          # headless acceptance
./.venv/bin/python demo/api_smoke.py         # needs server on :8018
./.venv/bin/python demo/verify.py DOC-x      # independent verifier, no server, no secrets
```

Full architecture: `ARCHITECTURE_V4.0.md`.

## Honest disclosures (say them before a judge asks)

- **One machine runs every trust domain in this demo.** The officer client, the station
  and the three ledger nodes share a disk; their separation is enforced by code, file
  layout, sealing and tests, not by hardware. Production moves the officer client onto
  the officer's device/TPM and each custodian and node onto its own host or HSM.
- Because the officer client runs in the station process, the officer's password reaches
  that process at sign-in (it is never stored; it unseals the keystore in memory).
- The viewing client is trusted; production closes this with a native client and remote
  attestation. Two colluding custodians can open the 2-of-3 threshold (roadmap: 3-of-5).
- Anyone with full access to the station disk can replace the pinned node roster or read
  the cluster secret; tampering then shows as a roster alert, but it is not prevented.
- Released escrow secrets and unlocked officer keys live only in memory: a station
  restart means officers sign in again and custodians approve again.
- Revocation stops future openings, not access to copies already released.
- Two recipients comparing copies can isolate watermark coefficients; collusion-resistant
  codes (Tardos) are roadmap. Blind attacks that wreck the mid-frequency band can defeat
  the mark on dense text pages at a visible quality cost (≈26–37 dB); sparse pages stay
  attributable.
- Screenshots, phone photos, print-and-scan and JPEG quality 10 on dense pages come back
  UNATTRIBUTED by design: no false accusations.
- Rasterization trade-off: marked pages are image-based (text selection lost).
- kyber-py / dilithium-py are pure-Python reference implementations (not constant-time);
  production uses a validated, constant-time library or HSM.
- Attribution language: cryptographically verified *association* between the leaked
  watermark and the recipient's authenticated decryption event, never a claim of
  physical proof against a human.

— Built for Smart India Hackathon 2026. Every number re-runs; every attack is demoable.
