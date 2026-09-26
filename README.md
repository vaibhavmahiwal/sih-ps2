# ⛨ TraceSeal — SIH 2026 · SIH26237

TraceSeal is an offline, post-quantum secure document distribution
and forensic attribution system for multi-recipient sensitive documents.
Every authorized officer can send and receive protected documents.
When an officer decrypts a document, TraceSeal creates a unique,
invisible forensic fingerprint for that recipient and that specific
decryption session.
The decryption event is signed using the recipient's own ML-DSA
private key and committed to an offline replicated DLT.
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

Officer story: **A sends → B receives → B decrypts (signed, ledger-ACKed) → leak → Authority traces → B identified with proof.**
Demo logins: officer Navy ID + keystore password (set at enroll);
authority console `admin` / `admin_pass` (temporary development credential —
it opens the console only, never private keys or escrow secrets).

## Architecture (one picture)

```
OFFICER A: login → SEND (AES-256-GCM, one ciphertext, ML-KEM-768 wrap each)
                                   ▼
LEDGER ×3 processes: SHA3 chain · Merkle checkpoints · 2-of-3 authority sigs
                     quorum append (≥2 ack) · station time · escrow audited
                                   ▼
OFFICER B: login → DECRYPT → session PN = HKDF(ss_i, doc‖session)
           → Koch–Zhao DCT watermark → sign (own ML-DSA key)
           → ⛔ RENDER GATE: no pixels until ledger ACKs
                                   ▼
AUTHORITY: leak → case → escrow approval → fair tracer (T = 6σ)
           → ATTRIBUTED + proof | UNATTRIBUTED (never false-accuse)
```

## What is REAL here (the differentiators)

| Layer | Status |
|---|---|
| ML-KEM-768 (FIPS 203) key encapsulation | **real** (kyber-py), ct 1088 B, ss match verified |
| ML-DSA-65 (FIPS 204) signatures | **real** (dilithium-py), sig 3309 B — attestations, checkpoints, station receipts |
| Recipient-owned keys | private keys live in officer-owned `clients/` (0600) + password-sealed keystore; server verifies with public keys only (static test enforced) |
| AES-256-GCM content encryption | real (pycryptodome); DEK ML-KEM-sealed at rest; per-recipient HKDF wrap |
| DCT watermark | real Koch–Zhao coefficient-pair scheme, **additive**, PSNR ≈ 44 dB, per-session PN, commitment on ledger |
| Fair re-sync tracer | same ±2 px search for every candidate PN, T = 6σ, UNATTRIBUTED branch, crop recovery |
| 3-node DLT (separate OS processes, loopback RPC) | quorum append, per-node identity keys + countersigned checkpoints, **kill -9 one live → quorum holds → restart + heal** |
| 2-of-3 authority | separate key files; forged checkpoint with 1 stolen key → **rejected (1/2 sigs)** |
| ss_i escrow | Shamir 2-of-3, approval-board gated, every release **audited on the ledger** |
| Render gate | zero leakable pixels before ledger ACK |
| Officer lifecycle | 365-day expiry, renew/revoke as new events; history never rewritten |
| Policy engine | classification/recipients/window/session caps enforced at decrypt; export gated |

## Verify it yourself

```bash
./.venv/bin/python -m pytest tests/          # 70+ tests: crypto, ledger, escrow,
                                             # officers, ownership, cases, security,
                                             # acceptance (34-step officer story)
./.venv/bin/python demo/run_demo.py          # 28-check headless acceptance
./.venv/bin/python demo/api_smoke.py         # needs server on :8018
./.venv/bin/python demo/verify.py DOC-x      # independent verifier, no server
```

Full architecture: `ARCHITECTURE_V4.0.md` (v3.1 superseded for the app layer;
crypto/forensic core unchanged). Evidence benchmarks: `bench_*.py`.

## Honest disclosures (say them before a judge asks)

- Trusted view-only client is an assumption; production closes it with a native client +
  remote attestation. 2 colluding authorities can open a 2-of-3 threshold (roadmap: 3-of-5).
- Revocation stops future tracing, not access to already-issued ciphertexts.
- Two recipients diffing copies can isolate watermark coefficients (knowledge, not the key);
  both remain detectable today; Tardos codes are the roadmap answer.
- Screenshots / phone photos / print-scan are UNATTRIBUTED by design — no false accusations;
  Fourier–Mellin affine re-sync is the roadmap path.
- Rasterization trade-off: marked pages are image-based (text selection lost).
- Demo simplifications, stated plainly: one Mac runs all processes; `admin/admin_pass` is a
  temporary development credential; authority keys are separate files awaiting HSMs.
- Attribution language: cryptographically verified *association* between the leaked
  watermark and the recipient's authenticated decryption event — never a claim of
  physical proof against a human.

— Built for Smart India Hackathon 2026. Every number re-runs; every attack is demoable.
