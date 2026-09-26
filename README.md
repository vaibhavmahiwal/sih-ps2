# ⛨ TraceSeal — Post-Quantum Leak Attribution (SIH 2026 · SIH26237)

**Cryptographic Attribution & Immutable Decryption Provenance** — Ministry of Defence PS,
implemented end-to-end with **real NIST post-quantum crypto (no simulation)**.

Every decrypted copy is invisibly, uniquely watermarked per **recipient AND per session**,
released only after an immutable 3-node ledger acknowledges the recipient's own
**ML-DSA-65** signature — so any leak is attributed with a verifiable proof chain, and no
single admin (or tampered node) can rewrite history.

```
              ┌──────────────── AUTHORITY ───────────────┐
              │ publish: AES-256-GCM(doc, DEK)           │
              │ distribute: ML-KEM-768 wrap per recipient│
              │ escrow: ss_i sealed 2-of-3 (Shamir)      │
              └───────────────────┬──────────────────────┘
                                  ▼
   RECIPIENT: decaps → DEK → decrypt → session PN = HKDF(ss_i, doc‖session)
              → additive Koch–Zhao DCT watermark (all pages, α=24, PSNR ≈ 44 dB)
              → sign canonical 90-B payload (ML-DSA-65)
              → ⛔ RENDER GATE: no pixels until the ledger ACKs the attestation
                                  ▼
   LEDGER ×3: SHA3-256 prev-hash chain · Merkle checkpoints · 2-of-3 authority sigs
              quorum append (≥2 ack) · station-assigned time · escrow access audited
                                  ▼
   TRACER: leak → fair ±2 px re-sync (same search for EVERY candidate)
           → z vs re-derived PNs (escrow 2-of-3 + ledger, patterns never stored)
           → T = 6σ → ATTRIBUTED + proof chain | UNATTRIBUTED (never false-accuse)
```

## Run it

```bash
python -m venv .venv && ./.venv/bin/pip install -r requirements.txt

# 1) headless end-to-end acceptance test (26 checks)
./.venv/bin/python demo/run_demo.py

# 2) interactive command center (no CDNs — air-gap friendly)
./.venv/bin/python -m uvicorn app.server:app --port 8000
# open http://127.0.0.1:8000
```

UI flow: **Enroll → Load demo brief → Distribute → Decrypt + Watermark (watch the render
gate) → Create leaked artifact (JPEG-30 / screenshot / pixel-shift) → RUN TRACE →
Evil-Admin Attack Lab (delete / edit / reorder / truncate / forged checkpoint) →
Quorum heal.**

## What is REAL here (the differentiators)

| Layer | Status |
|---|---|
| ML-KEM-768 (FIPS 203) key encapsulation | **real** (kyber-py), ct 1088 B, ss match verified |
| ML-DSA-65 (FIPS 204) signatures | **real** (dilithium-py), sig 3309 B — attestations, checkpoints, station receipts |
| AES-256-GCM content encryption | real (pycryptodome), DEK wrapped with HKDF(ss_i) per recipient |
| DCT watermark | real Koch–Zhao coefficient-pair scheme, **additive** variant, measured PSNR ≈ 44 dB |
| Fair re-sync tracer | same ±2 px search for every candidate PN (review BUG 2), T = 6σ, UNATTRIBUTED branch |
| 3-node replicated ledger (separate OS processes, loopback RPC) | quorum append, per-node chain+Merkle re-verification, **kill -9 one live → quorum holds → restart + heal** |
| 2-of-3 authority | real 3-key ML-DSA signing; forged checkpoint with 1 stolen key → **rejected (1/2 sigs)** |
| ss_i escrow (review BUG 1) | Shamir 2-of-3 over GF(251), escrow-release **audited on the ledger** |
| Render gate (review BUG 5) | decrypt produces zero leakable pixels before ledger ACK |
| Station co-signed time (payload v2) | station_receipt rows co-sign appended_at under 2-of-3 |

## Honest disclosures (say them before a judge asks)

- Trusted view-only client is an assumption; production closes it with a native client +
  remote attestation. 2 colluding authorities can open a 2-of-3 threshold (roadmap: 3-of-5).
- Revocation stops future tracing, not access to already-issued ciphertexts.
- Two recipients diffing copies can isolate watermark coefficients (knowledge, not the key);
  both remain detectable today (z ≈ 16–17 measured); Tardos codes are the roadmap answer.
- Screenshots / phone photos / print-scan are UNATTRIBUTED by design — no false accusations;
  Fourier–Mellin affine re-sync is the roadmap path.
- Rasterization trade-off: marked pages are image-based (text selection lost) — inherent to
  pixel-domain watermarking, stated in the architecture doc §6.

Full architecture (v3.1, post-review, two external review passes disposed item-by-item):
`ARCHITECTURE_V3.1.md` / `TraceSeal_Architecture_V3.1.pdf`. Evidence benchmarks:
`bench_*.py` (α-sweep, threshold study, fair re-sync, real ledger, real-page PSNR).

## Repo map

```
app/core/crypto.py      ML-KEM-768 + ML-DSA-65 + HKDF + canonical payloads + Shamir 2-of-3 escrow
app/core/ledger.py      LedgerNode/LedgerNetwork: chain, Merkle, quorum, tamper lab, heal
app/core/watermark.py   Koch–Zhao additive engine, exact-grid marking, multi-page fair tracer
app/core/service.py     orchestration: enroll/publish/distribute/ACK-gated decrypt/trace
app/server.py           FastAPI command center API
app/static/index.html   self-contained dark UI (no CDNs)
demo/run_demo.py        26-check end-to-end acceptance test
demo/api_smoke.py       15-check API smoke test
demo/diagnose_wm.py     the measurement that found the exact-grid marking requirement
demo/sweep_op.py        operating-point sweep (α=24 for sparse real briefs)
bench_*.py              published evidence benchmarks (reproducible numbers)
```

— Built for Smart India Hackathon 2026. Every number re-runs; every attack is demoable.
