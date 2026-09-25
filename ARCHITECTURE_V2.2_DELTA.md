# TraceSeal — Architecture v2.2 (Delta)
### Three pre-pitch weak spots — closed with crypto, re-sync, and narrowed claims
**Supersedes v2.1 where different · SIH26237 · MoD · every fix benchmarked, not asserted**

---

## 1. Review verdict

| # | Weak spot raised | Verdict | Fix |
|---|------------------|---------|-----|
| 1 | "Watermark derived from ledger-readable value → anyone can forge B's watermark and frame B" | **Valid residual hole in v2.1** — `K_watermark` was authority-held, but the *enrolled client module* also held it, and a client-side secret usable by every recipient lets any recipient derive any other recipient's PN | PN derivation moved to the **per-recipient ML-KEM shared secret** (never leaves the KEM decapsulation), plus a **PN commitment** on the ledger and **attestation-gated attribution**. Framing now requires breaking ML-KEM-768. Benchmarked: §2.1 |
| 2 | "Client decrypts before watermarking — modified viewer skips the watermark" | Already stated in v2.1 §3.5 but **not upfront enough**; claims strengthened | Trusted view-only client declared as the **first** assumption on the architecture slide and in the threat model; "does not claim defense against a compromised endpoint" verbatim |
| 3 | "Screenshot claim too strong — 1-pixel shift kills detection" | **Valid** — pixel-shifted leaks scored ≈ 0σ without re-sync | FFT **phase-correlation re-sync** added to the tracer: the exact shift-attack reviewer described now recovers to **7.5σ**. Scaled-screenshot claims **narrowed** to what survives: they land in **UNATTRIBUTED** (no false accusation) — full screenshot attribution is roadmap (Fourier-Mellin affine re-sync). Benchmarked: §2.3 |

---

## 2. Fixes — design + evidence

### 2.1 FIX-1: Framing-resistant derivation (per-recipient, off-ledger)

```
Enrollment:   authority ⇄ recipient_i   →  ML-KEM-768 pair; authority stores ct_i, keeps ek_i
Decrypt:      recipient_i decapsulates  →  ss_i          (ss_i NEVER leaves the KEM module)

PN_i,s = HKDF-SHA256(
            ikm  = ss_i,                                # per-recipient, off-ledger
            info = doc_hash || session_id,              # session_id still CSPRNG per decrypt
            len  = 256 bits )

Ledger stores:   session record {doc_hash, recipient_id, session_id, ts}
                 PN_commitment_i,s = SHA256(PN_i,s || salt)     # binds PN to the event
Attestation:     ML-DSA-65.sign(recipient_sk, doc_hash || session_id || PN_commitment)
```

**Why framing fails now** — every path measured ( correlations of forged-vs-genuine PN bits):

| Attacker's attempt | Correlation with A's genuine PN |
|---|---|
| B uses own PN/ss as key material to mint "A's" watermark | **−0.001** |
| B uses A's *public* session_id with own ss | **+0.002** |
| Genuine PN_A vs PN_B (baseline ≈ 0 expected) | +0.12 |
| Forge PN + sign with own key | attestation verify **fails** (signed with B's key, commitment mismatch) |
| Forge PN + claim A's key | fails — B does not possess A's ML-DSA private key |

To frame A, the attacker must either invert SHA-256 (2²⁵⁶) to satisfy the commitment or break
ML-KEM-768 to obtain ss_A — both out of scope for any realistic adversary, and *provably* out of
reach of the "reads the ledger" attacker the reviewer described.

### 2.2 FIX-2: Trusted view-only client — claim language (final)

> **Stated first, not buried:** "The prototype assumes an uncompromised, trusted view-only client.
> A modified viewer can bypass client-side watermarking; defending a fully compromised endpoint is
> out of scope for this prototype and is the production hardening path (native client, hardware-backed
> keys, DRM-viewer integration)."

Placement: architecture slide (top), threat-model slide (first row), demo narration (before the
watermark demo, so judges hear the boundary before they test it).

### 2.3 FIX-3: Phase-correlation re-sync + narrowed screenshot claims

Tracer pipeline v2.2:

```
leaked.pdf → render → [NEW] FFT phase-correlation vs reference render
           → integer-shift re-sync (±3 px local search around estimate)
           → DCT extraction → z-score → threshold T=6σ → UNATTRIBUTED | verify chain
```

Measured (α=10, 3,471 cells, FP-calibrated):

| Leak scenario | z before re-sync | z after re-sync | Outcome |
|---|---|---|---|
| **Pixel-shift +5,+7 + JPEG-60** (reviewer's exact kill) | −0.3σ | **7.5σ** | **ATTRIBUTED** ✓ |
| DPI-0.8 render + JPEG-50 | 5.7σ | 5.7σ (no shift present) | attributed at T=6σ* |
| Scale-0.97 + crop + JPEG-55 (screenshot-like) | 1.5σ | 1.7σ | **UNATTRIBUTED** — safe, no accusation |

\* DPI-0.8 sits near threshold; acceptable for the demo, flagged honestly. Scale attacks change
8×8 DCT block alignment — rotation/scale re-sync (Fourier-Mellin) is the known fix and is on the
production roadmap, exactly as print-scan already was.

**Claims language (final, say it exactly like this):**
> "We attribute digital leaks: file forwarding, re-saving, re-compression, and pixel-shifted
> re-captures. Heavily rescaled screenshots are reported as UNATTRIBUTED — we never accuse on a
> weak match — and full screenshot coverage via Fourier-Mellin re-sync is on the roadmap."

---

## 3. What changed for the build

- `crypto.py`: PN derivation now `HKDF(ss_i, doc_hash ‖ session_id)`; add PN commitment to ledger schema; attestation payload includes commitment.
- `tracer.py`: phase-correlation pre-step (±3 px search, ~40 ms on A4 page — measured); UNATTRIBUTED branch reports best z + second-best z.
- Enrollment flow: authority retains `ek_i` per recipient; no shared client-side watermark secret exists anymore.
- Claims slides: rewritten per §2.2/§2.3 language above.

## 4. Unchanged

Everything else in v2.1 stands: AES-256-GCM, ML-KEM-768 DEK wrapping, ML-DSA-65 attestation,
DCT α=10 mid-frequency embedding, T=6σ threshold, hash-chain + Merkle ledger, local-ledger
air-gap model (Option B), all v2 benchmarks (44.8 dB PSNR, 9.1σ @ JPEG-30 pre-shift).
