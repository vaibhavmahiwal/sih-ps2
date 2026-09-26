# TraceSeal — Complete Demo Walkthrough (role apps)

## Step-by-step: what to do, how to do it, when to do it

SIH 2026 · SIH26237 · Officer app + Forensic Authority app · air-gapped demo

---

## 0. Before anything — start the engine (1 minute, once per boot)

**What:** Get the server running. Everything else needs it.

**How:** Open `http://127.0.0.1:8000/health` in Chrome. It must answer
`{"ok":true,...}`. If it does not, run in a terminal:

```
cd ~/sih26237-2.0
./.venv/bin/python -m uvicorn app.server:app --port 8000
```

Then open `http://127.0.0.1:8000` — a landing page with four doors:
Officer, Forensic Authority, Documentation, Forensic Lab.

**When:** Once per machine boot. Leave the server running for the whole demo.

---

## 1. Authority first — create the officers (2 minutes)

**What:** Only the Forensic Authority can create officer accounts (§8).

**How:** Open `/authority` → sign in `authority_head` / `authority_head_pass`
(or `admin` / `admin_pass`, the temporary development credential).
Officers tab → Navy ID `N-A`, name, rank → Create (365d). Repeat for
`N-B`, `N-C`. The list shows ACTIVE + expiry date.

Then give each officer cryptographic identity: enroll each Navy ID
(Lab console or `/api/enroll`) WITH a password you hand over in person —
that password seals their private keys. Tell each officer their Navy ID +
password verbally. No passwords on screen after this step.

**When:** First run ever (or after storage wipe). Skip on repeat demos —
officers persist.

---

## 2. Officer A — send a classified document (1 minute)

**What:** A sends one encrypted file to B and C. One ciphertext for all.

**How:** Open `/officer` → sign in Navy ID `N-A` + password → profile shows
name, rank, ACTIVE, expiry. SEND card → Choose PDF → recipients `N-B,N-C`
→ Encrypt & send. Sent list shows the document + recipient count.

**When:** After officers exist. The sender never sees keys, hashes, or
policy screens — just send and receive.

---

## 3. Officer B — receive + decrypt (1 minute)

**What:** B gets a notification-style inbox entry and decrypts twice.

**How:** Sign in as `N-B` → RECEIVED shows the document, From `N-A`,
`READY TO DECRYPT` → DECRYPT → wait 3–8 seconds (real PQC: session
fingerprint, signature, ledger quorum) → released. Repeat once for the
second session. Each copy is visually identical, forensically distinct.

**When:** After Tab-2-style send. If decrypt refuses, read the message:
EXPIRED (account lapsed → authority renews), REVOKED, or NOT_ALLOWED.

---

## 4. Make the leak (30 seconds)

**What:** Damage B's copy the way real leaks are damaged.

**How (Lab console `/lab`, logged in as admin):** copy dropdown = first B
copy → attack `JPEG-30` → Create leaked artifact. Repeat `Screenshot
proxy` — this one is *supposed* to fail attribution later (honesty beat).

**When:** After at least one decrypted copy exists.

---

## 5. Authority — investigate (3 minutes, film this)

**What:** The full forensic case: evidence → approval → gated trace → report.

**How** (Forensic Authority → Investigations, signed in as `authority_head`):
1. `Open investigation` (reason e.g. `brief found on a public channel`) → it is selected.
2. Evidence: pick the leaked copy under *Surfaced copies* (or *Simulate a leak*
   → JPEG 30) → `File as evidence` (hash + chain of custody recorded).
3. Two-authority approval: enter a reason → `Request approval`.
4. First custodian: type YOUR password → `Approve as authority_head`. Your password
   unseals your custodian key and opens only your share of the escrow.
   Point out: the trace is still locked, because one share reveals nothing.
5. Second custodian: `authority` / `authority_pass` typed into the second slot →
   `Sign in and approve`. Two different custodians → secrets released, in memory only.
6. `Run trace` → ATTRIBUTED on the soundings chart beyond the 6σ safety contour,
   with officer identity and the plain-language proof chain.
7. Simulate a screenshot leak → file → trace again → UNATTRIBUTED (never false-accuse).
7. `Report JSON` / `Report PDF` — the forensic report with identity,
   authoritative timestamp, custody timeline, conclusion.

**When:** After Tab-4 leaks. This is the money shot — slow down here.

---

## 6. Authority — ledger health + attack lab (2 minutes, the finale)

**What:** Tamper-evidence and live process failure, demonstrated.

**How** (Ledger health tab):
1. `Delete row` → chain breaks at the exact row → `Quorum heal` →
   all nodes OK. Repeat edit / reorder / truncate.
2. `Forged checkpoint` → `1/2 signatures → REJECTED`.
3. `KILL node process` → appends keep working on 2/3 quorum →
   `Restart + heal` → node reloads and rejoins. The 3 ledger nodes are
   separate OS processes — kill one live on stage.
4. `node → OFFLINE` → `2/3 QUORUM AVAILABLE`; `Rejoin`. Two down =
   `WRITE BLOCKED`.
5. `Recovery drill`, `Export checkpoint file` as time allows.

**When:** Last. End with all nodes green.

---

## Timing for a 12-minute demo

Engine 1 · officers 2 · send 1 · decrypt 1 · leak 0.5 · investigation 3.5 ·
ledger lab 2.5. Total ≈ 12 minutes.

## One-line truths for judges

No ACK, no pixels (render gate) · T = 6σ + 2σ margin, never false-accuse ·
private keys live with officers, server verifies public keys only · 2-of-3
on checkpoints, escrow and heal · screenshots honestly UNATTRIBUTED ·
every number re-runs: `pytest tests/` (70+), `demo/run_demo.py` (28),
`demo/api_smoke.py`, `demo/verify.py`. Conclusion language: verified
*association*, never physical proof against a human.
