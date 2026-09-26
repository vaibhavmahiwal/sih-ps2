# TraceSeal — Complete Demo Walkthrough

## Step-by-step: what to do, how to do it, when to do it

SIH 2026 · SIH26237 · Post-quantum leak attribution · 6-tab command center

---

## 0. Before anything — start the engine (1 minute, once per boot)

**What:** Get the server running. Everything else needs it.

**How:** Open `http://127.0.0.1:8000/health` in Chrome. It must answer
`{"ok":true,...}`. If it does not, run in a terminal:

```
cd ~/sih26237-2.0
./.venv/bin/python -m uvicorn app.server:app --port 8000
```

Then open `http://127.0.0.1:8000` — the dark command center with 6 tabs
across the top and a console dock at the bottom.

**When:** Once per machine boot. Leave the server running for the whole demo.

---

## 1. Log in first (30 seconds, every fresh page load)

**What:** Every action runs as somebody (role-based access). Nothing works
anonymous — buttons refuse with "not logged in".

**How:** Top login bar → username `admin`, password `admin_pass` → Login.
The label becomes `admin (ADMIN)`. Quick-pick buttons exist for
`investigator`, `authority`, `auditor` (password = name + `_pass`,
e.g. `investigator_pass`).

**When:** First thing on every fresh page load. Admin is the system owner
(all permissions) — use it for the full run. Other roles are
least-privilege: try TRACE as `recipient_b` and watch it refuse (403).

---

## 2. Tab 1 — Publish + Enroll (2 minutes)

**What:** Register the document and the recipients with real post-quantum keys.

**How:**
1. Click `Load demo brief` → the ledger feed gains a `publish` row and the
   document appears (e.g. `DOC-xxxx`). (Or `Upload classified PDF…` for
   your own file.)
2. Type `A` → `Enroll`. Type `B` → `Enroll`. Type `C` → `Enroll`.
   Three `enroll` rows appear. Each recipient gets ML-DSA-65 (signing) +
   ML-KEM-768 (encapsulation) keypairs — real FIPS 203/204, no simulation.

**When:** Always step one. Click `Load demo brief` exactly ONCE — a second
click creates a second document, which causes the two-document confusion
(wrong-doc decrypt, duplicate Distribute buttons).

---

## 3. Tab 2 — Distribute + Policy (1 minute)

**What:** Wrap the document key per recipient. Distributing also authorizes
the recipient in the document policy.

**How:** Click `DOC-xxxx → A`, `→ B`, `→ C` — one `distribute` row each.
Optional but recommended: set the policy (classification `SECRET`,
recipients `A,B,C`, 30 days, cap `0` = unlimited) → `Set policy`, then
`View policy` to confirm.

**When:** Right after Tab 1, same document throughout. Rule: pick ONE
document and use only its buttons — mixing docs across steps breaks the story.

---

## 4. Tab 3 — Decrypt + Dashboard (1 minute)

**What:** B decrypts twice, producing two visually identical but
forensically distinct copies.

**How:** Dropdowns = your DOC + `B` → `Decrypt + Watermark`. Wait 3–8
seconds (real crypto is running — do NOT click twice). A green block
appears: `GATE RELEASED after ledger ACK … 44.x dB … cells … α=…`.
Repeat once for the second session. Check the dashboard card
(select `B` → Show): document `AVAILABLE`, sessions used ticking.

**When:** Only documents showing `access: B` in the dropdown are
decryptable. No pixels leave the client until the ledger ACKs the signed
attestation (render gate).

---

## 5. Tab 4 — Leak (30 seconds)

**What:** Damage a copy the way real leaks are damaged.

**How:** Copy dropdown = first B copy → attack `JPEG-30` → `Create leaked
artifact` → it appears in the table. Repeat with `Screenshot proxy`.
The screenshot is *supposed* to fail attribution later — that honest
negative is a feature, not a bug.

**When:** After at least one decrypted copy exists (Tab 3).

---

## 6. Tab 5 — Trace + Case (2 minutes — film this)

**What:** The verdict, then the full forensic case.

**Quick trace — how:** Leak dropdown = JPEG-30 file → `RUN TRACE` →
green `ATTRIBUTED`, `recipient B`, `z ~9σ ≥ T=6σ`, runner-up and null-max,
full proof chain, ranking bars. Then the screenshot file → `RUN TRACE` →
amber `UNATTRIBUTED` (never accuse on a weak match).

**Full case — how:**
1. `Create case` (reason e.g. `suspected forward`) → `Refresh` → select it.
2. `File selected leak as evidence` (hash + chain of custody recorded).
3. Enter escrow reason → `Request escrow` → copy the `ESC-xxx` id.
4. Approve twice: user `authority`, then `authority2` (two DISTINCT
   authority slots — the 2-of-3 rule). `Run gated trace` BEFORE the
   approvals to show it refusing with 403 — that refusal IS the demo.
5. `Run gated trace` again → verdict. `Report JSON` / `Report PDF` for the
   forensic report. `Visualize selected leak` shows reference / leak /
   correlation-heat images.

**When:** Quick trace any time after Tab 4; full case when telling the
investigation story.

---

## 7. Tab 6 — Ledger + Attack lab (2 minutes — the finale)

**What:** Tamper-evidence and robustness, demonstrated live.

**How:**
1. `Delete row` → feed shows the chain breaking at the exact row →
   `Quorum heal node0` → `ALL NODES OK`. Repeat edit / reorder / truncate.
2. `Forged checkpoint` → `1/2 signatures → REJECTED`.
3. `node2 → Take OFFLINE` → `2/3 QUORUM AVAILABLE`; `Rejoin`.
   (Two nodes down = `WRITE BLOCKED`.)
4. Process kill (the DLT proof): `KILL node process` → appends keep working
   on 2/3 quorum → `Restart + heal` → node reloads its disk store and the
   majority rebuilds it. The 3 ledger nodes are separate OS processes
   (loopback RPC, still air-gapped) — `kill -9` one live on stage.
5. `Run recovery drill`, `Export checkpoint file`.
6. `Run matrix` only with ~5 spare minutes (20 attacks + CSV/JSON).
7. `Measure` for live perf numbers, `Show tail` for the audit log.

**When:** Last. End with all nodes green.

---

## Timing for a 10-minute demo

Engine 1 min · login 0.5 min · Tabs 1–4: 4.5 min · Tab 5 case: 2.5 min ·
Tab 6 lab: 1.5 min. Total ≈ 10 minutes.

## One-line truths for judges

No ACK, no pixels (render gate) · T = 6σ + 2σ margin, never false-accuse ·
2-of-3 on checkpoints, escrow and heal · screenshots/crops-heavy honest
UNATTRIBUTED · every number re-runs: `demo/run_demo.py` (28 checks),
`demo/api_smoke.py`, `tests/` (43 tests).
