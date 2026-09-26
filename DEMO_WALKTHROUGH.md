# TraceSeal — Demo Walkthrough
### Step-by-step operating guide · SIH 2026 · SIH26237 · Post-Quantum Leak Attribution

This document is the complete click-by-click operating manual for the TraceSeal Command Center (the browser app at http://localhost:8000). For every step it lists: where to click, what values to insert, what appears on screen, what each value means in plain English, and the exact line to say while presenting.

Two audiences: the demo presenter (you, on camera or on stage) and any teammate who must replay the system.

---

## The screen at a glance

The page has 3 columns and 7 numbered cards:

| Column | Cards | Role |
| --- | --- | --- |
| LEFT | 1 → 4 | The pipeline: publish → distribute → decrypt → leak (you act here) |
| MIDDLE | 5 | The Forensic Tracer (you get answers here) |
| RIGHT | 6 → 7 | The Ledger display + Attack Lab (you see truth here) |

Top-right corner: a green dot means all 3 ledger nodes are healthy. The Console (bottom-right black box) logs every action — green check = success, red cross = error.

Two run situations:

- Situation 1 (pre-seeded): steps 1–5 have already been run on the machine; start at Step 6.
- Situation 2 (fresh full run): start at Step 0 and do everything yourself.

Server health check: the Chrome tab at http://localhost:8000 shows the dark TRACESEAL page and the top-right dot is green. If the page will not load, run in Terminal:

```
launchctl kickstart -k gui/$(id -u)/com.traceseal.server
```

then refresh Chrome (Cmd + R).

---

## STEP 0 — Fresh start (only for a clean full run)

Terminal — paste exactly:

```
rm -rf ~/sih26237-2.0/storage/docs ~/sih26237-2.0/storage/users ~/sih26237-2.0/storage/leaks ~/sih26237-2.0/storage/ledger
launchctl kickstart -k gui/$(id -u)/com.traceseal.server
```

Chrome — press Cmd + R.

What you see: all 3 node boxes (right column) show 0, the feed is empty, every dropdown is empty. A brand-new world — nothing has ever happened.

Note: clicking "Load demo brief" multiple times never creates duplicate documents — the button reuses the already-published brief.

---

## STEP 1 — Publish the classified document

Where: LEFT column, Card 1 — "Authority · Enroll & Publish".

What to insert: nothing — no typing needed.

What to click: "Load demo brief" (the blue button).

What you see:

- Right column: NODE0 / NODE1 / NODE2 each jump 0 → 1 row.
- Feed: a purple publish row #1.
- Console: a green line "demo brief published → DOC-XXXXXX" — note this DOC id; it is your document for the entire run.
- Card 2 shows: DOC-XXXXXX 52ff3f7c… — access: none

What it means: the brief is encrypted with AES-256-GCM (military-grade symmetric cipher). "access: none" means nobody can open it yet. A fingerprint (SHA-256 hash) of the file is now tamper-proof-recorded on 3 replicated nodes.

Say: "The document is encrypted and its fingerprint is recorded on a 3-node tamper-evident ledger. No recipient has access yet."

Optional: "Upload classified PDF…" accepts any PDF from your computer instead of the built-in brief. Non-PDF files are rejected with a 400 error — that is the gate working.

---

## STEP 2 — Enroll the three recipients

Where: same Card 1, the text box at the top.

Values to insert, one at a time:

| Turn | Type in box | Then click |
| --- | --- | --- |
| 1 | A | "Enroll (ML-DSA-65 + ML-KEM-768)" |
| 2 | B | same button |
| 3 | C | same button |

The box arrives pre-filled with a letter — always clear it and type the one you want. Uppercase, maximum 16 characters.

What you see after each click: a green enroll row in the feed (#2, #3, #4) and a green console line "A enrolled — real ML-DSA-65 + ML-KEM-768 keypairs". Each click takes about 1 second (real key generation).

What it means: A, B, C each received real post-quantum keypairs generated live on this machine — the NIST 2024 standards (ML-DSA-65 for signing, ML-KEM-768 for encryption). Private keys never leave the user's file; only public keys are registered. This is NOT simulated — the reference team's repo simulates PQC by default; ours runs the real algorithms.

Say: "Each recipient gets real NIST post-quantum keys, generated live — no simulation."

---

## STEP 3 — Give B access (and only B)

Where: LEFT column, Card 2 — "Distribute (KEM wrap + 2-of-3 escrow)".

What to insert: nothing.

What to click: the button labeled DOC-XXXXXX → B — where XXXXXX is your doc id from Step 1. Do not touch → A or → C; the story needs exactly one person with access.

What you see: an amber distribute row (#5). Card 2's line becomes "DOC-XXXXXX … — access: B". Console: "KEM wrap + escrow for B on DOC-XXXXXX".

What it means: the authority performed a fresh ML-KEM-768 encapsulation for B and delivered a key that only B's secret can open. Simultaneously the recovery secret was split into 3 Shamir shares, each sealed to a different custodian's key, which is itself sealed under that custodian's password — any 2 custodians together can reconstruct it by typing their passwords, 1 alone cannot (2-of-3 escrow). Additionally the document's key on disk is itself sealed under the authority's own ML-KEM key — a stolen disk yields nothing.

Say: "Access is granted per-person with post-quantum key wrapping, and the recovery secret is split 2-of-3 — no single admin can reconstruct it."

---

## STEP 4 — B decrypts: watermark + attestation + render gate (the core)

Where: LEFT column, Card 3 — "Recipient Decrypt · Render Gate".

Values to insert (two dropdowns):

- Dropdown 1 (document): it only lists documents with access — select "DOC-XXXXXX · classified_mission_brief.pdf — access: B"
- Dropdown 2 (recipient): select B

What to click: "Decrypt + Watermark" — then WAIT 3–8 seconds, hands off (real crypto is running; do not click twice).

What you see — the green block under the button:

- GATE RELEASED after ledger ACK (seq 6, acked by nodes [0, 1, 2])
- session b6d4a84f… · PN-commit 9c81d4… · 44.3 dB · 4822 cells · additive α=24.0 · pages [0, 1]

Feed gains: a cyan attest row and a blue station_receipt row.

Every value decoded:

| Value | Example | Meaning in one line |
| --- | --- | --- |
| GATE RELEASED after ledger ACK | seq 6, nodes [0,1,2] | The copy was handed to B only after all 3 nodes confirmed B's signed promise. No signature → no file. |
| session | b6d4a84f… | Random ID for THIS copy. B decrypting twice = two sessions = two different invisible watermarks. |
| PN-commit | 9c81d4… | Fingerprint of the hidden watermark pattern — proves it exists without revealing it. |
| 44.3 dB | — | Invisibility score (PSNR). Above 38 dB = visually flawless. 44.3 = perfect-looking document. |
| 4822 cells | — | Tiny image spots carrying B's hidden pattern across both pages. |
| additive α=24.0 | — | Watermark strength — auto-selected for this document's texture (sparse → 24, dense → 10). |
| pages [0, 1] | — | Both pages marked — 2 pages ≈ 40% stronger detection than 1. |

Say: "Every copy is invisibly watermarked per recipient AND per session, signed by the recipient, and released only after the ledger acknowledges it — no ACK, no pixels."

---

## STEP 5 — Create the leak (the crime)

Where: LEFT column, Card 4 — "Leak Simulation".

Values to insert (two dropdowns):

- Dropdown 1: B's copy — "B · DOC-XXXXXX · session b6d4a84f"
- Dropdown 2 (attack): choose per the table below.

| Attack | Choose when | Simulates |
| --- | --- | --- |
| JPEG-30 (re-compress) | the main demo (Step 6) | Forwarded through WhatsApp — heavily damaged |
| JPEG-60 | bonus | Mildly re-compressed forward |
| Screenshot proxy | Step 7 (the honesty beat) | Someone screenshots the screen |
| Cropped — 30% removed | the crop question | Screenshot taken, then cropped — 30% of the page cut away |
| Cropped — 50% removed | the crop question | Half the page cut away |
| Pixel shift | bonus | Image shifted a few pixels |
| Clean forward | bonus | Forwarded as-is |

Crop recovery (the judge question "what if they crop the leak?"): the tracer
scale-normalizes the cropped leak, locates it on the original page by content
correlation, and pastes it back on the exact pixel grid — the watermark then
reads loud and clear. Measured: crop 10–60% removed → ATTRIBUTED at 13.7–18.3σ
(far above the 6σ threshold). The watermark is embedded in the page texture,
so it survives wherever the surviving pixels survive.

What to click: "Create leaked artifact".

What you see: a red console line "leaked artifact: B_DOC-XXXXXX_b6d4a84f_jpeg30.pdf", and in the MIDDLE column "Leaked artifacts" table a new row with a view button. Click view — a new tab opens the leaked PDF; it looks completely normal. That is the whole threat: humans see nothing.

Say: "An insider leaked the file through a lossy channel. To any human it looks perfectly normal. Watch."

---

## STEP 6 — RUN TRACE: catch the leaker (the money shot)

Where: MIDDLE column, Card 5 — "Forensic Tracer — fair re-sync · T = 6σ".

Values to insert: the leak dropdown → B_DOC-XXXXXX_b6d4a84f_jpeg30.pdf

What to click: RUN TRACE — then WAIT 15–30 seconds (it compares every candidate against the leak with heavy math; never click twice).

What you see, in order:

1. Big green banner: ATTRIBUTED
2. "recipient B · session b6d4a84f · z = 8.3σ ≥ T=6σ · runner-up 0.0σ · null-max 2.16σ"
3. A mostly-filled meter bar.
4. The PROOF CHAIN — each line is a legal exhibit:

| Proof line | What it proves |
| --- | --- |
| attestation_signature: VALID | B's own post-quantum signature — B really decrypted; cannot be forged |
| pn_commitment: matches ledger | The pattern found in the leak matches what B promised at decrypt time |
| station_receipt: VALID — 2/2 | The decryption TIME is trusted (2 authorities co-signed it) |
| checkpoint: covered … sigs=2 | The ledger page holding this evidence is sealed under 2-of-3 authority signatures |
| escrow_releases: 2-of-3, audited | The tracer opened sealed secrets to re-derive patterns — that opening itself is recorded on the ledger |
| dek_recovery: RECOVERED via 2-of-3 escrow | Even the content key is recoverable by threshold — but only by 2 authorities, audited |
| margin: top 8.33, runner-up 0.0 | B did not barely win — everyone else scored zero |

5. Ranking bars: B's bar is huge; A and C are flat zero.

What "z = 8.3σ" means: innocent people score around 0 (24 random patterns were tested — the loudest reached just 2.16σ). B scored 8.3. The accusation rule is z ≥ 6 AND a lead of ≥ 2 over the runner-up. B passes both — certain.

Say: "Attributed to recipient B at 8.3 sigma with a complete cryptographic proof chain — signature, commitment, trusted time, sealed checkpoint. Not a guess — a proof."

---

## STEP 7 — The honesty beat: screenshot → no accusation

Card 4: attack dropdown → "Screenshot proxy" → "Create leaked artifact".

Card 5: leak dropdown → the new …_screenshot.pdf → RUN TRACE → wait.

What you see: amber banner UNATTRIBUTED — "no accusation — best z = -0.9σ < T=6σ".

What it means: the screenshot destroyed the hidden pattern, so there is no proof. The system refuses to guess — a false accusation is treated as worse than no answer. When a judge asks "what about screenshots?", you do not argue — you click a button and show the system's own honesty.

Say: "And when the evidence is too degraded — we do not accuse. False accusation is worse than no attribution."

---

## STEP 8 — Evil-admin attack lab

Where: RIGHT column, Card 7 — "Evil-Admin Attack Lab". Click in this exact order, reading the result after each:

| Click | What you see | What it means |
| --- | --- | --- |
| Delete row | NODE0 turns red, header dot red, verify line: "DIVERGENCE / TAMPER", result: "chain broken at row 10 (prev-hash mismatch)" | Every record is chained to the previous like sealed numbered envelopes — remove one and every later link breaks. Instant alarm. |
| Quorum heal node0 | NODE0 green again: "node0 rebuilt from node1: chain + 1 checkpoints OK (N rows)" | The 2 honest nodes outvoted the corrupt one and rebuilt it. This is WHY there are 3 nodes. |
| Forged checkpoint | "forged checkpoint → 1 of 2 signatures valid → REJECTED" | Attacker stole ONE authority key and tried to fake a seal. Policy needs 2-of-3. Failed. |
| Seal 2-of-3 checkpoint (optional) | "checkpoint sealed: up_to=N rows, root=…, sigs 2-of-3" | The entire history is frozen under a 2-of-3 signed stamp. |

Say: "A single compromised admin cannot rewrite history, and a single stolen key cannot forge consensus."

---

## STEP 9 — The closing shot

Point at the right column: 3 green nodes, "ALL NODES OK", and the feed telling the whole story in order — publish → enroll ×3 → distribute → attest → station_receipt → escrow_audit → trace. Every action permanently recorded, independently verifiable.

Close with: "Encryption, attribution, provenance — end to end, post-quantum, and tamper-evident. That's TraceSeal."

---

## BONUS — The two-person test (if the judge pushes)

1. Card 1: type D → Enroll.
2. Card 2: DOC-XXXXXX → D.
3. Card 3: decrypt as D.
4. Card 4: leak D's copy (JPEG-30).
5. Card 5: RUN TRACE → now TWO candidates exist in the ranking — and only D's bar spikes while B stays at zero. Proof the attribution discriminates between people rather than lucky guessing.

---

## TROUBLESHOOTING — normal vs broken

| You see | Normal or broken? | Meaning / fix |
| --- | --- | --- |
| Trace takes 20–30 s | Normal | Real DCT math on every candidate. Wait. |
| Node goes RED after Delete row | That IS the demo | Click "Quorum heal node0" |
| Decrypt shows red 404 "not distributed" | Security working | That person was never given the doc — distribute first (the dropdown now prevents this) |
| 400 "only PDF documents" on upload | Gate working | Non-PDFs are rejected |
| Chrome cannot connect | Server down | launchctl kickstart -k gui/$(id -u)/com.traceseal.server |
| Lists look stale | Stale browser view | Cmd + R — lists rebuild from disk on every refresh |

---

## CHEAT SHEET — the 6 numbers judges quiz you on

| Number | Value | Line to say |
| --- | --- | --- |
| PSNR | ~44 dB | "Watermark is visually invisible — 6 dB above the perfection threshold" |
| Threshold | T = 6σ | "We accuse only above 6 sigma with a 2σ lead — chosen from a 2,000-trial false-positive study" |
| Trace z | 8–10σ (crop 13–18σ) | "5σ is the forensic gold standard; we exceed it — even at 50% cropped" |
| Null max | ~2.2σ | "The loudest innocent pattern ever scored 2.2" |
| Quorum | 2-of-3 | "No single admin, no single stolen key, can act alone" |
| Keys | ML-KEM-768 + ML-DSA-65 | "The actual NIST post-quantum standards — running for real, not simulated" |

---

## SERVER CONTROL — quick reference

| I want to… | Command |
| --- | --- |
| View the app | Chrome → http://localhost:8000 |
| Check the server is alive | curl localhost:8000/api/status |
| Factory-reset the demo | rm -rf ~/sih26237-2.0/storage/docs ~/sih26237-2.0/storage/users ~/sih26237-2.0/storage/leaks ~/sih26237-2.0/storage/ledger then: launchctl kickstart -k gui/$(id -u)/com.traceseal.server |
| Stop the service | launchctl bootout gui/$(id -u)/com.traceseal.server |
| Start it again | launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.traceseal.server.plist |
| See server logs | tail -20 /tmp/traceseal_server.log |

The server runs as a macOS LaunchAgent (com.traceseal.server): it survives terminal closure and reboots, and auto-restarts if it crashes.
