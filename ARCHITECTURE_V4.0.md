# TraceSeal — Full System Architecture (v4.0, Navy application refactor)

### SIH 2026 · SIH26237 · Ministry of Defence (Indian Navy, WESEE)

**v4.0 is a new document, not an edit of v3.1.** v3.1 remains the
authoritative reference for the cryptographic and forensic core (PQC
envelope, watermark engine, tracer, ledger protocol, benchmarks) — NONE of
that changed. v4.0 specifies the application layer built around it per
PROMPT_SIH: Navy officer workflow, recipient-owned keys, genuinely
distributed local DLT, explicit threat model. Where v4.0 and v3.1 overlap,
v4.0 governs the app; v3.1 governs the math.

Status language: IMPLEMENTED = in repo, tested, demoable. ROADMAP = named
future work, never claimed as done.

---

## 1. Problem

Broadcast-encrypt, individually-decrypt distribution makes every recipient
an equally plausible leak suspect: decrypted copies are byte-identical,
server logs are admin-alterable, static watermarks repeat the attribution
problem. SIH26237 demands per-recipient-per-session invisible watermarks at
decrypt time, recipient-signed decryption events, PQC throughout, an
immutable audit layer, leak→identity forensic tracing, all offline.

## 2. Requirements

PROMPT_SIH §1 restates the PS as 16 non-negotiables (R1–R8 PS items plus
offline/no-KMS/no-public-chain/no-external-dependency). Every one maps to
an implementation section below and to an automated test (§80 checklist).

## 3. User roles

Exactly two primary roles (§6): OFFICER (login, profile, send, receive,
decrypt, own history) and FORENSIC_AUTHORITY (login, officer CRUD, leak
investigations, tracing, escrow approval, reports, ledger health). ADMIN
exists only as system owner/bootstrap (all permissions, documented, never
a daily role). Legacy technical names (RECIPIENT/INVESTIGATOR/AUTHORITY/
AUDITOR) survive as permission subsets for backward compatibility.

## 4. Identity architecture

Officer = navy_id + name + rank + role + status + created/expires_at +
ML-DSA/ML-KEM public keys + key_id (app/core/officers.py, 365-day default).
Rank is metadata, never an authorization primitive. Officer login = Navy ID
+ keystore password (unlocks sealed private keys, proves possession without
the server storing the credential); authority login = username + password
(console access only — never unlocks keys or escrow).

## 5. Account lifecycle

ACTIVE → EXPIRED (time-derived) / REVOKED (explicit) → ARCHIVED keys.
Renew extends validity as a NEW OFFICER_RENEWED event (previous + new
expiry recorded); revoke blocks future send/receive/decrypt; history is
never rewritten (tested: expire → old leak still ATTRIBUTED; revoke →
sessions kept, future denied).

## 6. Send workflow

Officer dashboard → SEND → choose PDF → select recipients → ENCRYPT & SEND.
Sender identity comes from the login token, never client fields. One
AES-256-GCM ciphertext; per-recipient ML-KEM-768 wraps of the same DEK;
distribution records + ledger rows. UI shows no cryptography.

## 7. Receive workflow

Inbox splits SENT vs RECEIVED; received entries show sender + READY status
only — never the recipient list (§52). DECRYPT runs the §18 pipeline with
plain-English progress; the officer sees a normal document, never PNs,
z-scores, or ledger internals.

## 8. Cryptographic architecture

Unchanged from v3.1: AES-256-GCM content, ML-KEM-768 per-recipient envelope,
ML-KEM-sealed DEK at rest, HKDF session PNs, Shamir 2-of-3 escrow (+DEK-seal
recovery shares), canonical 90B attestations, ML-DSA-65 everywhere, station
receipts (payload v2). Real kyber-py/dilithium-py — no simulation, no RSA,
no X25519, no cloud KMS.

## 9. Watermark derivation

PN_i,s = HKDF-SHA256(ss_i, doc_hash ‖ session_id), session_id = CSPRNG(128)
fresh per decrypt. Ledger stores PN_commit = SHA-256(PN ‖ domain_separator)
+ session metadata — never raw patterns. Tracing re-derives from escrow +
ledger; same-session determinism and cross-session/recipient uniqueness are
tested.

## 10. Recipient key ownership

Officer ML-DSA/ML-KEM private keys live ONLY in officer-owned
storage/clients/<ID>/ (0600) + password-sealed keystore. All decapsulation
and signing executes inside app/core/client.py (OfficerClient); authority
code verifies against registered PUBLIC keys (including a pre-append
signature check so malformed client packages cannot pollute the ledger).
tests/test_ownership.py enforces the boundary statically (grep) and
behaviorally (decrypt works with zero server-side private copies; legacy
files migrate on boot). Demo honesty: one Mac = logical separation only;
production moves OfficerClient onto the officer device/TPM with no protocol
change.

## 11. DLT topology

Three node_server.py OS processes (default 127.0.0.1:8031-8033; override
via TRACESEAL_PORTS), each with ledger/node-a|b|c/ (own node.json +
identity.json with an independent ML-DSA node key). Same binaries run on
three offline machines later (only --dir/--port change). Embedded
in-process mode remains for tests/demos.

## 12. Quorum

2-of-3 acknowledges per append; decrypted pixels release only after ACK
(render gate). One dead process → appends continue; two dead → honest
WRITE BLOCKED. Node liveness is reachability + flag, never assumed.

## 13. Escrow

Shamir 2-of-3 over GF(251) for ss_i (+DEK-seal recovery shares in the same
envelope). Release requires an EscrowBoard request + 2 distinct authority
ML-DSA approvals (deterministic slot assignment); every request/approval/
release lands on the forensic ledger AND the security audit log. No single
authority reconstructs anything; tracer-side release is audited per case.

## 14. Forensic tracing

Unchanged engine (v3.1): fair ±2px/25-shift re-sync for EVERY candidate,
null-calibrated z, T = 6σ + 2σ margin, crop recovery (NCC relocate),
screenshot/heavy-shift honest UNATTRIBUTED. Gating is new: case →
evidence → escrow approval → trace; repeats re-verify signatures. Trace
STARTED/COMPLETED rows bracket every run.

## 15. Proof report

JSON bundle + human PDF: identity (name/Navy ID/rank/key), session,
ledger seq, authoritative station time, z/threshold/margin, ML-DSA/chain/
Merkle/quorum validity, escrow authorization, custody timeline, and the
§67 conclusion sentence (association, never physical proof).

## 16. Air-gap deployment

Loopback-only networking (node processes bind 127.0.0.1; server runs with
--host 127.0.0.1); zero CDN/fonts/cloud/telemetry (static test scans every
source file); offline login (scrypt + HMAC tokens, no IdP). One-Mac demo =
app + clients + authority + 3 DLT processes; migration path = same
binaries on separate hardware.

## 17. Threat model

Covered: forwarded/recompressed leaks (attributed); shift/screenshot
(unattributed by design); denial (non-repudiable sig); withheld attestation
(render gate); framing (needs KEM break or 2-of-3 collusion); single-node
tamper (caught at exact row, quorum heals); forged checkpoint (1/2 reject);
replay (fresh session_ids + detection API); re-enroll key rotation (stale
wraps dropped, clean re-distribute); unauthorized APIs (RBAC + regression
tests); evidence-tampering (hash-chained custody). Residual & stated:
trusted view-only client, 2-of-3 collusion, ciphertext recall, diffing
collusion (Tardos roadmap), heavy screenshot/print-scan.

## 18. Attack tests

Ledger: delete/edit/reorder/truncate/forged-checkpoint + distributed kill
(SIGKILL keeps quorum; restart+heal) + recovery drill + checkpoint export.
Tracer: JPEG/resize/crop/shift/screenshot matrix + batch. Auth: RBAC
denials, expiry, revocation, replay, ownership boundary, no-secret-paths,
air-gap scan. Suite: tests/ (70+), run_demo 28/28, api_smoke, verify CLI.

## 19. Limitations

Trusted view-only client · 2-of-3 collusion residual · no ciphertext recall
· diffing collusion · screenshot/print-scan scope · rasterization loses text
selection · single-Mac demo trust domains are logical · admin/admin_pass is
a temporary development credential · never "100% prevention", "impossible
to bypass", or "blockchain makes everything immutable".

## 20. Production roadmap

Native clients + remote attestation · 3-of-5 escrow/HSM split · authority
keys to HSMs, nodes to separate hosts · Tardos fingerprinting ·
Fourier-Mellin affine re-sync · Fabric RAFT→IBFT ordering upgrade · OIDC/SSO.

---

*Terminology (§70): offline permissioned replicated DLT / append-only
ledger throughout. No consensus protocol is implemented; quorum + signed
checkpoints are documented precisely as what they are.*
