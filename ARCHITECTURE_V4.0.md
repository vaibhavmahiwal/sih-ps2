# TraceSeal — Full System Architecture (v4.0, Navy application refactor)

### SIH 2026 · SIH26237 · Ministry of Defence (Indian Navy, WESEE)

This is the single authoritative design document: the cryptographic and
forensic core (post-quantum envelope, custodian escrow, watermark engine
TS-WM2, tracer, ledger protocol) and the application layer around it (Navy
officer workflow, recipient-owned keys, distributed local ledger, threat
model). The operator walkthrough is served in the app at /guide.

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

AES-256-GCM content, ML-KEM-768 per-recipient envelope, DEK sealed at rest
under the station vault key, HKDF session PNs, Shamir 2-of-3 escrow sealed per
custodian (+DEK-seal recovery shares), canonical 90B attestations, ML-DSA-65
for attestations, custodian approvals, node checkpoints and station receipts
(payload v2). Real kyber-py/dilithium-py — no simulation, no RSA,
no X25519, no cloud KMS.

## 9. Watermark derivation

PN_i,s = HKDF-SHA256(ss_i, doc_hash ‖ session_id), session_id = CSPRNG(128)
fresh per decrypt. Ledger stores PN_commit = SHA-256(PN ‖ domain_separator)
+ session metadata — never raw patterns. Tracing re-derives from escrow +
ledger; same-session determinism and cross-session/recipient uniqueness are
tested.

## 10. Recipient key ownership

Officer ML-DSA/ML-KEM private keys exist on disk ONLY in
storage/clients/<ID>/keystore.json, sealed under the officer's password
(scrypt + AES-256-GCM); no plaintext key file is ever written. The officer's
sign-in unlocks them into process memory (KeyVault, token lifetime); sign-out,
expiry, rotation or re-issue locks them. Without that (or the password for a
single operation) decryption is refused with HTTP 423, for every role including
ADMIN. All decapsulation and signing runs inside app/core/client.py
(OfficerClient); station code verifies against registered PUBLIC keys. Older
plaintext key files are migrated into the sealed keystore where a sealed copy
exists and are never read otherwise. Demo honesty: one machine = the officer
client shares the station process, so the password reaches that process at
sign-in (never stored); production moves OfficerClient onto the officer
device/TPM with no protocol change.

## 11. DLT topology

Three node_server.py OS processes (default 127.0.0.1:8031-8033; override
via TRACESEAL_PORTS), each with ledger/node-a|b|c/ (own chain + identity.json
holding an independent ML-DSA-65 node key). Node public keys are pinned in
ledger/node_roster.json at first boot; a changed key raises a roster alert and
its signatures stop counting. Node RPC is authenticated: HMAC-SHA256 over each
request with a per-cluster secret, single-use nonce and 30 s window; responses
are signed too. Embedded in-process mode (same node dirs) remains for tests.

## 12. Quorum

2-of-3 acknowledges per append, built on the MAJORITY-agreed chain head, so a
single rogue or diverged node cannot block writes; it is reported DIVERGED and
healed. Heal rebuilds a node only from a chain that at least two nodes hold
identically, re-verified by the ledger, with checkpoints carrying two valid node
signatures; with no majority it refuses. Checkpoints are signed by the nodes'
own keys, each after recomputing the Merkle root over its own rows; station
receipts are co-signed by the nodes that hold the attested row. Decrypted pixels
release only after ACK (render gate). One dead process → appends continue; two
dead → honest WRITE BLOCKED.

## 13. Escrow

Shamir 2-of-3 over GF(251), a fresh random polynomial per nibble, for ss_i
(+ the DEK-seal recovery secret). Share i of every entry is sealed to custodian
i's ML-KEM-768 key (custodians AUT1-3 = accounts authority, authority_head,
admin); each custodian's ML-DSA + ML-KEM private keys are sealed under that
person's password. An approval = one custodian typing their password: it signs
the request (ML-DSA) and opens only their shares. Two different custodians →
secrets reconstructed in memory only (8 h TTL, dropped at case close, lost on
restart); nothing released is written to disk. Every request/approval/use lands
on the ledger and the audit log. Changing an account password re-seals the
custodian key. The station vault key that seals DEKs at rest lives in its own
file, sealed with TRACESEAL_VAULT_PASSPHRASE when set.

## 14. Forensic tracing

Watermark engine TS-WM2: SHAKE-256-expanded non-repeating pattern, secret
coefficient-pair selection per block, additive and capped embedding on glyph
edges only (plain background bit-identical). Tracer: leak aligned once per page
(±2 px) before any candidate is scored, exact null model, T = 6σ + 2σ margin,
crop recovery (NCC relocate), screen-capture relocation for image leaks
(masked-NCC page and scale search, patch-fitted scale + offset, uncovered
pixels neutral; the reader displays pages 1:1 on the 150-dpi grid), shrunk
capture/heavy-shift/phone photo honest UNATTRIBUTED.
Page matching: a PDF with the document's page count maps page to page; an
image or a PDF with another page count is located page by page among every
document's pages (app/core/relocate.py), only the pages found are scored under
their real page index, and a document the leak does not show is skipped
before any escrowed secret is derived. Intake (app/core/intake.py): dispatch
accepts a PDF (≤40 pages, ≤25 MB) or an image placed on a one-page PDF;
evidence accepts PDF/PNG/JPEG/WebP by drop, picker or paste.
Gating: case → evidence → two-custodian release → trace; every trace path
refuses without a live release. Trace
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

Covered: forwarded/recompressed leaks and screen captures of the reader
(attributed); shift/shrunk capture/phone photo (unattributed by design); denial (non-repudiable sig); withheld attestation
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
