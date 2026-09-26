"""Narrated TraceSeal walkthrough — run ONCE against a live server.

Usage:
  terminal 1:  ./.venv/bin/python -m uvicorn app.server:app --port 8018
               (for a pristine run:  rm -rf storage/docs storage/users storage/leaks storage/ledger  first)
  terminal 2:  ./.venv/bin/python demo/walkthrough.py

Every step prints WHAT it does and WHY — this is the demo rehearsal script.
api_smoke.py = machine pass/fail · walkthrough.py = human narration.
"""
import json
import urllib.request

BASE = "http://127.0.0.1:8018"


def call(path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data,
                                 method=method or ("POST" if data else "GET"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read().decode())


def step(n, title, why):
    print(f"\n{'=' * 78}\nSTEP {n} — {title}\n  why: {why}\n{'-' * 78}")


step(0, "SYSTEM STATUS — boot check",
     "The 3-node replicated ledger boots EMPTY. Every action from here on becomes a tamper-evident row on all 3 nodes.")
TOK = call("/api/login", {"username": "admin", "password": "admin_pass"})["token"]
print("  logged in as admin (single-operator demo)")


def authed(body):
    body = dict(body or {})
    body["token"] = TOK
    return body


st = call("/api/status", method="GET")
for k, v in st["ledger"].items():
    print(f"  {k}: rows={v['rows']} online={v['online']} checkpoints={v['checkpoints']}")

step(1, "PUBLISH — upload the classified brief",
     "Original PDF is sealed with AES-256-GCM under a random DEK. The DEK itself never touches disk unsealed — "
     "it is sealed under the AUTHORITY's ML-KEM-768 key (at-rest hardening). Clean 150-dpi reference renders "
     "are stored per page: the tracer's trusted geometry source.")
r = call("/api/upload_demo", authed({}))
doc_id = r["doc_id"]
print(f"  doc_id={doc_id}  doc_hash={r['doc_hash']}  content-encryption={r['aes']}")
print(f"  DEK at rest: ML-KEM-sealed ciphertext (open the .dek file — it's not a key)")

step(2, "ENROLL recipients A, B, C",
     "Each recipient gets REAL post-quantum keypairs generated on this machine: ML-DSA-65 (signing) + "
     "ML-KEM-768 (encapsulation). Private keys exist only sealed under the officer's keystore password "
     "(scrypt + AES-256-GCM); only public keys are registered. No simulation — FIPS 203/204.")
PW = {rid: f"walk-{rid}-keystore" for rid in ("A", "B", "C")}
for rid in ("A", "B", "C"):
    call("/api/enroll", authed({"rid": rid, "password": PW[rid]}))
    print(f"  {rid}: enrolled — ML-DSA-65 + ML-KEM-768 keypairs generated, sealed")

step(3, "DISTRIBUTE to B (envelope encryption)",
     "Authority encapsulates fresh for B: ss_i never leaves the KEM module and is sealed 2-of-3 (Shamir) for "
     "forensic recovery. B receives kem_ct_i + wrap_i = HKDF(ss_i) XOR DEK. One content ciphertext is shared; "
     "the DEK travels wrapped per-recipient.")
r = call("/api/distribute", authed({"doc_id": doc_id, "rid": "B"}))
print(f"  {r['ml_kem']} | {r['dek']}")
print(f"  escrow: {r['escrow']}")

step(4, "B DECRYPTS — the attestation + render gate",
     "B decapsulates, unwraps the DEK, decrypts. A fresh session_id and PN = HKDF(ss_i, doc_hash, session_id) "
     "are derived — a UNIQUE invisible watermark for this exact copy. Every page is marked (additive Koch-Zhao, "
     "density-auto alpha, PSNR ~44 dB). B signs a canonical 90-byte attestation with their ML-DSA-65 key. "
     "RENDER GATE: the PDF is only released AFTER the ledger ACKs (2-of-3) — no ACK, no leakable pixels. "
     "The station then co-signs the trusted time (payload v2).")
d = call("/api/decrypt", authed({"doc_id": doc_id, "rid": "B", "password": PW["B"]}))
print(f"  copy released : {d['saved_as']}")
print(f"  session       : {d['session_id'][:16]}…  PN-commit {d['pn_commit']}")
print(f"  watermark     : {d['watermark']['psnr_db']} dB · {d['watermark']['cells']} cells · "
      f"{d['watermark']['mode']} α={d['watermark']['alpha']}")
if d.get("alpha_select"):
    print(f"  alpha choice  : {d['alpha_select']}")
print(f"  render gate   : {d['render_gate']}")
saved = d["saved_as"]

step(5, "LEAK — play the insider (JPEG-30)",
     "B forwards the copy; a leaker re-compresses it at quality 30. The artifact stays a PDF container so the "
     "tracer re-renders it on the exact reference grid — the realistic 'forwarded file' channel.")
r = call("/api/leak", authed({"saved_as": saved, "attack": "jpeg30"}))
print(f"  leaked artifact: {r['leak']}")

step(6, "TRACE — THE MONEY SHOT",
     "The tracer: (1) uses ss released by TWO custodians (each unsealed their own share with their password; "
     "every release audited on-ledger); (2) re-derives EVERY "
     "candidate's PN from ledger fields (patterns are never stored); (3) applies the SAME ±2px re-sync search "
     "to every candidate (fair); (4) z-scores against a wrong-PN null; (5) verdict needs z ≥ 6σ AND ≥2σ margin "
     "over the runner-up. Then the proof chain: signature → PN commitment → station receipt → checkpoint → margin.")
case = call("/api/case/create", authed({"reason": "walkthrough leak"}))
esc = call("/api/escrow/request", authed({"case_id": case["case_id"], "rid": "*", "doc_id": "*",
                                          "reason": "trace the leaked brief"}))
for user in ("authority", "authority_head"):
    tok = call("/api/login", {"username": user, "password": f"{user}_pass"})["token"]
    call("/api/escrow/approve", {"token": tok, "request_id": esc["request_id"], "password": f"{user}_pass"})
    print(f"  custodian {user} approved (their password unsealed their share)")
t = call("/api/trace", authed({"leak_name": r["leak"]}))
b = t["best"]
print(f"  VERDICT : {t['verdict']}  →  {b['recipient']} / session {b['session']}")
print(f"  z = {b['z']}σ  (T=6σ) · runner-up {t['runner_up_z']}σ · null-max {t['null_max_abs_z']}σ "
      f"· {t['shifts_searched']} shifts · {t['null_trials']} null trials · {t['pages']} pages")
print("  PROOF CHAIN:")
for k, v in t["proof_chain"].items():
    print(f"    · {k}: {v}")

step(7, "NEGATIVE CASE — screenshot → UNATTRIBUTED",
     "Honesty beat: a hostile capture lands below threshold. We NEVER accuse on a weak match — saying this "
     "before a judge asks is the whole point.")
r2 = call("/api/leak", authed({"saved_as": saved, "attack": "screenshot"}))
t2 = call("/api/trace", authed({"leak_name": r2["leak"]}))
z = t2["best"]["z"] if t2.get("best") else "—"
print(f"  VERDICT : {t2['verdict']}  (best z = {z}σ < T=6σ) — no accusation")

step(8, "EVIL-ADMIN ATTACK LAB — tamper, heal, forge",
     "A rogue admin edits node0: the chain breaks at the EXACT row and cross-node comparison flags divergence. "
     "The other two nodes rebuild node0 (quorum heal). A forged checkpoint (1 stolen + 1 rogue key) fails 2-of-3.")
r = call("/api/tamper", authed({"kind": "delete", "node": 0}))
print(f"  delete row   → {r['why']}")
r = call("/api/heal", authed({"node": 0}))
print(f"  heal node0   → {r['why']}")
r = call("/api/tamper", authed({"kind": "forged_checkpoint"}))
print(f"  forged cp    → {r['why']}")

step(9, "FINAL STATUS — all nodes verify",
     "Chain + Merkle + checkpoint signatures verified on every node. The system ends in a provably-intact state.")
st = call("/api/status", method="GET")
for k, v in st["verify"].items():
    if k.startswith("node"):
        print(f"  {k}: {'OK' if v['ok'] else 'FAIL'} — {v['why']}")
print("\nWALKTHROUGH COMPLETE — every PS requirement exercised end-to-end.")
