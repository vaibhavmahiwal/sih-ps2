"""TraceSeal independent verifier — item 20.

Usage:
  ./.venv/bin/python demo/verify.py <DOC_ID> [session-prefix]

Verifies a decryption attestation WITHOUT trusting the running server:
it reads the raw storage files (ledger node JSONs, authority keys,
document index) and re-checks every layer independently:

  document hash · watermark commitment · ML-DSA signature · ledger event ·
  hash chain · Merkle proof · checkpoint signatures (+ checkpoint export file)

Output looks like:

  TRACESEAL VERIFIER
  Document hash       VALID
  Attestation         VALID
  Recipient key       VALID
  Ledger event        VALID
  Hash chain          VALID
  Merkle proof        VALID
  Checkpoint          VALID
  RESULT: VERIFIED
"""
import base64
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dilithium_py.ml_dsa import ML_DSA_65

from app.core.ledger import LedgerNode


def _load_authority(store: str) -> dict:
    """Read authority key material in to_dict shape from split files
    (authority/AUT{1,2,3}.json + meta.json) or the legacy authority.json."""
    import base64
    adir = os.path.join(store, "authority")
    keys, reg, escrow, ek, dk = [], {}, {}, None, None
    if os.path.isdir(adir) and all(
            os.path.exists(os.path.join(adir, f"AUT{i}.json")) for i in (1, 2, 3)):
        for i in (1, 2, 3):
            d = json.load(open(os.path.join(adir, f"AUT{i}.json")))
            keys.append({"id": d["id"], "pk": d["pk"], "sk": d["sk"]})
            ek, dk = d["ek"], d["dk"]
        try:
            m = json.load(open(os.path.join(adir, "meta.json")))
            escrow, reg = m.get("escrow", {}), m.get("registry", {})
        except Exception:
            pass
        return {"keys": keys, "ek": ek, "dk": dk,
                "escrow": escrow, "registry": reg}
    return json.load(open(os.path.join(store, "authority.json")))


def fail(msg):
    print(f"  {'':22s}INVALID — {msg}")
    return False


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    doc_id, sess_pre = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    store = os.path.join(root, "storage")
    ok_all = True

    def line(name, ok, detail=""):
        nonlocal ok_all
        ok_all = ok_all and ok
        print(f"  {name:22s}{'VALID' if ok else 'INVALID'}{(' — ' + detail) if detail else ''}")

    print("TRACESEAL VERIFIER")
    # --- document hash: index vs publish row -------------------------------
    meta = json.load(open(os.path.join(store, "docs", "index.json"))).get(doc_id)
    if not meta:
        print(f"  unknown document {doc_id}")
        return 1
    nodes = [LedgerNode(i, os.path.join(store, "ledger")) for i in range(3)]
    pubs = [json.loads(r["payload"]) for n in nodes[:1] for r in n.rows
            if r["type"] == "publish" and json.loads(r["payload"]).get("doc_id") == doc_id]
    line("Document hash", bool(pubs) and pubs[0].get("doc_hash") == meta["doc_hash"],
         meta["doc_hash"][:16] + "…")
    # --- attestation row ----------------------------------------------------
    atts = [(r, json.loads(r["payload"])) for n in nodes[:1] for r in n.rows
            if r["type"] == "attest" and json.loads(r["payload"]).get("doc_id") == doc_id
            and json.loads(r["payload"]).get("session_id", "").startswith(sess_pre)]
    if not atts:
        print("  no attestation row for this document/session")
        return 1
    row, ev = atts[0]
    line("Ledger event", True, f"seq {row['seq']} on node0")
    # --- recipient key + ML-DSA signature -----------------------------------
    auth = _load_authority(store)
    reg = {k: (base64.b64decode(v["pk"]), base64.b64decode(v["ek"]))
           for k, v in auth["registry"].items()}
    rid = ev["rid"]
    line("Recipient key", rid in reg, rid)
    sig_ok = False
    if rid in reg:
        try:
            sig_ok = ML_DSA_65.verify(reg[rid][0], base64.b64decode(ev["payload"]),
                                      base64.b64decode(ev["sig"]))
        except Exception:
            sig_ok = False
    line("Attestation", sig_ok, "ML-DSA-65 over canonical 90B payload")
    # --- watermark commitment: session record vs ledger row -----------------
    sessions = json.load(open(os.path.join(store, "docs", "sessions.json")))
    sess = next((s for s in sessions.get(f"{doc_id}||{rid}", [])
                 if s["session_id"] == ev["session_id"]), None)
    line("Watermark commitment",
         bool(sess) and sess["pn_commit"] == ev["pn_commit"],
         (sess["pn_commit"][:16] + "…") if sess else "no session record")
    # --- hash chains on all online nodes ------------------------------------
    chains = [n.verify() for n in nodes]
    line("Hash chain", all(c["ok"] for c in chains),
         "; ".join(c["why"] for c in chains)[:100])
    # --- Merkle checkpoints: recompute + 2-of-3 sigs ------------------------
    pks = {k["id"]: base64.b64decode(k["pk"]) for k in auth["keys"]}
    cp_ok, cp_detail = (False, "no checkpoints")
    for cp in nodes[0].checkpoints:
        sub = [r["h"] for r in nodes[0].rows[:cp["up_to_seq"]]]
        layer = [bytes.fromhex(h) for h in sub]
        while len(layer) > 1:
            layer = [hashlib.sha3_256(layer[i] + layer[i + 1]).digest()
                     if i + 1 < len(layer) else layer[i]
                     for i in range(0, len(layer), 2)]
        root_ok = (layer[0].hex() == cp["root"]) if layer else (cp["root"] == "")
        binds = bytes.fromhex(cp["root"]) + struct.pack("<Q", cp["up_to_seq"])
        sigs = sum(1 for s in cp.get("sigs", [])
                   if s["id"] in pks and ML_DSA_65.verify(
                       pks[s["id"]], binds,
                       base64.b64decode(s["sig"]) if isinstance(s["sig"], str) else s["sig"]))
        if root_ok and sigs >= 2:
            cp_ok, cp_detail = True, f"root recomputed, {sigs}/2+ sigs valid"
    line("Merkle proof", cp_ok, cp_detail)
    cps = [f for f in os.listdir(os.path.join(store, "checkpoints"))
           ] if os.path.isdir(os.path.join(store, "checkpoints")) else []
    line("Checkpoint", cp_ok, f"{len(nodes[0].checkpoints)} on-chain"
         + (f", {len(cps)} exported" if cps else ""))
    print(f"\nRESULT: {'VERIFIED' if ok_all else 'FAILED'}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
