"""API smoke test: starts nothing — assumes server on :8018 — and hits every
endpoint in sequence, printing compact PASS/FAIL lines. Run inside the same
shell that launched uvicorn."""
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8018"


def call(path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data,
                                 method=method or ("POST" if data else "GET"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


fails = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'XX'}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        fails.append(name)


doc_id = None

st = call("/api/status", method="GET")
check("status", "ledger" in st)
check("doc_list present", isinstance(st.get("doc_list"), list))

TOK = call("/api/login", {"username": "admin", "password": "admin_pass"})["token"]
check("login (admin)", bool(TOK))


def authed(body):
    body = dict(body or {})
    body["token"] = TOK
    return body

r = call("/api/upload_demo", authed({}))
doc_id = r["doc_id"]
check("upload_demo", doc_id.startswith("DOC-"), r["doc_hash"])

# keys are sealed under a keystore password at enrollment
PW = {rid: f"smoke-{rid}-keystore" for rid in ("A", "B", "C")}
for rid in ("A", "B", "C"):
    call("/api/enroll", authed({"rid": rid, "password": PW[rid]}))
check("enroll A/B/C", True)

r = call("/api/distribute", authed({"doc_id": doc_id, "rid": "B"}))
check("distribute B", "wrapped" in r["dek"])

try:
    call("/api/decrypt", authed({"doc_id": doc_id, "rid": "B"}))
    check("sealed keys refuse decrypt without the officer's password", False)
except urllib.error.HTTPError as e:
    check("sealed keys refuse decrypt without the officer's password", e.code == 423)
r = call("/api/decrypt", authed({"doc_id": doc_id, "rid": "B", "password": PW["B"]}))
check("decrypt + render gate", "RELEASED" in r["render_gate"],
      f"{r['watermark']['psnr_db']} dB, pages {r['watermark']['pages_marked']}")
saved = r["saved_as"]

r = call("/api/leak", authed({"saved_as": saved, "attack": "jpeg30"}))
check("leak jpeg30", r["leak"].endswith(".pdf"), r["leak"])

try:
    call("/api/trace", authed({"leak_name": r["leak"]}))
    check("trace refused without a custodian release", False)
except urllib.error.HTTPError as e:
    check("trace refused without a custodian release", e.code == 403)
# two DIFFERENT custodians approve with their own passwords
case = call("/api/case/create", authed({"reason": "api smoke"}))
esc = call("/api/escrow/request", authed({"case_id": case["case_id"], "rid": "*",
                                          "doc_id": "*", "reason": "smoke trace"}))
for user in ("authority", "authority_head"):
    tok = call("/api/login", {"username": user, "password": f"{user}_pass"})["token"]
    a = call("/api/escrow/approve", {"token": tok, "request_id": esc["request_id"],
                                     "password": f"{user}_pass"})
check("two custodians released escrow", a.get("release_live") is True)
t = call("/api/trace", authed({"leak_name": r["leak"]}))
check("trace ATTRIBUTED B", t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "B",
      f"z={t['best']['z']}σ, runner-up {t['runner_up_z']}σ, null max {t['null_max_abs_z']}σ")
check("proof chain", t["proof_chain"].get("attestation_signature") == "VALID")

r = call("/api/leak", authed({"saved_as": saved, "attack": "screenshot"}))
t2 = call("/api/trace", authed({"leak_name": r["leak"]}))
check("screenshot → UNATTRIBUTED", t2["verdict"] == "UNATTRIBUTED",
      f"best z={t2['best']['z'] if t2.get('best') else '—'}σ")

r = call("/api/leak", authed({"saved_as": saved, "attack": "crop30"}))
t3 = call("/api/trace", authed({"leak_name": r["leak"]}))
check("crop30 → ATTRIBUTED (crop recovery)",
      t3["verdict"] == "ATTRIBUTED" and t3["best"]["recipient"] == "B",
      f"z={t3['best']['z'] if t3.get('best') else '—'}σ")

r = call("/api/leak", authed({"saved_as": saved, "attack": "crop50"}))
t4 = call("/api/trace", authed({"leak_name": r["leak"]}))
check("crop50 → ATTRIBUTED (crop recovery)",
      t4["verdict"] == "ATTRIBUTED" and t4["best"]["recipient"] == "B",
      f"z={t4['best']['z'] if t4.get('best') else '—'}σ")

r = call("/api/tamper", authed({"kind": "delete", "node": 0}))
check("tamper delete caught", r["ok"] is True, r["why"][:70])
r = call("/api/heal", authed({"node": 0}))
check("quorum heal", r["ok"] is True, r["why"][:70])

r = call("/api/tamper", authed({"kind": "forged_checkpoint"}))
check("forged checkpoint rejected", r["ok"] is True, r["why"][:70])

rows = call("/api/rows?limit=25", method="GET")
check("rows feed", len(rows["rows"]) > 0)

st = call("/api/status", method="GET")
allok = all(v["ok"] is True for k, v in st["verify"].items() if k.startswith("node"))
check("all nodes verify", allok)

print(f"\n{'ALL PASS' if not fails else 'FAILURES: ' + str(fails)}")
raise SystemExit(0 if not fails else 1)
