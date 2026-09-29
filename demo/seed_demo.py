"""Seed the demo cast through the public API (server must be running).

Creates three officers and issues their keys with known keystore passwords,
so presenters can sign in immediately. Safe to re-run: existing officers and
already-issued keys are left alone. Also writes a sample classified PDF to
demo/out/ for the officer "send" step.

  python demo/seed_demo.py            # server on http://127.0.0.1:8000
  python demo/seed_demo.py 8018       # another port

Development credentials only. Change them before any real use.
"""
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PORT = sys.argv[1] if len(sys.argv) > 1 else "8000"
BASE = f"http://127.0.0.1:{PORT}"

AUTHORITY = ("authority_head", "authority_head_pass")
OFFICERS = [
    # navy_id, name, rank, keystore password
    ("IN04471", "Arjun Mehta", "Lieutenant Commander", "anchor-4471"),
    ("IN05102", "Kavya Iyer", "Lieutenant", "anchor-5102"),
    ("IN03318", "Rohan Das", "Commander", "anchor-3318"),
]


def call(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def main():
    s, a = call("/api/login", {"username": AUTHORITY[0], "password": AUTHORITY[1]})
    if s != 200:
        print(f"authority sign-in failed ({s}): is the server on {BASE}? {a}")
        return 1
    tok = a["token"]
    s, lst = call(f"/api/officers?token={tok}")
    existing = {o["navy_id"]: o for o in (lst or {}).get("officers", [])}
    for nid, name, rank, pw in OFFICERS:
        if nid not in existing:
            s, r = call("/api/officers", {"token": tok, "navy_id": nid, "name": name, "rank": rank})
            print(f"  created {nid} {name}" if s == 200 else f"  create {nid} failed: {r}")
        o = existing.get(nid) or {}
        if o.get("key_id") or o.get("ml_dsa_pk_fp"):
            print(f"  {nid} already has keys (left untouched)")
            continue
        s, r = call("/api/enroll", {"token": tok, "rid": nid, "password": pw})
        print(f"  keys issued to {nid}" if s == 200 else f"  enroll {nid} failed: {r}")

    from run_demo import fitz_make_pdf
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
    os.makedirs(out, exist_ok=True)
    pdf = os.path.join(out, "Op_Sagar_Kavach_brief.pdf")
    with open(pdf, "wb") as f:
        f.write(fitz_make_pdf())
    print(f"\nsample document for the send step: {pdf}")
    print("\nsign-in credentials (development only):")
    print(f"  Forensic Authority console : {AUTHORITY[0]} / {AUTHORITY[1]}")
    print("  second escrow custodian    : authority / authority_pass")
    for nid, name, rank, pw in OFFICERS:
        print(f"  Officer {name:<12}     : {nid} / {pw}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
