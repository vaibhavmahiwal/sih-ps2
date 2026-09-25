"""TraceSeal command center — FastAPI + self-contained dark UI (no CDNs,
air-gap friendly). Serves the full pipeline: enroll → publish → distribute →
decrypt (render gate) → leak → trace → tamper lab → ledger explorer.

Run:  ./.venv/bin/python -m uvicorn app.server:app --port 8000
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.core.service import TraceSealSystem

app = FastAPI(title="TraceSeal — SIH26237", version="3.1")
SYSTEM = TraceSealSystem()

USERS_DIR, LEAKS_DIR = SYSTEM.users_dir, SYSTEM.leaks_dir


class EnrollReq(BaseModel):
    rid: str


class DistReq(BaseModel):
    doc_id: str
    rid: str


class DecryptReq(BaseModel):
    doc_id: str
    rid: str


class LeakReq(BaseModel):
    saved_as: str
    attack: str = "jpeg30"


class TraceReq(BaseModel):
    leak_name: str
    doc_id: Optional[str] = None


class TamperReq(BaseModel):
    kind: str          # delete | edit | reorder | truncate | forged_checkpoint
    node: int = 0
    row: int = -1


class HealReq(BaseModel):
    node: int = 0


@app.get("/")
def index():
    return FileResponse(os.path.join(os.path.dirname(__file__), "static", "index.html"))


@app.post("/api/enroll")
def api_enroll(req: EnrollReq):
    return SYSTEM.enroll(req.rid.strip().upper()[:16])


@app.post("/api/upload")
def api_upload(name: str = Form("classified.pdf"), file: UploadFile = File(...)):
    data = file.file.read()
    if data[:5] != b"%PDF-":
        raise HTTPException(400, "only PDF documents are accepted")
    return SYSTEM.upload_document(name or file.filename, data)


@app.post("/api/distribute")
def api_distribute(req: DistReq):
    try:
        return SYSTEM.distribute(req.doc_id, req.rid.strip().upper())
    except KeyError as e:
        raise HTTPException(404, f"unknown doc/recipient: {e}")


@app.post("/api/decrypt")
def api_decrypt(req: DecryptReq):
    try:
        return SYSTEM.decrypt_and_mark(req.doc_id, req.rid.strip().upper())
    except KeyError as e:
        raise HTTPException(404, f"not distributed / unknown: {e}")
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    except ValueError as e:
        # AES-GCM MAC failure = DEK unwrap produced garbage: the recipient's
        # keys were rotated after distribution (or the .ct was tampered with).
        # Never a 500 — tell the operator to redistribute and retry.
        raise HTTPException(409, f"decrypt failed ({e}). Keys rotated after distribution? "
                                 f"Click Distribute → {req.rid.strip().upper()} again, then Decrypt.")


@app.get("/health")
@app.get("/api/health")
def api_health():
    return {"ok": True, "service": "traceseal", "ledger": SYSTEM.ledger.status()}


@app.post("/api/leak")
def api_leak(req: LeakReq):
    src = os.path.join(USERS_DIR, os.path.basename(req.saved_as))
    if not os.path.exists(src):
        raise HTTPException(404, "no such recipient copy")
    path = SYSTEM.simulate_leak(src, req.attack)
    return {"leak": os.path.basename(path)}


@app.post("/api/trace")
def api_trace(req: TraceReq):
    path = os.path.join(LEAKS_DIR, os.path.basename(req.leak_name))
    if not os.path.exists(path):
        raise HTTPException(404, "no such leak artifact")
    with open(path, "rb") as f:
        try:
            return SYSTEM.trace_leak(f.read(), req.doc_id)
        except Exception as e:  # keep the UI alive; show the failure honestly
            return JSONResponse(status_code=500, content={"error": repr(e)})


@app.post("/api/checkpoint")
def api_checkpoint():
    """Seal a fresh 2-of-3-signed Merkle checkpoint over the current chain."""
    return SYSTEM.ledger.auto_checkpoint()


@app.post("/api/tamper")
def api_tamper(req: TamperReq):
    net = SYSTEM.ledger
    n = max(0, min(2, req.node))
    if req.kind == "delete":
        i = req.row if req.row >= 0 else max(0, len(net.nodes[n].rows) - 2)
        return net.attack_delete_row(n, i)
    if req.kind == "edit":
        i = req.row if req.row >= 0 else max(0, len(net.nodes[n].rows) - 2)
        return net.attack_edit_row(n, i)
    if req.kind == "reorder":
        i = max(0, min(req.row, len(net.nodes[n].rows) - 2))
        return net.attack_reorder(n, i)
    if req.kind == "truncate":
        return net.attack_truncate_tail(n)
    if req.kind == "forged_checkpoint":
        return net.attack_forged_checkpoint()
    raise HTTPException(400, "unknown tamper kind")


@app.post("/api/heal")
def api_heal(req: HealReq):
    return SYSTEM.ledger.heal(max(0, min(2, req.node)))


@app.get("/api/upload_demo")
@app.post("/api/upload_demo")
def api_upload_demo():
    """Publish the built-in classified demo brief (same asset as demo/run_demo.py).
    Idempotent: re-clicking returns the ALREADY-published brief instead of
    creating a second document (duplicate docs made the guided flow ambiguous)."""
    from demo.run_demo import fitz_make_pdf
    for doc_id, meta in SYSTEM.documents.items():
        if meta.get("name") == "classified_mission_brief.pdf":
            return {"doc_id": doc_id, "doc_hash": meta["doc_hash"][:16] + "…",
                    "aes": "AES-256-GCM", "note": "existing demo brief reused (already published)"}
    return SYSTEM.upload_document("classified_mission_brief.pdf", fitz_make_pdf())


@app.get("/api/status")
def api_status():
    st = SYSTEM.status()
    st["doc_list"] = [
        {"doc_id": d["doc_id"], "name": d["name"], "doc_hash": d["doc_hash"][:12] + "…",
         "wrapped": sorted(d["wrapped"].keys())}
        for d in (SYSTEM.documents[doc_id] | {"doc_id": doc_id}
                  for doc_id in SYSTEM.documents)
    ]

    def _recent(dirpath, limit=12):
        """Newest PDF artifacts (recipient copies / leaks) — lets the UI rebuild
        its lists after a page refresh (server is the source of truth)."""
        try:
            files = [(os.path.getmtime(os.path.join(dirpath, f)), f)
                     for f in os.listdir(dirpath) if f.endswith(".pdf")]
        except OSError:
            return []
        files.sort(reverse=True)
        return [f for _, f in files[:limit]]

    st["copies"] = _recent(USERS_DIR)
    st["leaks"] = _recent(LEAKS_DIR)
    return st


@app.get("/api/rows")
def api_rows(limit: int = 60):
    net = SYSTEM.ledger
    return {"rows": net.rows_view(limit), "verify": net.verify_all(),
            "status": net.status()}


@app.get("/api/file/users/{name}")
def api_user_file(name: str):
    p = os.path.join(USERS_DIR, os.path.basename(name))
    if not os.path.exists(p):
        raise HTTPException(404, "no such file")
    return FileResponse(p, media_type="application/pdf")


@app.get("/api/file/leaks/{name}")
def api_leak_file(name: str):
    p = os.path.join(LEAKS_DIR, os.path.basename(name))
    if not os.path.exists(p):
        raise HTTPException(404, "no such file")
    return FileResponse(p, media_type="application/pdf")


app.mount("/static", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static")), name="static")
