"""TraceSeal command center — FastAPI + dark tabbed UI.

SECURITY MODEL (items 3/4): login → access token → identity → role →
permission check → endpoint. Every security event lands in the audit log.
Public endpoints: / (UI), /api/login, /api/status (read-only health).
Everything else requires a token with the right role permission.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.core.audit import verify as audit_verify
from app.core.core2 import TraceSealCore

app = FastAPI(title="TraceSeal — SIH26237", version="4.0")

# --- split deployment (Render API + Vercel static) ---
# Same-origin monolith still works. When FRONTEND_URL is set (Render),
# allow the Vercel origin. Vercel rewrites /api/* -> Render so most
# traffic stays same-origin and never hits preflight.
_frontend = os.environ.get("FRONTEND_URL", "").strip()
_allow_origins = [o.strip() for o in
                  os.environ.get("CORS_ALLOW_ORIGINS", _frontend).split(",")
                  if o.strip()] if os.environ.get("CORS_ALLOW_ORIGINS", _frontend) else []
if _allow_origins == ["*"]:
    _allow_origins = ["*"]
if _allow_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allow_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
_LEDGER_MODE = os.environ.get("TRACESEAL_LEDGER", "embedded")
CORE = TraceSealCore(ledger_mode=_LEDGER_MODE)
SYSTEM = CORE.sys   # legacy direct access kept for tamper lab file serving

USERS_DIR, LEAKS_DIR = SYSTEM.users_dir, SYSTEM.leaks_dir


# ------------------------------------------------------------------ auth helper
def guard(token: str, permission: str) -> dict:
    try:
        from app.core.rbac import require
        return require(token, permission)
    except PermissionError as e:
        raise HTTPException(403, str(e))


def acting_as(ident: dict, rid: str, what: str) -> str:
    """The officer an action runs AS must be the caller. Decrypting signs an
    attestation with that officer's key, so letting any token name any rid
    would let one account frame another. ADMIN (the documented single demo
    operator driving the Lab) is the only exception."""
    rid = (rid or "").strip().upper()
    if ident["role"] != "ADMIN" and rid != ident["user"].upper():
        raise HTTPException(403, f"{what} as {rid} refused: signed in as {ident['user']}")
    return rid


_RID_OK = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def clean_rid(rid: str) -> str:
    """Navy IDs become directory and file names: letters, digits, _ and - only."""
    rid = (rid or "").strip().upper()[:16]
    if not rid or not set(rid) <= _RID_OK:
        raise HTTPException(400, "Navy ID may contain only letters, digits, _ and -")
    return rid


def ident_user(token: str) -> str:
    """Best-effort username from a valid token (for audit/custody labels)."""
    try:
        from app.core.rbac import identity
        return identity(token)["user"]
    except Exception:
        return "investigator"


# ------------------------------------------------------------------ models
class LoginReq(BaseModel):
    username: str
    password: str


class EnrollReq(BaseModel):
    rid: str
    password: Optional[str] = None
    token: str


class DistReq(BaseModel):
    doc_id: str
    rid: str
    token: str


class DecryptReq(BaseModel):
    doc_id: str
    rid: str
    token: str
    password: Optional[str] = None  # the officer's keystore password (one operation)


class LeakReq(BaseModel):
    saved_as: str
    attack: str = "jpeg30"
    token: str


class TraceReq(BaseModel):
    leak_name: str
    doc_id: Optional[str] = None
    token: str


class TamperReq(BaseModel):
    kind: str
    node: int = 0
    row: int = -1
    token: str


class HealReq(BaseModel):
    node: int = 0
    token: str


class NodeStateReq(BaseModel):
    node: int
    online: bool
    token: str


class PolicyReq(BaseModel):
    doc_id: str
    token: str
    classification: str = "SECRET"
    allowed_recipients: list = []
    valid_days: float = 30
    max_sessions: int = 0
    watermark_required: bool = True
    export_allowed: bool = False
    print_allowed: bool = False


class CaseCreateReq(BaseModel):
    token: str
    investigator: str = ""  # ignored: the token names the investigator
    reason: str
    doc_id: Optional[str] = None


class CaseTraceReq(BaseModel):
    token: str
    case_id: str
    evidence_id: str
    doc_id: Optional[str] = None


class EscrowReqReq(BaseModel):
    token: str
    case_id: str
    rid: str
    doc_id: str
    requester: str = ""  # ignored: the token names the requester
    reason: str


class EscrowApproveReq(BaseModel):
    token: str
    request_id: str
    password: str                 # the approver's own password: unseals their custodian key
    authority_user: str = ""      # ignored: the token names the approver


class CloseReq(BaseModel):
    token: str
    case_id: str
    by: str = ""  # ignored: the token names who closed it
    disputed: bool = False


class RotateReq(BaseModel):
    token: str
    rid: str
    reason: str = "scheduled rotation"
    password: Optional[str] = None  # seals the new keys; omitted → one-time password returned


class PasswordReq(BaseModel):
    token: str
    old_password: str
    new_password: str


class OfficerCreateReq(BaseModel):
    token: str
    navy_id: str
    name: str
    rank: str = "—"
    lifetime_days: int = 365


class OfficerSelectReq(BaseModel):
    token: str
    navy_id: str
    reason: str = ""


class RevokeReq(BaseModel):
    token: str
    rid: str
    reason: str


class BatchReq(BaseModel):
    token: str
    leak_names: list
    doc_id: Optional[str] = None


# ------------------------------------------------------------------ public
# DEMO MODE (§40): attack-simulation endpoints (tamper, process kill/restart,
# recovery drill) exist for the SIH demo and are ON by default with a visible
# banner. Set TRACESEAL_DEMO=0 in production: they 403, everything else works.
DEMO_MODE = os.environ.get("TRACESEAL_DEMO", "1") == "1"


def demo_required():
    if not DEMO_MODE:
        raise HTTPException(403, "demo attack simulation is disabled "
                                 "(TRACESEAL_DEMO=0) — healing/verify stay available")


@app.get("/")
def index():
    return FileResponse(os.path.join(os.path.dirname(__file__), "static", "index.html"))


@app.head("/")
def index_head():
    return JSONResponse({})


@app.get("/app")
def app_view():
    return FileResponse(os.path.join(os.path.dirname(__file__), "static", "index.html"))


@app.get("/officer")
def officer_view():
    """Officer app: login → dashboard → send/receive/decrypt (§49)."""
    return FileResponse(os.path.join(os.path.dirname(__file__), "static", "officer.html"))


@app.get("/authority")
def authority_view():
    """Forensic Authority app: officers, investigations, documents, health (§49)."""
    return FileResponse(os.path.join(os.path.dirname(__file__), "static", "authority.html"))


@app.get("/lab")
def lab_view():
    """Advanced forensic console (attack matrix, raw ledger feed) — the
    engineer view behind the authority dashboard."""
    return FileResponse(os.path.join(os.path.dirname(__file__), "static", "lab.html"))


@app.get("/guide")
def guide():
    return FileResponse(os.path.join(os.path.dirname(__file__), "static", "documentation.html"))


@app.post("/api/login")
def api_login(req: LoginReq):
    try:
        return CORE.login(req.username, req.password)
    except PermissionError as e:
        raise HTTPException(401, str(e))


@app.get("/api/status")
def api_status():
    """Read-only health (public): ledger, verify, docs, copies, leaks."""
    st = SYSTEM.status()
    st["doc_list"] = [
        {"doc_id": d["doc_id"], "name": d["name"], "doc_hash": d["doc_hash"][:12] + "…",
         "wrapped": sorted(d["wrapped"].keys())}
        for d in (SYSTEM.documents[doc_id] | {"doc_id": doc_id}
                  for doc_id in SYSTEM.documents)
    ]

    def _recent(dirpath, limit=12, exts=(".pdf",)):
        try:
            files = [(os.path.getmtime(os.path.join(dirpath, f)), f)
                     for f in os.listdir(dirpath) if f.lower().endswith(exts)]
        except OSError:
            return []
        files.sort(reverse=True)
        return [f for _, f in files[:limit]]

    st["copies"] = _recent(USERS_DIR)
    st["leaks"] = _recent(LEAKS_DIR, exts=(".pdf", ".png", ".jpg", ".jpeg", ".webp"))
    st["demo_mode"] = DEMO_MODE
    st["copy_ttl_seconds"] = SYSTEM.copy_ttl()
    st["audit"] = audit_verify()
    return st


# ------------------------------------------------------------------ pipeline (RBAC)
@app.post("/api/enroll")
def api_enroll(req: EnrollReq):
    guard(req.token, "enroll")
    return CORE.enroll(clean_rid(req.rid), req.password)


@app.post("/api/upload")
def api_upload(token: str = Form(...), name: str = Form("classified.pdf"),
               file: UploadFile = File(...)):
    guard(token, "publish")
    data = file.file.read()
    if data[:5] != b"%PDF-":
        raise HTTPException(400, "only PDF documents are accepted")
    return CORE.publish(name or file.filename, data)


@app.post("/api/distribute")
def api_distribute(req: DistReq):
    guard(req.token, "distribute")
    try:
        # CORE wrapper (not SYSTEM directly): distributing authorizes the
        # recipient in the document policy — otherwise the policy gate would
        # deny every later decrypt with NOT_ALLOWED.
        return CORE.distribute(req.doc_id, req.rid.strip().upper())
    except KeyError as e:
        raise HTTPException(404, f"unknown doc/recipient: {e}")


@app.post("/api/decrypt")
def api_decrypt(req: DecryptReq):
    ident = guard(req.token, "decrypt")
    rid = acting_as(ident, req.rid, "decrypt")
    if rid != ident["user"].upper() and not req.password:
        # acting for another officer (the Lab's ADMIN) never borrows their
        # signed-in session: only that officer's own password opens the keys
        raise HTTPException(423, f"{rid}'s keystore password is required to decrypt as them")
    try:
        d = CORE.decrypt(req.doc_id, rid, password=req.password)
        if d.get("denied"):
            raise HTTPException(403, f"{d['code']}: {d['why']}")
        return d
    except PermissionError as e:
        # keystore sealed: only the officer's password (or sign-in) opens it
        raise HTTPException(423, str(e))
    except KeyError as e:
        raise HTTPException(404, f"not distributed / unknown: {e}")
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    except ValueError as e:
        # AES-GCM MAC failure = DEK unwrap produced garbage: keys rotated
        # after distribution (or .ct tampered). Never a 500.
        raise HTTPException(409, f"decrypt failed ({e}). Keys rotated after "
                                 f"distribution? Distribute → {req.rid.strip().upper()} again.")


@app.get("/health")
@app.get("/api/health")
def api_health():
    return {"ok": True, "service": "traceseal", "ledger": SYSTEM.ledger.status()}


@app.head("/health")
@app.head("/api/health")
def api_health_head():
    return JSONResponse({})


@app.get("/api/upload_demo")
def api_upload_demo_get(token: str = ""):
    return _upload_demo(token)


@app.post("/api/upload_demo")
def api_upload_demo_post(req: dict):
    return _upload_demo(req.get("token", ""))


def _upload_demo(token: str):
    """Publish the built-in classified demo brief (same asset as demo/run_demo.py).
    Authenticated callers need publish permission; bare calls are demo-mode
    convenience (disabled with TRACESEAL_DEMO=0)."""
    if token:
        guard(token, "publish")
    elif not DEMO_MODE:
        raise HTTPException(403, "demo conveniences are disabled (TRACESEAL_DEMO=0)")
    from demo.run_demo import fitz_make_pdf
    return CORE.publish("classified_mission_brief.pdf", fitz_make_pdf())


@app.post("/api/leak")
def api_leak(req: LeakReq):
    guard(req.token, "evidence_upload")
    src = os.path.join(USERS_DIR, os.path.basename(req.saved_as))
    if not os.path.exists(src):
        raise HTTPException(404, "no such recipient copy")
    label = ""
    if req.attack == "capture":
        # the reader stamps the viewer's name and Navy ID; the copy's owner
        # is the ID the saved copy is named after ({RID}_{DOC}_{session}.pdf)
        rid = os.path.basename(req.saved_as).split("_")[0]
        try:
            label = f"{CORE.officers.view(rid)['name']} · {rid}"
        except KeyError:
            label = rid
    path = SYSTEM.simulate_leak(src, req.attack, label)
    return {"leak": os.path.basename(path)}


@app.post("/api/trace")
def api_trace(req: TraceReq):
    ident = guard(req.token, "trace")
    path = os.path.join(LEAKS_DIR, os.path.basename(req.leak_name))
    if not os.path.exists(path):
        raise HTTPException(404, "no such leak artifact")
    try:
        release = CORE.lab_release()
    except PermissionError as e:
        raise HTTPException(403, str(e))
    with open(path, "rb") as f:
        try:
            return SYSTEM.trace_leak(f.read(), req.doc_id, release=release)
        except Exception as e:
            return JSONResponse(status_code=500, content={"error": repr(e)})


# ------------------------------------------------------------------ cases (RBAC)
@app.post("/api/case/create")
def api_case_create(req: CaseCreateReq):
    ident = guard(req.token, "case_create")
    # the investigator on record is the signed-in account, not a form field
    return CORE.case_create(ident["user"], req.reason, req.doc_id)


@app.get("/api/case/list")
def api_case_list(token: str):
    guard(token, "case_list")
    return {"cases": [{k: c[k] for k in ("case_id", "investigator", "reason",
                                         "state", "final_status", "created")}
                      for c in CORE.cases.list()]}


@app.get("/api/case/get")
def api_case_get(case_id: str, token: str):
    guard(token, "case_get")
    c = CORE.cases.get(case_id)
    if not c:
        raise HTTPException(404, "no such case")
    return c


@app.post("/api/case/evidence")
def api_case_evidence(token: str = Form(...), case_id: str = Form(...),
                      file: UploadFile = File(...)):
    # multipart form fields: a JSON body model cannot be read from the same
    # multipart request that carries the file.
    ident = guard(token, "evidence_upload")
    data = file.file.read()
    if not data:
        raise HTTPException(400, "empty evidence file")
    from app.core.service import is_image
    if not (data.startswith(b"%PDF-") or is_image(data)):
        raise HTTPException(400, "evidence must be a PDF or an image (PNG, JPEG, WebP)")
    return CORE.evidence_upload(case_id, ident["user"],
                                os.path.basename(file.filename or "evidence.pdf"), data)


@app.post("/api/case/evidence/from-leak")
def api_case_evidence_from_leak(req: dict):
    ident = guard(req.get("token", ""), "evidence_upload")
    leak = os.path.basename(req.get("leak_name", ""))
    path = os.path.join(LEAKS_DIR, leak)
    if not os.path.exists(path):
        raise HTTPException(404, "no such leak artifact")
    with open(path, "rb") as f:
        data = f.read()
    return CORE.evidence_upload(req["case_id"], ident["user"], leak, data)


@app.post("/api/case/trace")
def api_case_trace(req: CaseTraceReq):
    guard(req.token, "trace")
    who = ident_user(req.token)
    try:
        opened = CORE.case_trace(req.case_id, req.evidence_id, who, req.doc_id)
    except KeyError as e:
        raise HTTPException(404, str(e))
    try:
        return CORE.case_trace_run(req.case_id, req.evidence_id, who, req.doc_id)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except PermissionError as e:
        # escrow board has not approved yet — the gate working as designed.
        raise HTTPException(403, str(e))


@app.get("/api/case/report/json")
def api_case_report_json(case_id: str, token: str):
    guard(token, "report")
    try:
        out = CORE.case_report_json(case_id)
        return FileResponse(out, filename=os.path.basename(out))
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.get("/api/case/report/pdf")
def api_case_report_pdf(case_id: str, token: str):
    guard(token, "report")
    try:
        p = CORE.case_report_pdf(case_id)
        return FileResponse(p, media_type="application/pdf",
                            filename=os.path.basename(p))
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post("/api/case/close")
def api_case_close(req: CloseReq):
    ident = guard(req.token, "case_create")
    return CORE.case_close(req.case_id, ident["user"], req.disputed)


# ------------------------------------------------------------------ escrow board (RBAC)
@app.post("/api/escrow/request")
def api_escrow_request(req: EscrowReqReq):
    ident = guard(req.token, "case_create")
    return CORE.escrow_board.request(req.case_id, req.rid, req.doc_id,
                                     ident["user"], req.reason)


@app.post("/api/escrow/approve")
def api_escrow_approve(req: EscrowApproveReq):
    # The approver IS the token holder. authority_user used to be a free
    # form field, so one signed-in account could type two names and satisfy
    # "2-of-3" alone. A second approval now needs a second sign-in.
    ident = guard(req.token, "escrow_approve")
    try:
        return CORE.escrow_board.approve(req.request_id, ident["user"], req.password)
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except (KeyError, ValueError) as e:
        raise HTTPException(400, str(e))


@app.get("/api/escrow/list")
def api_escrow_list(token: str):
    guard(token, "escrow_list")
    return {"requests": list(CORE.escrow_board.view().values())}


# ------------------------------------------------------------------ officer app (RBAC: OFFICER)
class OfficerLoginReq(BaseModel):
    navy_id: str
    password: str


@app.post("/api/officer/login")
def api_officer_login(req: OfficerLoginReq):
    try:
        return CORE.officer_login(req.navy_id, req.password)
    except PermissionError as e:
        raise HTTPException(401, str(e))


@app.post("/api/officer/send")
def api_officer_send(token: str = Form(...), name: str = Form("classified.pdf"),
                     recipients: str = Form(""),
                     file: UploadFile = File(...)):
    """Officer SEND (§14): sender identity comes from the TOKEN, never from
    client fields (§74). One ciphertext, KEM-wrap per recipient."""
    ident = guard(token, "send")
    from app.core.intake import Rejected, prepare
    try:
        # a PDF as it is, or an image placed on a one-page PDF
        name, data = prepare(name or file.filename, file.file.read())
    except Rejected as e:
        raise HTTPException(400, f"cannot send this file: {e}")
    try:
        return CORE.send_document(ident["user"], name, data,
                                  [r for r in recipients.split(",") if r.strip()])
    except PermissionError as e:
        raise HTTPException(403, str(e))


@app.get("/api/officer/received")
def api_officer_received(token: str):
    """Inbox for the LOGGED-IN officer (§17, §51): sender + status only,
    never other recipients' identities (§52)."""
    ident = guard(token, "receive")
    return CORE.inbox(ident["user"])


@app.post("/api/officer/decrypt")
def api_officer_decrypt(req: dict):
    """Decrypt own copy: rid resolved from the token (§74-75)."""
    ident = guard(req.get("token", ""), "decrypt")
    try:
        d = CORE.decrypt(req["doc_id"], ident["user"])
        if d.get("denied"):
            raise HTTPException(403, f"{d['code']}: {d['why']}")
        return d
    except PermissionError as e:
        raise HTTPException(423, f"{e}. Sign in again to unlock your keys.")
    except KeyError as e:
        raise HTTPException(404, f"not distributed / unknown: {e}")
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    except ValueError as e:
        raise HTTPException(409, f"decrypt failed ({e})")


@app.post("/api/officer/logout")
def api_officer_logout(req: dict):
    ident = guard(req.get("token", ""), "mine")
    return CORE.officer_logout(ident["user"])


@app.post("/api/account/password")
def api_account_password(req: PasswordReq):
    """Change the signed-in account's password. Re-seals an officer keystore
    or an escrow custodian key under the new password."""
    ident = guard(req.token, "account")
    try:
        return CORE.change_password(ident["user"], ident["role"],
                                    req.old_password, req.new_password)
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/officer/directory")
def api_officer_directory(token: str):
    """Who an officer can send to: ACTIVE officers, Navy ID + name + rank
    only (the public face of the identity store)."""
    ident = guard(token, "send")
    out = []
    for o in CORE.officers.list():
        nid = o.get("navy_id")
        if nid == ident["user"] or o.get("computed_status") != "ACTIVE":
            continue
        out.append({"navy_id": nid, "name": o.get("name"),
                    "rank": o.get("rank_or_designation")})
    return {"officers": out}


@app.get("/api/officer/profile")
def api_officer_profile(token: str):
    """Own profile only: name/rank/status/expiry/public-key fingerprint (§50)."""
    ident = guard(token, "mine")
    try:
        return CORE.officers.view(ident["user"])
    except KeyError as e:
        raise HTTPException(404, str(e))


# ------------------------------------------------------------------ officers (RBAC: authority only)
@app.post("/api/officers")
def api_officer_create(req: OfficerCreateReq):
    """Forensic Authority creates an officer (name/rank/365-day validity).
    Cryptographic enrollment is a separate step (Enroll)."""
    guard(req.token, "officers")
    try:
        return CORE.create_officer(req.navy_id, req.name, req.rank,
                                   ident_user(req.token))
    except (KeyError, ValueError) as e:
        raise HTTPException(400, str(e))


@app.get("/api/officers")
def api_officers_list(token: str):
    guard(token, "officers")
    return {"officers": CORE.list_officers()}


@app.get("/api/officers/{navy_id}")
def api_officer_get(navy_id: str, token: str):
    ident = guard(token, "officers")
    # officers may view their OWN profile; the authority may view any
    try:
        prof = CORE.officers.view(navy_id)
    except KeyError as e:
        raise HTTPException(404, str(e))
    return prof


@app.post("/api/officers/{navy_id}/renew")
def api_officer_renew(navy_id: str, req: OfficerSelectReq):
    guard(req.token, "officers")
    try:
        return CORE.renew_officer(navy_id, ident_user(req.token))
    except (KeyError, ValueError) as e:
        raise HTTPException(400, str(e))


@app.post("/api/officers/{navy_id}/revoke")
def api_officer_revoke(navy_id: str, req: OfficerSelectReq):
    guard(req.token, "officers")
    try:
        return CORE.revoke_officer(navy_id, ident_user(req.token),
                                   req.reason or "authority decision")
    except (KeyError, ValueError) as e:
        raise HTTPException(400, str(e))


# ------------------------------------------------------------------ keys lifecycle (RBAC)
@app.get("/api/keys")
def api_keys(token: str):
    guard(token, "keys")
    return CORE.keys_view()


@app.post("/api/keys/rotate")
def api_keys_rotate(req: RotateReq):
    guard(req.token, "keys")
    try:
        return CORE.rotate_key(req.rid.strip().upper(), req.reason, req.password)
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post("/api/keys/revoke")
def api_keys_revoke(req: RevokeReq):
    guard(req.token, "revoke")
    try:
        return CORE.revoke(req.rid.strip().upper(), req.reason)
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post("/api/keys/archive")
def api_keys_archive(req: dict):
    guard(req.get("token", ""), "keys")
    try:
        return CORE.archive_keys(req.get("rid", "").strip().upper())
    except (KeyError, ValueError) as e:
        raise HTTPException(400, str(e))


# ------------------------------------------------------------------ policy (RBAC)
@app.post("/api/policy")
def api_policy(req: PolicyReq):
    guard(req.token, "policy")
    import time as _t
    pol = {
        "classification": req.classification,
        "allowed_recipients": req.allowed_recipients,
        "valid_from": _t.time(),
        "valid_until": _t.time() + req.valid_days * 86400,
        "max_sessions": req.max_sessions,
        "watermark_required": req.watermark_required,
        "export_allowed": req.export_allowed,
        "print_allowed": req.print_allowed,
    }
    return CORE.set_policy(req.doc_id, pol)


@app.get("/api/policy")
def api_policy_get(doc_id: str, token: str):
    guard(token, "status")
    return CORE.policies.view(doc_id)


@app.get("/api/recipient/dashboard")
def api_recipient_dashboard(rid: str, token: str):
    guard(token, "mine")
    return CORE.recipient_dashboard(rid.strip().upper())


# ------------------------------------------------------------------ ledger ops (RBAC)
@app.post("/api/tamper")
def api_tamper(req: TamperReq):
    guard(req.token, "heal")
    demo_required()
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
    guard(req.token, "heal")
    return SYSTEM.ledger.heal(max(0, min(2, req.node)))


@app.post("/api/copies/purge")
def api_copies_purge(req: dict):
    """Retire released recipient copies older than the TTL (§42). Key files
    (*.json) are never touched; re-decrypt re-issues a fresh session."""
    guard(req.get("token", ""), "copies")
    return SYSTEM.purge_issued_copies()


@app.post("/api/node/kill")
def api_node_kill(req: dict):
    """SIGKILL a ledger node PROCESS (heal perm) — the live-failure demo.
    Embedded ledgers have no processes: 409 with guidance."""
    guard(req.get("token", ""), "heal")
    demo_required()
    net = SYSTEM.ledger
    if not getattr(net, "distributed", None):
        raise HTTPException(409, "embedded ledger has no OS processes — "
                                 "set TRACESEAL_LEDGER=distributed and restart")
    return net.kill_node(max(0, min(2, int(req.get("node", 0)))))


@app.post("/api/node/restart")
def api_node_restart(req: dict):
    """Respawn a killed node process and heal it from quorum (heal perm)."""
    guard(req.get("token", ""), "heal")
    demo_required()
    net = SYSTEM.ledger
    if not getattr(net, "distributed", None):
        raise HTTPException(409, "embedded ledger has no OS processes — "
                                 "set TRACESEAL_LEDGER=distributed and restart")
    return net.restart_node(max(0, min(2, int(req.get("node", 0)))))


@app.post("/api/checkpoint")
def api_checkpoint(token: str = Form(None)):
    # allow both form and json-less calls; AUTHORITIES export via /api/checkpoint/export
    guard(token, "checkpoint") if token else None
    return SYSTEM.ledger.auto_checkpoint()


@app.post("/api/checkpoint/export")
def api_checkpoint_export(req: dict):
    guard(req.get("token", ""), "checkpoint")
    return CORE.checkpoint_export()


@app.post("/api/node/state")
def api_node_state(req: NodeStateReq):
    guard(req.token, "node_state")
    return CORE.node_state(max(0, min(2, req.node)), req.online)


@app.get("/api/ledger/health")
def api_ledger_health(token: str):
    guard(token, "status")
    return CORE.ledger_health()


@app.post("/api/recovery/test")
def api_recovery_test(req: dict):
    guard(req.get("token", ""), "heal")
    demo_required()
    return CORE.recovery_test()


@app.get("/api/rows")
def api_rows(limit: int = 60, token: str = ""):
    if token:
        guard(token, "rows")
    net = SYSTEM.ledger
    return {"rows": net.rows_view(limit), "verify": net.verify_all(),
            "status": net.status()}


# ------------------------------------------------------------------ attack lab (RBAC)
@app.post("/api/attacklab/run")
def api_attacklab_run(req: dict):
    guard(req.get("token", ""), "trace")
    saved = req.get("saved_as")
    src = os.path.join(USERS_DIR, os.path.basename(saved))
    if not os.path.exists(src):
        raise HTTPException(404, "no such recipient copy")
    try:
        release = CORE.lab_release()
    except PermissionError as e:
        raise HTTPException(403, str(e))
    results = CORE.lab.matrix(src, req.get("doc_id"), release)
    out = CORE.lab.export(results)
    return {"results": results, "files": out}


@app.post("/api/batch/trace")
def api_batch_trace(req: BatchReq):
    guard(req.token, "batch_trace")
    try:
        return CORE.batch_trace(req.leak_names, req.doc_id)
    except PermissionError as e:
        raise HTTPException(403, str(e))


@app.get("/api/perf")
def api_perf(token: str = ""):
    if token:
        guard(token, "perf")
    return CORE.perf()


# ------------------------------------------------------------------ viz / audit / replay
@app.post("/api/viz")
def api_viz(req: dict):
    guard(req.get("token", ""), "trace")
    try:
        return CORE.visualize(req["leak_name"], req.get("doc_id"))
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.get("/api/file/viz/{name}")
def api_viz_file(name: str):
    p = os.path.join(SYSTEM.root, "storage", "viz", os.path.basename(name))
    if not os.path.exists(p):
        raise HTTPException(404, "no such image")
    return FileResponse(p, media_type="image/png")


@app.get("/api/audit/tail")
def api_audit_tail(limit: int = 60, token: str = ""):
    if token:
        guard(token, "status")
    return {"events": CORE.audit_tail(limit)}


@app.post("/api/replay/check")
def api_replay_check(req: dict):
    guard(req.get("token", ""), "verify")
    return CORE.check_replay(req.get("payload", ""), req.get("sig", ""))


# ------------------------------------------------------------------ correlation (item 23)
@app.get("/api/correlation")
def api_correlation(token: str):
    guard(token, "case_list")
    return CORE.correlation()


@app.get("/api/reports")
def api_reports(token: str):
    guard(token, "reports_list")
    return {"reports": CORE.cases.reports_list()}


def _own_copy(token: str, name: str) -> str:
    """Resolve a released copy the caller may see. Copies are named
    {RID}_{DOC}_{session}.pdf; an officer reaches only their own. This used
    to skip every check when no token was sent, so /api/status (public, lists
    copy names) plus this route handed decrypted copies to anyone."""
    if not token:
        raise HTTPException(401, "sign in to open a released copy")
    ident = guard(token, "decrypt")
    name = os.path.basename(name)
    if ident["role"] != "ADMIN" and \
            not name.upper().startswith(ident["user"].upper() + "_"):
        raise HTTPException(403, "this copy was released to another officer")
    if not os.path.exists(os.path.join(USERS_DIR, name)):
        raise HTTPException(404, "no such copy (it may have been retired, decrypt again)")
    return name


@app.get("/api/file/users/{name}")
def api_user_file(name: str, token: str = ""):
    # Controlled-copy download = the EXPORT path: the document policy governs
    # it (export_allowed=False → 403). Leak artifacts (/api/file/leaks) are
    # evidence and stay available to investigators.
    p = os.path.join(USERS_DIR, _own_copy(token, name))
    # recipient copies are saved as {RID}_{DOC}_{session}.pdf
    for doc_id, meta in SYSTEM.documents.items():
        if f"_{doc_id}_" in name:
            pol = CORE.policies.get(doc_id)
            if pol and not pol.get("export_allowed", False):
                raise HTTPException(403, f"EXPORT_DENIED_POLICY: {doc_id} "
                                         "disables export (policy)")
    return FileResponse(p, media_type="application/pdf")


@app.get("/api/officer/view/{name}")
def api_officer_view(name: str, token: str = ""):
    """View-only reading of the caller's own released copy (page count).
    Viewing is not export: pages come back as images for the in-app reader;
    the PDF itself stays governed by the export policy above."""
    p = os.path.join(USERS_DIR, _own_copy(token, name))
    import fitz
    with fitz.open(p) as d:
        return {"pages": d.page_count, "name": os.path.basename(p)}


@app.get("/api/officer/view/{name}/{page}.png")
def api_officer_view_page(name: str, page: int, token: str = ""):
    p = os.path.join(USERS_DIR, _own_copy(token, name))
    import fitz
    from fastapi.responses import Response
    with fitz.open(p) as d:
        if not 0 <= page < d.page_count:
            raise HTTPException(404, "no such page")
        # 150 dpi = the tracer's reference grid. The reader shows it 1:1 on
        # screen, so a screen capture keeps the mark and can be traced.
        png = d[page].get_pixmap(dpi=150).tobytes("png")
    return Response(png, media_type="image/png",
                    headers={"Cache-Control": "no-store"})


@app.get("/api/file/leaks/{name}")
def api_leak_file(name: str, token: str = ""):
    # leak artifacts are case evidence (§43): a token with trace or
    # evidence_upload permission is required (UI appends it automatically).
    if token:
        try:
            guard(token, "trace")
        except HTTPException:
            guard(token, "evidence_upload")
    else:
        raise HTTPException(401, "evidence download requires login")
    p = os.path.join(LEAKS_DIR, os.path.basename(name))
    if not os.path.exists(p):
        raise HTTPException(404, "no such file")
    ext = os.path.splitext(p)[1].lower()
    media = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
             ".webp": "image/webp"}.get(ext, "application/pdf")
    return FileResponse(p, media_type=media)


@app.get("/api/file/reports/{name}")
def api_report_file(name: str, token: str = ""):
    if not token:
        raise HTTPException(401, "reports require login")
    guard(token, "report")
    p = os.path.join(SYSTEM.root, "storage", "reports", os.path.basename(name))
    if not os.path.exists(p):
        raise HTTPException(404, "no such report")
    media = "application/pdf" if p.endswith(".pdf") else "application/json"
    return FileResponse(p, media_type=media)


@app.get("/api/users")
def api_users(token: str):
    guard(token, "users")
    return CORE.users_view()


app.mount("/static", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static")), name="static")
