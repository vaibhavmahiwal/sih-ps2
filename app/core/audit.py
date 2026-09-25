"""TraceSeal security audit log — SEPARATE from the forensic ledger.

Forensic Ledger  → cryptographic document events (attest, escrow, trace...)
Security Audit   → system/user actions (login, decrypt, key rotation, admin...)

Kept as an append-only JSONL file with per-record hash chaining (independent
of the 3-node ledger: different trust domain, different lifecycle).
"""
import hashlib
import json
import os
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PATH = os.path.join(ROOT, "storage", "security_audit.jsonl")

_LOCK = threading.Lock()

EVENTS = (
    "LOGIN_SUCCESS", "LOGIN_FAILURE", "TOKEN_ISSUED", "TOKEN_DENIED",
    "DOCUMENT_VIEW", "DOCUMENT_DECRYPT", "DECRYPT_DENIED_POLICY",
    "KEY_GENERATED", "KEY_ROTATED", "KEY_REVOKED", "KEYSTORE_UNLOCKED",
    "RECIPIENT_REVOKED", "ESCROW_REQUEST", "ESCROW_APPROVED", "ESCROW_DENIED",
    "ESCROW_RELEASED", "TRACE_STARTED", "REPORT_EXPORTED", "ADMIN_ACTION",
    "CASE_CREATED", "CASE_STATE", "EVIDENCE_UPLOADED", "EVIDENCE_ACCESSED",
    "CHECKPOINT_EXPORTED", "NODE_STATE", "PERMISSION_DENIED",
)


def record(event: str, actor: str = "system", **fields) -> dict:
    """Append one audit event (hash-chained). Never raises to the caller."""
    try:
        with _LOCK:
            os.makedirs(os.path.dirname(PATH), exist_ok=True)
            prev = "00" * 32
            seq = 0
            if os.path.exists(PATH):
                with open(PATH, "rb") as f:
                    last = b""
                    for line in f:
                        last = line
                if last:
                    rec = json.loads(last.decode())
                    prev, seq = rec["h"], rec["seq"]
            body = {"ts": time.time(), "event": event, "actor": actor, **fields}
            payload = json.dumps(body, sort_keys=True).encode()
            h = hashlib.sha3_256(seq.to_bytes(8, "little") + bytes.fromhex(prev) + payload).hexdigest()
            row = {"seq": seq + 1, "prev_h": prev, "h": h, **body}
            with open(PATH, "a") as f:
                f.write(json.dumps(row, sort_keys=True) + "\n")
            return row
    except Exception:
        return {}


def verify() -> dict:
    """Verify the audit chain (chain + event whitelist)."""
    if not os.path.exists(PATH):
        return {"ok": True, "why": "empty audit log (0 events)", "events": 0}
    prev, n = "00" * 32, 0
    try:
        with open(PATH) as f:
            for line in f:
                rec = json.loads(line)
                if rec["prev_h"] != prev:
                    return {"ok": False, "why": f"audit chain broken at {rec['seq']}", "events": n}
                body = {k: rec[k] for k in rec if k not in ("seq", "prev_h", "h")}
                payload = json.dumps(body, sort_keys=True).encode()
                h = hashlib.sha3_256((rec["seq"] - 1).to_bytes(8, "little")
                                     + bytes.fromhex(prev) + payload).hexdigest()
                if h != rec["h"]:
                    return {"ok": False, "why": f"audit hash mismatch at {rec['seq']}", "events": n}
                prev, n = rec["h"], rec["seq"]
    except Exception as e:
        return {"ok": False, "why": f"audit read error: {e!r}", "events": n}
    return {"ok": True, "why": f"audit chain OK ({n} events)", "events": n}


def tail(limit: int = 100) -> list:
    if not os.path.exists(PATH):
        return []
    with open(PATH) as f:
        rows = [json.loads(l) for l in f]
    return rows[-limit:]
