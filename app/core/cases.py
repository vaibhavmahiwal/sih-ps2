"""TraceSeal forensic case management — the evidence layer around the tracer.

Lifecycle: OPEN → INVESTIGATING → ESCROW_PENDING → ESCROW_APPROVED → TRACING
           → ATTRIBUTED | UNATTRIBUTED | DISPUTED → CLOSED

Every case carries: investigator, reason, evidence (chain-of-custody),
trace result, watermark/signature/ledger/merkle evidence, timeline, and a
final report exportable as JSON + human-readable PDF.
"""
import base64
import hashlib
import io
import json
import os
import secrets
import time

import fitz

from . import audit
from .storelock import serialized

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CASES_FILE = os.path.join(ROOT, "storage", "cases.json")
EVIDENCE_DIR = os.path.join(ROOT, "storage", "evidence")
REPORT_DIR = os.path.join(ROOT, "storage", "reports")

STATES = ("OPEN", "INVESTIGATING", "ESCROW_PENDING", "ESCROW_APPROVED",
          "TRACING", "ATTRIBUTED", "UNATTRIBUTED", "DISPUTED", "CLOSED")


@serialized
class CaseManager:
    def __init__(self, ledger, salt: bytes, path: str = None):
        self.ledger = ledger
        self.salt = salt
        self.path = path or CASES_FILE
        self.cases = {}
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.cases = json.load(f)

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.cases, f)
        os.replace(tmp, self.path)

    # ------------------------------------------------------------------ lifecycle
    def create(self, investigator: str, reason: str, doc_id: str = None) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        n = len(self.cases) + 1
        case_id = f"CASE-2026-{n:04d}"
        rec = {
            "case_id": case_id,
            "investigator": investigator,
            "reason": reason,
            "doc_id": doc_id,
            "state": "OPEN",
            "created": time.time(),
            "timeline": [{"ts": time.time(), "event": "CASE_CREATED",
                          "detail": f"opened by {investigator}"}],
            "evidence": [],          # chain-of-custody records
            "trace": None,
            "proof": None,
            "escrow_request": None,
            "final_status": None,
            "closed": None,
        }
        self.cases[case_id] = rec
        self._save()
        self.ledger.append("case_event", {"case_id": case_id, "state": "OPEN",
                                          "investigator": investigator})
        audit.record("CASE_CREATED", investigator, case_id=case_id, reason=reason[:120])
        return rec

    def set_state(self, case_id: str, state: str, detail: str = "") -> dict:
        self._load()  # cross-process freshness: file is source of truth
        if state not in STATES:
            raise ValueError(f"state must be one of {STATES}")
        rec = self.cases[case_id]
        rec["state"] = state
        rec["timeline"].append({"ts": time.time(), "event": state, "detail": detail})
        self._save()
        self.ledger.append("case_event", {"case_id": case_id, "state": state,
                                          "detail": detail[:120]})
        audit.record("CASE_STATE", rec["investigator"], case_id=case_id,
                     state=state, detail=detail[:120])
        return rec

    def get(self, case_id: str) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        return self.cases.get(case_id)

    def list(self) -> list:
        self._load()  # cross-process freshness: file is source of truth
        return sorted(self.cases.values(),
                      key=lambda c: -c["created"])

    # ------------------------------------------------------------------ evidence (chain of custody)
    def add_evidence(self, case_id: str, uploader: str, filename: str,
                     data: bytes, kind: str = "leak") -> dict:
        """Register evidence: hash it, store it, open its custody trail."""
        self._load()  # cross-process freshness: file is source of truth
        os.makedirs(EVIDENCE_DIR, exist_ok=True)
        ev_id = "EV-" + secrets.token_hex(3).upper()
        sha = hashlib.sha256(data).hexdigest()
        ext = os.path.splitext(filename)[1] or ".bin"
        store = os.path.join(EVIDENCE_DIR, f"{ev_id}{ext}")
        with open(store, "wb") as f:
            f.write(data)
        rec = {
            "evidence_id": ev_id, "kind": kind,
            "original_filename": filename, "sha256": sha,
            "size": len(data), "uploaded": time.time(), "uploader": uploader,
            "case_id": case_id, "storage": os.path.basename(store),
            "custody": [{"ts": time.time(), "action": "UPLOADED", "by": uploader},
                        {"ts": time.time(), "action": "HASHED",
                         "by": "system", "detail": sha[:16] + "…"}],
        }
        self.cases[case_id]["evidence"].append(rec)
        self._touch(case_id, "EVIDENCE_UPLOADED", f"{ev_id} ({filename})")
        self._save()
        audit.record("EVIDENCE_UPLOADED", uploader, case_id=case_id,
                     evidence_id=ev_id, sha256=sha[:16] + "…")
        return rec

    def custody_action(self, case_id: str, evidence_id: str, action: str,
                       by: str, detail: str = "") -> None:
        self._load()  # cross-process freshness: file is source of truth
        for ev in self.cases[case_id]["evidence"]:
            if ev["evidence_id"] == evidence_id:
                ev["custody"].append({"ts": time.time(), "action": action,
                                      "by": by, "detail": detail})
        self._save()
        audit.record("EVIDENCE_ACCESSED", by, case_id=case_id,
                     evidence_id=evidence_id, action=action)

    # ------------------------------------------------------------------ results
    def attach_trace(self, case_id: str, trace: dict, proof: dict,
                     identity: dict = None) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        rec = self.cases[case_id]
        rec["trace"] = trace
        rec["proof"] = proof
        if identity:
            rec["identity"] = identity
        verdict = trace.get("verdict", "UNATTRIBUTED")
        rec["final_status"] = verdict
        state = "ATTRIBUTED" if verdict == "ATTRIBUTED" else "UNATTRIBUTED"
        self._save()
        self.set_state(case_id, state,
                       f"TRACE_COMPLETED {verdict} "
                       f"z={trace.get('best', {}).get('z', '—')}σ")
        return self.cases[case_id]

    def close(self, case_id: str, by: str, disputed: bool = False) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        rec = self.cases[case_id]
        rec["closed"] = time.time()
        self._save()
        self.set_state(case_id, "DISPUTED" if disputed else "CLOSED",
                       f"closed by {by}")
        if disputed:
            self.cases[case_id]["final_status"] = "DISPUTED"
            self._save()
        return self.cases[case_id]

    def _touch(self, case_id: str, event: str, detail: str) -> None:
        self.cases[case_id]["timeline"].append(
            {"ts": time.time(), "event": event, "detail": detail})

    # ------------------------------------------------------------------ evidence bundle
    def evidence_bundle(self, case_id: str) -> dict:
        """The complete machine-verifiable evidence package for one case."""
        self._load()  # cross-process freshness: file is source of truth
        c = self.cases[case_id]
        t = c.get("trace") or {}
        best = t.get("best") or {}
        bundle = {
            "case_id": case_id,
            "investigator": c["investigator"],
            "reason": c["reason"],
            "created": c["created"],
            "state": c["state"],
            "final_status": c.get("final_status"),
            "document": None,
            "identity": c.get("identity"),  # navy_id/name/rank/key_id (§38)
            "verdict": t.get("verdict"),
            "attributed_session": best.get("session"),
            "authoritative_time": (c.get("proof") or {}).get("station"),
            "conclusion": self._conclusion(c),
            "evidence": [{
                "evidence_id": e["evidence_id"],
                "original_filename": e["original_filename"],
                "sha256": e["sha256"],
                "size": e["size"],
                "uploader": e["uploader"],
                "uploaded": e["uploaded"],
                "custody": e["custody"],
            } for e in c["evidence"]],
            "trace": c.get("trace"),
            "proof": c.get("proof"),
            "timeline": c["timeline"],
            "chain_summary": self.ledger.primary.verify(),
        }
        return bundle

    @staticmethod
    def _conclusion(c: dict) -> str:
        """§67 language: association, never physical proof."""
        t = c.get("trace") or {}
        best = t.get("best") or {}
        if t.get("verdict") == "ATTRIBUTED":
            ident = c.get("identity") or {}
            who = ident.get("name") or best.get("recipient", "—")
            return ("Cryptographically verified association between the leaked "
                    f"watermark and the authenticated decryption event of {who} "
                    f"(session {best.get('session', '—')}, z={best.get('z', '—')}σ).")
        return ("No attribution: evidence insufficient for a verified "
                "association (UNATTRIBUTED — never a forced accusation).")

    # ------------------------------------------------------------------ reports
    def export_json(self, case_id: str) -> str:
        os.makedirs(REPORT_DIR, exist_ok=True)
        out = os.path.join(REPORT_DIR, f"case_{case_id.replace('-', '_').lower()}.json")
        bundle = self.evidence_bundle(case_id)
        with open(out, "w") as f:
            json.dump(bundle, f, indent=2)
        self._touch(case_id, "REPORT_EXPORTED", os.path.basename(out))
        self._save()
        audit.record("REPORT_EXPORTED", self.cases[case_id]["investigator"],
                     case_id=case_id, file=os.path.basename(out))
        return out

    def export_pdf(self, case_id: str) -> str:
        """Human-readable forensic report PDF (self-contained, PyMuPDF only)."""
        os.makedirs(REPORT_DIR, exist_ok=True)
        c = self.cases[case_id]
        b = self.evidence_bundle(case_id)
        t = c.get("trace") or {}
        p = c.get("proof") or {}

        W, H, M = 595, 842, 54
        doc = fitz.open()
        page = doc.new_page(width=W, height=H)
        y = M

        def head(txt, size, color=(0.05, 0.13, 0.29)):
            nonlocal y, page
            page.insert_text((M, y), txt, fontsize=size, color=color,
                             fontname="hebo" if "hebo" in fitz.Base14_fontdict else "Helvetica-Bold")
            y += size + 6

        def line(txt, size=9, color=(0, 0, 0), bold=False):
            nonlocal y, page
            if y > H - 60:
                page.insert_text((W / 2 - 12, H - 24), "…continued", fontsize=7, color=(0.5, 0.5, 0.5))
                page = doc.new_page(width=W, height=H)
                y = M
            fname = "hebo" if bold and "hebo" in fitz.Base14_fontdict else "Helvetica"
            page.insert_text((M, y), txt[:110], fontsize=size, color=color, fontname=fname)
            y += size + 4

        head("TRACESEAL FORENSIC REPORT", 16)
        line(f"Case {case_id}", 12, bold=True)
        line(f"Generated {time.strftime('%d %b %Y %H:%M:%S')}", 8.5, color=(0.45, 0.45, 0.5))
        y += 6
        line(f"Investigator: {c['investigator']}", 10)
        line(f"Reason / incident: {c['reason']}", 10)
        line(f"State: {c['state']}    Final status: {c.get('final_status')}", 10, bold=True)
        line(f"Document: {c.get('doc_id') or '—'}", 10)
        ident = c.get("identity") or {}
        if ident:
            line(f"Recipient: {ident.get('name','—')}    Navy ID: {ident.get('navy_id','—')}", 10, bold=True)
            line(f"Rank: {ident.get('rank','—')}    Key: {ident.get('key_id','—')}", 9.5)
        st = (c.get("proof") or {}).get("station") or {}
        if st:
            line(f"Decryption event: ledger seq {st.get('seq')}    "
                 f"Authoritative time: {time.strftime('%d %b %Y %H:%M:%S', time.localtime(st.get('appended_at', 0)))}", 9.5)
        y += 6
        head("1. EVIDENCE — CHAIN OF CUSTODY", 11)
        for e in c["evidence"]:
            line(f"{e['evidence_id']}  {e['original_filename']}  ({e['size']} bytes)", 9.5, bold=True)
            line(f"SHA-256: {e['sha256']}", 8, color=(0.35, 0.35, 0.4))
            for cu in e["custody"]:
                line(f"   {time.strftime('%H:%M:%S', time.localtime(cu['ts']))} — {cu['action']}"
                     f"{' — ' + cu.get('detail','') if cu.get('detail') else ''}", 8.5)
        y += 4
        head("2. WATERMARK EVIDENCE", 11)
        best = t.get("best") or {}
        line(f"Watermark detected: {'YES' if best else 'NO'}", 10)
        line(f"Best match: {best.get('recipient','—')}    session {best.get('session','—')}", 10, bold=True)
        line(f"Z-score: {best.get('z','—')}    Threshold: {t.get('threshold','6.0')}", 10)
        line(f"Second-best: {t.get('runner_up_z','—')}    Null max: {t.get('null_max_abs_z','—')}", 10)
        line(f"Pages analyzed: {t.get('pages','—')}    Shifts searched: {t.get('shifts_searched','—')}", 9.5)
        y += 4
        head("3. CRYPTOGRAPHIC EVIDENCE", 11)
        for k, v in p.items():
            line(f"{k}: {str(v)[:100]}", 9)
        y += 4
        head("4. LEDGER EVIDENCE", 11)
        line(f"Chain: {b['chain_summary'].get('why','—')}", 9)
        y += 4
        head("5. TIMELINE", 11)
        for tl in c["timeline"]:
            line(f"{time.strftime('%H:%M:%S', time.localtime(tl['ts']))} — {tl['event']}"
                 f"{' — ' + tl['detail'] if tl.get('detail') else ''}", 8.5)
        y += 8
        line(f"FINAL STATUS: {c.get('final_status') or c['state']}", 12, bold=True,
             color=(0.05, 0.45, 0.2) if c.get("final_status") == "ATTRIBUTED" else (0.55, 0.4, 0.05))
        line(f"Conclusion: {b.get('conclusion', '')}", 9)

        out = os.path.join(REPORT_DIR, f"TraceSeal_Forensic_Report_{case_id}.pdf")
        doc.subset_fonts()
        doc.save(out, garbage=4, deflate=True)
        self._touch(case_id, "REPORT_EXPORTED", os.path.basename(out))
        self._save()
        audit.record("REPORT_EXPORTED", c["investigator"], case_id=case_id,
                     file=os.path.basename(out))
        return out

    def reports_list(self) -> list:
        if not os.path.exists(REPORT_DIR):
            return []
        return sorted(os.listdir(REPORT_DIR))
