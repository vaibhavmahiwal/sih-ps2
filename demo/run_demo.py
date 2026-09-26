"""TraceSeal end-to-end acceptance test — runs the §13 demo flow headless.

1. enroll A/B/C (real ML-DSA-65 + ML-KEM-768 keypairs)
2. publish one classified PDF (AES-256-GCM) + distribute (ML-KEM-768 wraps, ss escrowed 2-of-3)
3. B decrypts twice -> two visually identical, cryptographically distinct copies
   (RENDER GATE: released only after ledger ACK)
4. leak B's JPEG-30 copy -> tracer: ATTRIBUTED + proof chain (sig VALID, chain OK)
5. leak a screenshot proxy -> UNATTRIBUTED (never falsely accuse)
6. evil admin tamper lab: delete / edit / reorder / truncate / forged checkpoint -> all caught
"""
import io
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
import PIL.Image as PILImage

from app.core.crypto import dev_password
from app.core.service import TraceSealSystem

PASS, FAIL = [], []


def step(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(f"  [{'OK' if ok else 'XX'}] {name}" + (f" — {detail}" if detail else ""))


def main():
    sys_root = TraceSealSystem()

    print("\n== 1. Enroll recipients (real PQC keypairs) ==")
    for rid in ("A", "B", "C"):
        r = sys_root.enroll(rid)
        step(f"enroll {rid}", "enrolled" in r["status"])

    print("\n== 2. Publish classified document + distribute ==")
    pdf = fitz_make_pdf()
    pub = sys_root.upload_document("classified_mission_brief.pdf", pdf)
    doc_id = pub["doc_id"]
    print(f"  doc_id={doc_id} doc_hash={pub['doc_hash']}")
    for rid in ("A", "B", "C"):
        r = sys_root.distribute(doc_id, rid)
        step(f"distribute → {rid}", "wrapped" in r["dek"] or "wrapped" in str(r))
    step("escrow sealed 2-of-3, one share per custodian", all(
        sys_root.authority.escrow[r]["policy"] == "2-of-3" and
        '"data"' not in sys_root.authority.escrow[r]["sealed"] for r in "ABC"))

    print("\n== 3. B decrypts TWICE (render gate + per-session watermarks) ==")
    outs = []
    for i in range(2):
        r = sys_root.decrypt_and_mark(doc_id, "B")
        outs.append(r)
        print(f"  session {i+1}: {r['session_id'][:8]}… gate={r['render_gate']}")
    step("render gate ACKed", all("RELEASED" in o["render_gate"] for o in outs))
    step("two distinct sessions", outs[0]["session_id"] != outs[1]["session_id"])
    step("PSNR reported", outs[0]["watermark"]["psnr_db"] > 30,
         f"{outs[0]['watermark']['psnr_db']} dB, {outs[0]['watermark']['cells']} cells, "
         f"{outs[0]['watermark']['mode']} mode")

    leak_path = os.path.join(sys_root.users_dir, outs[0]["saved_as"])
    with open(leak_path, "rb") as f:
        marked_pdf = f.read()

    print("\n== 4a. Escrow: two custodians approve with their own passwords ==")
    try:
        sys_root.trace_leak(marked_pdf, case_id="NO-RELEASE")
        step("trace refused without a release", False)
    except PermissionError:
        step("trace refused without a release", True)
    deposits = {}
    for aid, user in (("AUT1", "authority"), ("AUT2", "authority_head")):
        _, dk = sys_root.authority.unseal_custodian(aid, dev_password(user))
        deposits[aid] = sys_root.authority.open_shares(aid, dk)
    release = sys_root.authority.combine(deposits, "ESC-DEMO", "CASE-DEMO")
    step("2-of-3 custodian release", len(release) > 0, release.describe())

    print("\n== 4. Leak B's copy (JPEG-30 attack) → trace ==")
    leak30 = sys_root.simulate_leak(leak_path, "jpeg30")
    with open(leak30, "rb") as f:
        t = sys_root.trace_leak(f.read(), case_id="CASE-DEMO1", release=release)
    print(f"  verdict={t['verdict']} best={t.get('best')} threshold={t['threshold']}")
    step("ATTRIBUTED to B", t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "B",
         f"z={t['best']['z'] if t.get('best') else '—'}σ vs T=6σ")
    step("proof chain: attestation VALID", t["proof_chain"].get("attestation_signature") == "VALID")
    step("proof chain: ledger INTACT", "OK" in str(t["proof_chain"].get("chain", "")))
    step("escrow audit rows on ledger", any(
        r["type"] == "escrow_audit" for r in sys_root.ledger.nodes[0].rows))

    print("\n== 5. Leak a screenshot proxy → UNATTRIBUTED (no false accusation) ==")
    leak_sc = sys_root.simulate_leak(leak_path, "screenshot")
    with open(leak_sc, "rb") as f:
        t2 = sys_root.trace_leak(f.read(), case_id="CASE-DEMO2", release=release)
    step("UNATTRIBUTED", t2["verdict"] == "UNATTRIBUTED",
         f"best z={t2['best']['z'] if t2.get('best') else '—'}σ < T=6σ")

    print("\n== 5b. Crop attacks (screenshot → cropped 30% / 50%) → crop recovery ==")
    for c in ("crop30", "crop50"):
        leak_c = sys_root.simulate_leak(leak_path, c)
        with open(leak_c, "rb") as f:
            tc = sys_root.trace_leak(f.read(), case_id=f"CASE-{c.upper()}", release=release)
        step(f"{c} → ATTRIBUTED (crop recovery)",
             tc["verdict"] == "ATTRIBUTED" and tc["best"]["recipient"] == "B",
             f"z={tc['best']['z'] if tc.get('best') else '—'}σ")

    print("\n== 6. Evil admin tamper lab (3-node replicated ledger) ==")
    net = sys_root.ledger
    n0 = len(net.nodes[0].rows)
    for kind, fn in (
        ("delete row", lambda: net.attack_delete_row(0, n0 // 2)),
        ("edit payload", lambda: net.attack_edit_row(0, n0 // 2)),
        ("reorder rows", lambda: net.attack_reorder(0, 5)),
        ("truncate tail", lambda: net.attack_truncate_tail(0)),
    ):
        r = fn()
        step(f"{kind} → caught", r["ok"], r["why"])
        h = net.heal(0)
        step(f"{kind} → quorum heals node0", h["ok"], h["why"])
    r = net.attack_forged_checkpoint()
    step("forged checkpoint (1 stolen key) → REJECTED", r["ok"], r["why"])

    cp = net.checkpoint()
    ok = net.verify_checkpoint(cp)
    step("2-of-3 checkpoint verifies", ok >= 2, f"{ok} of 2 sigs valid")

    print("\n== 7. Final ledger status ==")
    st = sys_root.status()
    print(json.dumps(st, indent=2))
    step("all 3 nodes verify OK (chain + checkpoints)",
         all(v["ok"] is True for k, v in st["verify"].items() if k.startswith("node")))

    print(f"\n{'='*60}\nPASS {len(PASS)}  FAIL {len(FAIL)}")
    if FAIL:
        print("FAILED:", FAIL)
        return 1
    print("ALL GREEN — TraceSeal end-to-end works.")
    return 0


def fitz_make_pdf():
    """A realistic classified-looking 2-page PDF."""
    import fitz
    doc = fitz.open()
    for pno in range(2):
        page = doc.new_page(width=595, height=842)
        page.insert_font(fontname="helv", fontfile=None) if False else None
        page.insert_text((60, 70), "CLASSIFIED — MISSION BRIEF", fontsize=16,
                         fontname="hebo" if "hebo" in fitz.Base14_fontdict else "Helvetica-Bold",
                         color=(0.6, 0.05, 0.05))
        page.draw_line(fitz.Point(60, 80), fitz.Point(535, 80), color=(0.6, 0.05, 0.05), width=1.2)
        body = [
            "Operation TRACELINE — Situation Report", "",
            "1. ENEMY SITUATION", "   hostile activity observed along the northern corridor.",
            "   two unspec'd surface contacts, course 190, speed 14 kn.", "",
            "2. FRIENDLY SITUATION", "   task group disposed per annex C; readiness C-2.",
            "   air asset on station 0400Z, tanker reserved.", "",
            "3. INTELLIGENCE SUMMARY", "   SIGINT indicates rehearsed mining drill (confidence: moderate).",
            "   no change to est. minefield density since 24 SEP.", "",
            "4. COMMANDER'S INTENT", "   deter aggression, protect sea lanes, be ready to strike 06 Okt.",
            "", "5. DISTRIBUTION", "   eye only. recipients A, B, C under TraceSeal attribution.",
            "   every copy carries a unique invisible forensic watermark.",
            "   unauthorized disclosure will be attributed and audited.",
        ]
        y = 110
        for ln in body:
            page.insert_text((60, y), ln, fontsize=9.5, fontname="Helvetica")
            y += 15
        page.insert_text((60, 800), f"PAGE {pno+1} OF 2 — SIH26237 DEMO ASSET",
                         fontsize=7.5, fontname="Courier", color=(0.4, 0.4, 0.4))
    return doc.tobytes()


if __name__ == "__main__":
    sys.exit(main())
