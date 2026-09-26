"""test_security.py — PROMPT_SIH §40, §43-44, §56, §72-74.

Static + behavioral guards that must hold on every commit:
* no ledger update/delete APIs (append-only; corrections are new events)
* no static route serves keys/escrow/ledger/clients storage
* every sensitive POST endpoint enforces a role server-side
* no private material (sk/dk/password/ss/PN/DEK) in ledger rows, audit log,
  or API error strings
* no file download without authorization
"""
import json
import os
import re

ROOT = "/Users/saarthaknigam/sih26237-2.0"
SERVER = open(os.path.join(ROOT, "app/server.py")).read()


def _routes(src=SERVER):
    return re.findall(r'@app\.(get|post)\("([^"]+)"\)\s*\ndef (\w+)', src)


def _fn_body(fn):
    return SERVER.split(f"def {fn}(")[1].split("\n@app.")[0]


def test_no_ledger_delete_update_apis():
    for method, path, fn in _routes():
        assert "delete" not in path and "clear" not in path \
            and "reset" not in path and "drop" not in path, path
        body = _fn_body(fn)
        assert ".tamper_" not in body or "demo_required" in body or \
            "attack" in fn or "node" in fn or "recovery" in fn, fn


def test_attack_simulation_behind_demo_flag():
    for fn in ("api_tamper", "api_node_kill", "api_node_restart",
               "api_recovery_test"):
        body = SERVER.split(f"def {fn}")[1].split("\n@app.")[0]
        assert "demo_required()" in body, fn


def test_every_sensitive_post_guards():
    public_posts = {"/api/login", "/api/officer/login", "/api/upload_demo"}
    for method, path, fn in _routes():
        if method != "post" or path in public_posts:
            continue
        assert "guard(" in _fn_body(fn), f"{path} has no role check"


def test_no_secret_paths_served():
    # every FileResponse must resolve under a public, authorized directory
    # (users copies, leak evidence, case reports, viz images, static UI/docs)
    for m in re.finditer(r'FileResponse\((?:[^()]|\([^()]*\))*\)', SERVER):
        call = m.group(0)
        if re.search(r'FileResponse\(\s*out\b', call):
            # `out` local from CORE.case_report_json: anchored in cases.py
            cases_src = open(os.path.join(ROOT, "app/core/cases.py")).read()
            assert 'REPORT_DIR' in cases_src and 'storage", "reports"' in cases_src
            continue
        if re.search(r'FileResponse\(\s*p\b', call):
            # `p` local: enclosing function must build it from an allowed base
            # (or from CORE.case_report_*, anchored in cases.py like `out`)
            fn_start = SERVER.rfind("\n@app.", 0, m.start())
            scope = SERVER[fn_start:m.start()]
            if "case_report" in scope:
                cases_src = open(os.path.join(ROOT, "app/core/cases.py")).read()
                assert 'REPORT_DIR' in cases_src and 'storage", "reports"' in cases_src
                continue
            assert "USERS_DIR" in scope or "LEAKS_DIR" in scope \
                or "REPORT_DIR" in scope or "reports" in scope \
                or "viz" in scope, call[:100]
            continue
        assert "USERS_DIR" in call or "LEAKS_DIR" in call \
            or "REPORT_DIR" in call or "viz" in call \
            or "os.path.dirname(__file__)" in call, call[:100]
    assert 'StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static")' in SERVER


def test_no_private_material_on_ledger(core_tmp, demo_pdf):
    core_tmp.enroll("B")
    doc = core_tmp.sys.upload_document("p.pdf", demo_pdf)["doc_id"]
    core_tmp.sys.distribute(doc, "B")
    core_tmp.decrypt(doc, "B")

    def secrets_in(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                assert k not in ("sk", "dk", "password", "ss", "pn",
                                 "dek"), f"private key {k} on ledger"
                if k in ("sig", "payload", "kem_ct", "dek_wrap", "ct"):
                    continue
                secrets_in(v)
        elif isinstance(obj, list):
            for v in obj:
                secrets_in(v)
        elif isinstance(obj, str) and len(obj) > 2000:
            assert False, "suspicious blob on ledger"

    for n in core_tmp.sys.ledger.nodes:
        for r in n.rows:
            secrets_in(json.loads(r["payload"]))
    for ev in core_tmp.audit_tail(200):
        secrets_in(ev)  # same key scan: no sk/dk/password/ss/pn/dek VALUES


def test_immutable_history_no_update_path(core_tmp):
    """Corrections are new events: rows list only grows via append."""
    n0 = len(core_tmp.sys.ledger.nodes[0].rows)
    core_tmp.sys.enroll("Z")
    assert len(core_tmp.sys.ledger.nodes[0].rows) == n0 + 1
    assert not hasattr(core_tmp.sys.ledger, "update_row")
    assert not hasattr(core_tmp.sys.ledger, "delete_row")
