"""test_cases.py — case lifecycle, custody, reports (items 1/2/12/26)."""
import os


def test_full_case_lifecycle(core_tmp, demo_pdf, tmp_path):
    doc = core_tmp.sys.upload_document("p.pdf", demo_pdf)["doc_id"]
    c = core_tmp.case_create("officer17", "suspected forward", doc)
    assert c["state"] == "INVESTIGATING"
    ev = core_tmp.evidence_upload(c["case_id"], "officer17", "suspect.pdf", b"%PDF-fake")
    assert len(ev["sha256"]) == 64 and len(ev["custody"]) == 2
    core_tmp.cases.custody_action(c["case_id"], ev["evidence_id"], "VIEWED", "auditor")
    assert len(core_tmp.cases.get(c["case_id"])["evidence"][0]["custody"]) == 3
    core_tmp.cases.attach_trace(c["case_id"], {"verdict": "UNATTRIBUTED",
                                               "best": {"z": 2.1}}, {})
    assert core_tmp.cases.get(c["case_id"])["state"] == "UNATTRIBUTED"
    core_tmp.case_close(c["case_id"], "officer17")
    assert core_tmp.cases.get(c["case_id"])["state"] == "CLOSED"
    j = core_tmp.case_report_json(c["case_id"])
    assert os.path.exists(j)
    bundle_keys = set(__import__("json").load(open(j)))
    assert {"case_id", "evidence", "trace", "timeline", "chain_summary"} <= bundle_keys


def test_disputed_close(core_tmp):
    c = core_tmp.case_create("officer17", "contested", None)
    core_tmp.case_close(c["case_id"], "officer17", disputed=True)
    got = core_tmp.cases.get(c["case_id"])
    assert got["state"] == "DISPUTED" and got["final_status"] == "DISPUTED"


def test_case_states_enforced(core_tmp):
    import pytest
    c = core_tmp.case_create("officer17", "x", None)
    with pytest.raises(ValueError):
        core_tmp.cases.set_state(c["case_id"], "BOGUS")
