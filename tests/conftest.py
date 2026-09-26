"""Shared fixtures: fully isolated temp-root TraceSeal instances.

Every test runs against a fresh temp directory — never the live storage.
Module-level file paths are monkeypatched per-test; TraceSealSystem takes
an explicit root; TraceSealCore's hardcoded constructor is substituted.
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


@pytest.fixture
def iso(tmp_path, monkeypatch):
    """Patch all module-level store paths to tmp, return paths dict."""
    import app.core.audit as audit
    import app.core.rbac as rbac
    monkeypatch.setattr(audit, "PATH", str(tmp_path / "security_audit.jsonl"))
    monkeypatch.setattr(rbac, "USER_FILE", str(tmp_path / "users_auth.json"))
    monkeypatch.setattr(rbac, "_SECRET_FILE", str(tmp_path / ".token_secret"))
    return tmp_path


@pytest.fixture
def sys_tmp(tmp_path):
    from app.core.service import TraceSealSystem
    return TraceSealSystem(root=str(tmp_path))


@pytest.fixture
def core_tmp(tmp_path, iso, monkeypatch):
    from app.core.service import TraceSealSystem as RealSystem
    import app.core.core2 as core2mod
    tmp = str(tmp_path)
    monkeypatch.setattr(core2mod, "TraceSealSystem",
                        lambda root=None, **kw: RealSystem(root=tmp))
    import app.core.policy as policy_mod
    import app.core.keys as keys_mod
    import app.core.cases as cases_mod
    import app.core.escrow as escrow_mod
    import app.core.officers as officers_mod
    monkeypatch.setattr(policy_mod, "POLICY_FILE", str(tmp_path / "policies.json"))
    monkeypatch.setattr(keys_mod, "KEYSTORE", str(tmp_path / "keystore.json"))
    monkeypatch.setattr(cases_mod, "CASES_FILE", str(tmp_path / "cases.json"))
    monkeypatch.setattr(cases_mod, "EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setattr(cases_mod, "REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(escrow_mod, "REQ_FILE", str(tmp_path / "escrow_requests.json"))
    monkeypatch.setattr(officers_mod, "OFFICERS_FILE", str(tmp_path / "officers.json"))
    from app.core.core2 import TraceSealCore
    core = TraceSealCore()
    # KeyRegistry takes its path at construction (before we can repoint it),
    # so reset to a pristine registry bound to the tmp path.
    core.keyreg.path = str(tmp_path / "key_registry.json")
    core.keyreg.reg = {}
    core.keyreg._save()
    return core


@pytest.fixture
def demo_pdf():
    import sys
    sys.path.insert(0, os.path.join(ROOT, "demo"))
    from run_demo import fitz_make_pdf
    return fitz_make_pdf()
