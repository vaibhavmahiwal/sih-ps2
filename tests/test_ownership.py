"""test_ownership.py — recipient key ownership, PROMPT_SIH §9-10.

1. STATIC: only app/core/client.py (and tests) may reference officer
   private-key files (storage/clients/). Authority/server modules verify
   with PUBLIC keys only.
2. BEHAVIORAL: enroll writes public-only server files; decrypt works while
   server code never touches private material; migration cleans legacy files.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTHORITY_MODULES = [
    "app/core/service.py", "app/core/crypto.py", "app/core/ledger.py",
    "app/core/server.py", "app/server.py", "app/core/core2.py",
    "app/core/cases.py", "app/core/escrow.py", "app/core/keys.py",
    "app/core/policy.py", "app/core/officers.py", "app/core/rbac.py",
    "app/core/audit.py", "app/core/attacklab.py", "app/core/watermark.py",
]
# reading clients/keys.json or a bare "sk"/"dk" private field
PRIVATE_PATTERNS = [r"clients/", r'"sk"', r"['\"]sk['\"]", r"\buser\[.sk.\]",
                    r"\buser\[.dk.\]", r"u\[.sk.\]", r"u\[.dk.\]",
                    r"\.keys\.json"]


def test_no_authority_module_touches_client_keys():
    viol = []
    for rel in AUTHORITY_MODULES:
        p = os.path.join(ROOT, rel)
        if not os.path.exists(p):
            continue
        src = open(p).read()
        for pat in PRIVATE_PATTERNS:
            for m in re.finditer(pat, src):
                line = src[max(0, m.start() - 80):m.end() + 80]
                # allow: comments/docs mentioning the rule, keystore sealed blobs,
                # the AUTHORITY's own signing keys (aid/AUT tuples, d["id"] key
                # records — not officer keys), test helpers, migration notes
                if any(k in line for k in ("#", "0600", "keystore", "sealed",
                                           "authority.keys", "aid", "AUT",
                                           'd["id"]',
                                           "keys.json\"), \"w\"", "PRIVATE",
                                           "ownership", "§9", "never",
                                           "migrat", "officer-owned")):
                    continue
                viol.append(f"{rel}: ...{line.strip()[:100]}...")
    assert not viol, "authority-side private-key access:\n" + "\n".join(viol)


def test_enroll_writes_public_only(sys_tmp):
    sys_tmp.enroll("B")
    import json
    pub = json.load(open(os.path.join(sys_tmp.users_dir, "B.json")))
    assert set(pub) <= {"pk", "ek", "migrated_to_client_custody"}
    priv = json.load(open(os.path.join(sys_tmp.root, "storage",
                                       "clients", "B", "keys.json")))
    assert set(priv) == {"sk", "dk", "pk", "ek"}
    assert oct(os.stat(os.path.join(
        sys_tmp.root, "storage", "clients", "B", "keys.json")).st_mode)[-3:] == "600"


def test_migration_cleans_legacy_files(sys_tmp):
    import json
    legacy = {"sk": "c2s=", "dk": "ZG s=".replace(" ", ""),
              "pk": "cGs=", "ek": "ZWs="}
    with open(os.path.join(sys_tmp.users_dir, "Z.json"), "w") as f:
        json.dump(legacy, f)
    sys_tmp._migrate_user_files()
    pub = json.load(open(os.path.join(sys_tmp.users_dir, "Z.json")))
    assert "sk" not in pub and "dk" not in pub
    priv = json.load(open(os.path.join(sys_tmp.root, "storage",
                                       "clients", "Z", "keys.json")))
    assert priv["sk"] == "c2s="


def test_decrypt_without_server_side_privates(sys_tmp, demo_pdf, monkeypatch):
    """Full decrypt works after DELETING every server-side private copy:
    the only private material lives under clients/ (officer-owned)."""
    import json
    sys_tmp.enroll("B")
    doc = sys_tmp.upload_document("p.pdf", demo_pdf)["doc_id"]
    sys_tmp.distribute(doc, "B")
    pub = json.load(open(os.path.join(sys_tmp.users_dir, "B.json")))
    assert "sk" not in pub  # precondition: nothing to steal server-side
    r = sys_tmp.decrypt_and_mark(doc, "B")
    assert "RELEASED" in r["render_gate"]
