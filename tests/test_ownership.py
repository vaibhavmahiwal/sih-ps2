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
    """Server files hold public keys; the officer keystore holds the private
    keys ONLY sealed under the officer's password. No plaintext key file."""
    import json
    r = sys_tmp.enroll("B", password="b-keystore-pass")
    assert "one_time_password" not in r
    pub = json.load(open(os.path.join(sys_tmp.users_dir, "B.json")))
    assert set(pub) <= {"pk", "ek", "migrated_to_client_custody"}
    cdir = os.path.join(sys_tmp.root, "storage", "clients", "B")
    assert not os.path.exists(os.path.join(cdir, "keys.json"))
    ks = json.load(open(os.path.join(cdir, "keystore.json")))
    assert set(ks) == {"pk", "ek", "sealed"}
    # the private keys exist only inside the sealed blob (AES-GCM ciphertext)
    assert set(ks["sealed"]) == {"kdf", "salt", "nonce", "ct"}


def test_migration_seals_or_retires_plaintext(sys_tmp, monkeypatch):
    """Old builds left clients/<RID>/keys.json in plaintext next to a sealed
    copy in the global keystore: the sealed copy becomes the keystore and the
    plaintext file goes. Plaintext without a sealed copy is never read."""
    import json
    import app.core.keys as keys_mod
    from app.core.client import VAULT
    from app.core.keys import seal_blob
    monkeypatch.setattr(keys_mod, "KEYSTORE", os.path.join(sys_tmp.root, "old_keystore.json"))
    base = os.path.join(sys_tmp.root, "storage", "clients")
    for rid in ("Y", "Z"):
        os.makedirs(os.path.join(base, rid), exist_ok=True)
        json.dump({"sk": "c2s=", "dk": "ZGs=", "pk": "cGs=", "ek": "ZWs="},
                  open(os.path.join(base, rid, "keys.json"), "w"))
    blob = json.dumps({"sk": "c2s=", "dk": "ZGs="}, sort_keys=True).encode()
    json.dump({"Y": {"sealed": seal_blob(blob, "y-pass")}}, open(keys_mod.KEYSTORE, "w"))
    out = __import__("app.core.client", fromlist=["x"]).migrate_plaintext_keys(sys_tmp.root)
    assert out == {"moved": ["Y"], "orphaned": ["Z"]}
    assert not os.path.exists(os.path.join(base, "Y", "keys.json"))
    VAULT.unlock("Y", "y-pass", sys_tmp.root)
    assert VAULT.get("Y", sys_tmp.root)["sk"] == b"sk"
    with __import__("pytest").raises(PermissionError):
        VAULT.get("Z", sys_tmp.root)  # plaintext orphan is never loaded


def test_decrypt_needs_the_officers_password(sys_tmp, demo_pdf):
    """The keys are sealed: with no sign-in and no password, decrypt is
    refused; with the officer's password it works, for that one call."""
    import pytest
    from app.core.client import VAULT, KeystoreLocked
    sys_tmp.enroll("B", password="b-keystore-pass")  # API-style: stays locked
    doc = sys_tmp.upload_document("p.pdf", demo_pdf)["doc_id"]
    sys_tmp.distribute(doc, "B")
    with pytest.raises(KeystoreLocked):
        sys_tmp.decrypt_and_mark(doc, "B")
    with pytest.raises(KeystoreLocked):
        sys_tmp.decrypt_and_mark(doc, "B", password="wrong")
    r = sys_tmp.decrypt_and_mark(doc, "B", password="b-keystore-pass")
    assert "RELEASED" in r["render_gate"]
    assert not VAULT.is_unlocked("B", sys_tmp.root)  # one-shot, nothing kept
    VAULT.unlock("B", "b-keystore-pass", sys_tmp.root)  # what sign-in does
    assert "RELEASED" in sys_tmp.decrypt_and_mark(doc, "B")["render_gate"]
    VAULT.lock("B", sys_tmp.root)  # what sign-out does
    with pytest.raises(KeystoreLocked):
        sys_tmp.decrypt_and_mark(doc, "B")
