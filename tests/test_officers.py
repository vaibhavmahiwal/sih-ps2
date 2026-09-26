"""test_officers.py — Navy identity lifecycle, PROMPT_SIH §7-8, §11-13, §60-61."""
import time

import pytest

from app.core.crypto import Authority
from app.core.ledger import LedgerNetwork
from app.core.officers import DEFAULT_LIFETIME_DAYS, OfficerStore


def _payload(row):
    import json
    return json.loads(row["payload"])


@pytest.fixture
def store(tmp_path):
    net = LedgerNetwork(Authority(), str(tmp_path / "ledger"))
    return OfficerStore(ledger=net, path=str(tmp_path / "officers.json"))


def test_create_defaults_365_days(store):
    r = store.create("N-001", "Aarav Sharma", "Lieutenant")
    assert r["navy_id"] == "N-001" and r["role"] == "OFFICER"
    assert r["computed_status"] == "ACTIVE"
    assert 364 * 86400 < r["expires_at"] - r["created_at"] <= 365 * 86400
    assert DEFAULT_LIFETIME_DAYS == 365
    assert "sk" not in r and "dk" not in r and "private" not in str(r).lower()


def test_duplicate_rejected(store):
    store.create("N-001", "A", "Lt")
    with pytest.raises(ValueError):
        store.create("n-001", "A again", "Lt")  # case-insensitive ids


def test_renew_extends_without_rewriting_history(store):
    r = store.create("N-001", "A", "Lt", lifetime_days=1)
    old_exp = r["expires_at"]
    time.sleep(0.01)
    r2 = store.renew("N-001", "AUTH-1")
    assert r2["expires_at"] > old_exp
    types = [row["type"] for row in store.ledger.nodes[0].rows]
    assert "OFFICER_CREATED" in types and "OFFICER_RENEWED" in types
    renew_row = next(_payload(r) for r in store.ledger.nodes[0].rows
                     if r["type"] == "OFFICER_RENEWED")
    assert renew_row["previous_expiry"] == old_exp


def test_revoke_blocks_future_but_keeps_history(store):
    store.create("N-001", "A", "Lt")
    assert store.may_act("N-001")["ok"]
    store.revoke("N-001", "AUTH-1", "compromise suspected")
    d = store.may_act("N-001")
    assert not d["ok"] and d["code"] == "REVOKED"
    assert store.view("N-001")["name"] == "A"  # record (history) intact
    types = [r["type"] for r in store.ledger.nodes[0].rows]
    assert "OFFICER_REVOKED" in types


def test_expiry_is_time_derived(store):
    store.create("N-001", "A", "Lt", lifetime_days=-1)  # already past
    assert store.status_of("N-001") == "EXPIRED"
    d = store.may_act("N-001")
    assert not d["ok"] and d["code"] == "EXPIRED"


def test_unknown_officer(store):
    with pytest.raises(KeyError):
        store.view("N-999")
    assert store.may_act("N-999")["code"] == "UNKNOWN_OFFICER"


def test_bind_keys_public_only(store):
    store.create("N-001", "A", "Lt")
    r = store.bind_keys("N-001", b"pub-dsa", b"pub-kem", "N-001-K1")
    import base64
    assert base64.b64decode(r["ml_dsa_public_key"]) == b"pub-dsa"
    assert "sk" not in r
