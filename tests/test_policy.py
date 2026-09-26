"""test_policy.py — expiry / allow-list / session caps (items 13/14/26)."""
import time

import pytest

from app.core.policy import PolicyStore


@pytest.fixture
def store(tmp_path):
    return PolicyStore(path=str(tmp_path / "policies.json"))


def test_valid_policy_ok(store):
    store.set("D1", {"classification": "SECRET",
                     "allowed_recipients": ["A"],
                     "valid_from": time.time() - 10,
                     "valid_until": time.time() + 1000,
                     "max_sessions": 0})
    assert store.check_decrypt("D1", "A", 99)["ok"]


def test_expired_document_rejected(store):
    store.set("D1", {"classification": "SECRET",
                     "allowed_recipients": ["A"],
                     "valid_from": time.time() - 2000,
                     "valid_until": time.time() - 1000,
                     "max_sessions": 0})
    r = store.check_decrypt("D1", "A", 0)
    assert not r["ok"] and r["code"] == "EXPIRED"


def test_unlisted_recipient_rejected(store):
    store.set("D1", {"classification": "SECRET",
                     "allowed_recipients": ["A"],
                     "valid_from": time.time() - 10,
                     "valid_until": time.time() + 1000,
                     "max_sessions": 0})
    r = store.check_decrypt("D1", "B", 0)
    assert not r["ok"] and r["code"] == "NOT_ALLOWED"


def test_max_sessions_rejected(store):
    store.set("D1", {"classification": "SECRET",
                     "allowed_recipients": ["A"],
                     "valid_from": time.time() - 10,
                     "valid_until": time.time() + 1000,
                     "max_sessions": 1})
    assert store.check_decrypt("D1", "A", 0)["ok"]
    r = store.check_decrypt("D1", "A", 1)
    assert not r["ok"] and r["code"] == "MAX_SESSIONS"


def test_bad_policy_rejected(store):
    with pytest.raises(ValueError):
        store.set("D1", {"classification": "COSMIC"})
    with pytest.raises(ValueError):
        store.set("D1", {"classification": "SECRET",
                         "valid_from": time.time() + 5,
                         "valid_until": time.time() - 5})
