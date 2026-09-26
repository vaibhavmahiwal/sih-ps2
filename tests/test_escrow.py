"""test_escrow.py — 2-of-3 approval board (items 5/26)."""
import pytest

from app.core.crypto import Authority
from app.core.escrow import EscrowBoard
from app.core.ledger import LedgerNetwork


@pytest.fixture
def board(tmp_path):
    auth = Authority()
    net = LedgerNetwork(auth, str(tmp_path / "ledger"))
    return EscrowBoard(auth, net, path=str(tmp_path / "escrow.json"))


def test_release_refused_before_approval(board):
    r = board.request("C1", "B", "D1", "investigator", "tracer needs ss")
    assert not board.release_authorized(r["request_id"])
    assert not board.verify_sigs(r["request_id"])


def test_repeat_trace_reverifies_sigs(board):
    r = board.request("C1", "B", "D1", "investigator", "x")
    board.approve(r["request_id"], "authority")
    board.approve(r["request_id"], "authority2")
    board.mark_released(r["request_id"])
    assert not board.release_authorized(r["request_id"])  # consumed…
    assert board.verify_sigs(r["request_id"])  # …but sigs still verify


def test_two_approvals_authorize(board):
    r = board.request("C1", "B", "D1", "investigator", "tracer needs ss")
    board.approve(r["request_id"], "authority")
    assert not board.release_authorized(r["request_id"])
    board.approve(r["request_id"], "authority2")
    assert board.release_authorized(r["request_id"])
    assert board.view(r["request_id"])["status"] == "APPROVED"


def test_same_slot_cannot_approve_twice(board):
    r = board.request("C1", "B", "D1", "investigator", "x")
    board.approve(r["request_id"], "authority")
    with pytest.raises(ValueError):
        board.approve(r["request_id"], "authority")


def test_deny_blocks_release(board):
    r = board.request("C1", "B", "D1", "investigator", "x")
    board.deny(r["request_id"], "authority", "no justification")
    assert board.view(r["request_id"])["status"] == "DENIED"
    assert not board.release_authorized(r["request_id"])


def test_slot_assignment_deterministic(board):
    assert board._slot_for("authority") == board._slot_for("authority")
    assert board._slot_for("officer17") == 1  # first-digit rule
