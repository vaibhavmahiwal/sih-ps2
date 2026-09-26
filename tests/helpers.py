"""Test helpers that go through the real custody paths (no shortcuts)."""
from app.core.crypto import dev_password


def signed_in(core, rid, password=None):
    """Enroll through the API path (keys sealed, NOT left unlocked), then sign
    the officer in, which is the only thing that unlocks their keys."""
    r = core.enroll(rid, password=password)
    core.officer_login(rid, password or r["one_time_password"])
    return r


def dev_release(system_or_authority, custodians=(("AUT1", "authority"),
                                                   ("AUT2", "authority_head"))):
    """Two different custodians unseal their keys with their (bootstrap
    development) passwords and open their shares: a real 2-of-3 release."""
    a = getattr(system_or_authority, "authority", system_or_authority)
    deposits = {}
    for aid, user in custodians:
        _, dk = a.unseal_custodian(aid, dev_password(user))
        deposits[aid] = a.open_shares(aid, dk)
    return a.combine(deposits, "TEST-RELEASE", "TEST")
