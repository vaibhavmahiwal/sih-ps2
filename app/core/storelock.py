"""One lock per file-backed store.

The stores (escrow board, cases, officers, policies, key registry) re-read
their JSON file at the start of most calls, replacing their in-memory dict.
FastAPI runs sync endpoints on a thread pool, so without a lock a read on one
request thread could swap the dict while a write on another thread was part
way through; the write then landed on a detached record and was saved away
(observed: two custodian approvals lost while a request was being filed).
"""
import functools
import threading


def serialized(cls):
    """Run every method of `cls` under one re-entrant per-instance lock."""
    orig_init = cls.__init__

    @functools.wraps(orig_init)
    def __init__(self, *a, **k):
        self._store_lock = threading.RLock()
        orig_init(self, *a, **k)

    cls.__init__ = __init__
    for name, fn in list(vars(cls).items()):
        if name.startswith("__") or isinstance(fn, (staticmethod, classmethod, property)):
            continue
        if not callable(fn):
            continue

        def wrap(f):
            @functools.wraps(f)
            def locked(self, *a, **k):
                with self._store_lock:
                    return f(self, *a, **k)
            return locked

        setattr(cls, name, wrap(fn))
    return cls
