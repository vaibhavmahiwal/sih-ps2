"""TraceSeal RBAC + authentication — API-level authorization (not just UI buttons).

PROMPT_SIH §6: exactly two PRIMARY application roles — OFFICER and
FORENSIC_AUTHORITY — plus ADMIN as the system owner (bootstrap/first login,
all permissions, documented as such, never a daily-use role).

Legacy technical names (RECIPIENT, INVESTIGATOR, AUTHORITY, AUDITOR) remain
as aliases mapping onto the two primaries, so existing tests, tokens and
flows keep working: RECIPIENT→OFFICER, INVESTIGATOR/AUTHORITY/AUDITOR→
FORENSIC_AUTHORITY delegations with subset permissions.

Login → access token → identity → role → permission check → endpoint.

Tokens are HMAC-signed (stateless), short-lived, bound to (user, role).
Prototype-grade auth: passwords stored scrypt salt+hash; every security-relevant
event lands in the audit log. Production roadmap: SSO/OIDC + hardware tokens.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from . import audit

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
USER_FILE = os.path.join(ROOT, "storage", "users_auth.json")

# primary roles first; legacy aliases after the colon rule below
ROLES = ("OFFICER", "FORENSIC_AUTHORITY", "ADMIN",
         "RECIPIENT", "INVESTIGATOR", "AUTHORITY", "AUDITOR")

# role → set of permissions (endpoint-level)
PERMISSIONS = {
    "ADMIN":        {"*"},  # system owner: all permissions (documented)
    "OFFICER":      {"account", "mine", "decrypt", "send", "receive", "distribute_view",
                      "policy_view", "status"},
    "FORENSIC_AUTHORITY": {"account", "enroll", "publish", "distribute", "policy",
                           "keys", "revoke", "copies", "status", "rows", "nodes",
                           "perf", "users", "officers", "case_create",
                           "case_list", "case_get", "evidence_upload",
                           "trace", "report", "batch_trace", "verify",
                           "escrow_approve", "escrow_list", "checkpoint",
                           "heal", "node_state", "mine", "decrypt"},
    # legacy aliases → subsets of the primaries (backward compatible)
    "RECIPIENT":    {"account", "mine", "decrypt", "send", "receive"},
    "INVESTIGATOR": {"account", "case_create", "case_list", "case_get", "evidence_upload",
                     "trace", "report", "batch_trace", "verify"},
    "AUTHORITY":    {"account", "escrow_approve", "escrow_list", "checkpoint", "heal",
                     "node_state", "status", "rows", "verify"},
    "AUDITOR":      {"account", "status", "rows", "verify", "reports_list", "perf"},
}
ROLE_TOKEN_TTL = 8 * 3600  # 8h sessions

_SECRET_FILE = os.path.join(ROOT, "storage", ".token_secret")


def _token_secret() -> bytes:
    if not os.path.exists(_SECRET_FILE):
        os.makedirs(os.path.dirname(_SECRET_FILE), exist_ok=True)
        with open(_SECRET_FILE, "wb") as f:
            f.write(secrets.token_bytes(32))
        try:
            os.chmod(_SECRET_FILE, 0o600)
        except Exception:
            pass
    with open(_SECRET_FILE, "rb") as f:
        return f.read()


# ---------------------------------------------------------------- passwords
def _hash_password(password: str, salt: bytes) -> bytes:
    # pycryptodome scrypt: hashlib.scrypt is absent on macOS LibreSSL builds.
    from Crypto.Protocol.KDF import scrypt as _scrypt
    return _scrypt(password.encode(), salt, 32, N=2**14, r=8, p=1)


def ensure_default_users() -> None:
    """Bootstrap: demo users for every role (password == username + '_pass').
    ADMIN seeds real accounts; in production this is an IdP."""
    if os.path.exists(USER_FILE):
        return
    os.makedirs(os.path.dirname(USER_FILE), exist_ok=True)
    users = {}
    demo = {
        "admin":        "ADMIN",
        "authority_head": "FORENSIC_AUTHORITY",
        "investigator": "INVESTIGATOR",
        "officer17":    "INVESTIGATOR",
        "officer_a":    "OFFICER",
        "officer_b":    "OFFICER",
        "authority":    "AUTHORITY",
        "auditor":      "AUDITOR",
        "recipient_b":  "RECIPIENT",
    }
    for name, role in demo.items():
        salt = secrets.token_bytes(16)
        users[name] = {
            "role": role,
            "salt": salt.hex(),
            "pw": _hash_password(f"{name}_pass", salt).hex(),
            "created": time.time(),
        }
    with open(USER_FILE, "w") as f:
        json.dump(users, f)
    try:
        os.chmod(USER_FILE, 0o600)
    except Exception:
        pass
    audit.record("ADMIN_ACTION", "system", action="bootstrap_users", users=list(demo))


def login(username: str, password: str) -> dict:
    """Verify credentials → issue HMAC-signed access token bound to (user, role)."""
    ensure_default_users()
    with open(USER_FILE) as f:
        users = json.load(f)
    u = users.get(username)
    if not u:
        # identical message either way: unknown-vs-wrong must be
        # indistinguishable (account-enumeration resistance, §72). The audit
        # log still records the distinct reason server-side.
        audit.record("LOGIN_FAILURE", username, why="unknown user")
        raise PermissionError("invalid credentials")
    salt = bytes.fromhex(u["salt"])
    if not hmac.compare_digest(_hash_password(password, salt), bytes.fromhex(u["pw"])):
        audit.record("LOGIN_FAILURE", username, why="bad password")
        raise PermissionError("invalid credentials")
    audit.record("LOGIN_SUCCESS", username, role=u["role"])
    return mint(username, u["role"])


def change_password(username: str, old: str, new: str) -> None:
    """Replace a console account's password (the bootstrap development
    passwords are meant to be changed this way). Raises PermissionError."""
    ensure_default_users()
    with open(USER_FILE) as f:
        users = json.load(f)
    u = users.get(username)
    if not u or not hmac.compare_digest(
            _hash_password(old, bytes.fromhex(u["salt"])), bytes.fromhex(u["pw"])):
        audit.record("PASSWORD_CHANGE_DENIED", username)
        raise PermissionError("current password is wrong")
    salt = secrets.token_bytes(16)
    u["salt"], u["pw"] = salt.hex(), _hash_password(new, salt).hex()
    u["changed"] = time.time()
    tmp = USER_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(users, f)
    os.replace(tmp, USER_FILE)


def mint(username: str, role: str, ttl: int = None) -> dict:
    """Issue a token WITHOUT a password check — only after the caller already
    verified identity by other means (e.g. officer keystore unlock). Audited."""
    if role not in ROLES:
        raise ValueError(f"unknown role {role}")
    exp = time.time() + (ttl or ROLE_TOKEN_TTL)
    body = json.dumps({"u": username, "r": role, "e": exp,
                       "n": secrets.token_hex(8)}, sort_keys=True).encode()
    sig = hmac.new(_token_secret(), body, hashlib.sha256).digest()
    tok = base64.urlsafe_b64encode(body).decode().rstrip("=") + "." + \
        base64.urlsafe_b64encode(sig).decode().rstrip("=")
    audit.record("TOKEN_ISSUED", username, role=role, ttl=ttl or ROLE_TOKEN_TTL,
                 via="mint")
    return {"token": tok, "user": username, "role": role, "expires": exp}


def identity(token: str) -> dict:
    """Verify token → {user, role}. Raises PermissionError on any failure."""
    try:
        b64body, b64sig = token.split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)
        body = base64.urlsafe_b64decode(pad(b64body))
        sig = base64.urlsafe_b64decode(pad(b64sig))
        good = hmac.new(_token_secret(), body, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, good):
            raise ValueError("bad signature")
        data = json.loads(body)
        if data["e"] < time.time():
            raise ValueError("token expired")
        return {"user": data["u"], "role": data["r"]}
    except Exception as e:
        audit.record("TOKEN_DENIED", "unknown", why=repr(e)[:80])
        raise PermissionError("invalid or expired token")


def require(token: str, permission: str) -> dict:
    """Full chain: token → identity → role → permission. Raises PermissionError.

    ADMIN is the system owner / single demo operator: all permissions. Every
    other role is least-privilege (a RECIPIENT cannot trace, an INVESTIGATOR
    cannot enroll, an AUDITOR is read-only) — separation of duties holds for
    everyone except the owner.
    """
    ident = identity(token)
    if ident["role"] == "ADMIN":
        return ident
    if permission not in PERMISSIONS.get(ident["role"], ()):
        audit.record("PERMISSION_DENIED", ident["user"],
                     role=ident["role"], permission=permission)
        raise PermissionError(
            f"role {ident['role']} lacks permission '{permission}'")
    return ident
