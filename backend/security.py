"""Auth helpers, JWT, sessions, audit logging.

VULN tags in comments map to instructor/INSTRUCTOR_WALKTHROUGH.md.
"""
import base64
import hashlib
import hmac
import json
import os
import time

from . import config, db
from .framework import HTTPError


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()  # VULN[A04-01] unsalted MD5 password hashing


# ---------------------------------------------------------------- JWT
def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_jwt(claims, secret=config.JWT_SECRET):
    h = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64(json.dumps(claims).encode())
    sig = _b64(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def parse_jwt(token):
    """VULN[A01-09] accepts alg=none, uses a weak shared secret, and callers
    trust the role claim without re-checking the database."""
    try:
        h, p, s = token.split(".")
        header = json.loads(_unb64(h))
        payload = json.loads(_unb64(p))
        alg = str(header.get("alg", "")).lower()
        if alg == "none":
            return payload
        expected = _b64(hmac.new(config.JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
        if hmac.compare_digest(expected, s):
            if "exp" in payload and payload["exp"] < time.time():
                return None
            return payload
    except Exception:
        return None
    return None


def issue_jwt(user):
    # VULN[A07-06] ten-year lifetime, no revocation list
    return make_jwt({"sub": user["id"], "email": user["email"], "role": user["role"],
                     "iat": int(time.time()), "exp": int(time.time()) + 10 * 365 * 86400})


# ---------------------------------------------------------------- sessions
def new_sid(user):
    # VULN[A04-05] predictable: md5(user id + epoch seconds)
    return md5(f"{user['id']}:{int(time.time())}")


def bind_session(sid, user_id):
    if db.one("SELECT sid FROM sessions WHERE sid=?", (sid,)):
        db.ex("UPDATE sessions SET user_id=?, last_seen=? WHERE sid=?", (user_id, now(), sid))
    else:
        db.ex("INSERT INTO sessions (sid, user_id, created_at, last_seen) VALUES (?,?,?,?)",
              (sid, user_id, now(), now()))


def current_user(req):
    if req.user_resolved:
        return req.user
    req.user_resolved = True
    user = None
    authz = req.headers.get("Authorization") or ""
    if authz.lower().startswith("bearer "):
        c = parse_jwt(authz[7:].strip())
        if c:
            # VULN[A01-09] identity and role taken straight from (forgeable) claims
            user = {"id": c.get("sub"), "email": c.get("email"), "role": c.get("role"), "via": "jwt"}
    if not user and req.cookies.get("sid"):
        # VULN[A07-06] no idle or absolute expiry check on server sessions
        row = db.one("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.sid=?",
                     (req.cookies["sid"],))
        if row:
            user = dict(row, via="session")
    if not user and req.cookies.get("remember"):
        # VULN[A07-08] remember-me cookie is base64("id:email") and fully trusted
        try:
            uid = base64.b64decode(req.cookies["remember"]).decode().split(":")[0]
            row = db.one("SELECT * FROM users WHERE id=?", (int(uid),))
            if row:
                user = dict(row, via="remember")
        except Exception:
            pass
    req.user = user
    return user


def auth(req, *roles):
    """Require login, optionally one of the roles. Many routes deliberately
    do NOT call this (A01)."""
    u = current_user(req)
    if not u:
        raise HTTPError(401, "Authentication required")
    if roles and u.get("role") not in roles:
        raise HTTPError(403, "Forbidden: requires role " + "/".join(roles))
    return u


# ---------------------------------------------------------------- audit
def audit(actor, action, detail=""):
    """VULN[A09-08] user-controlled text is written unsanitised (log forging).
    VULN[A09-06] retention keeps only the last N lines."""
    ts = now()
    db.ex("INSERT INTO audit_logs (ts, actor, action, detail) VALUES (?,?,?,?)", (ts, str(actor), action, str(detail)))
    db.ex("DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 100)")
    os.makedirs(config.LOG_DIR, exist_ok=True)
    line = f"{ts} actor={actor} action={action} detail={detail}\n"
    try:
        with open(config.LOG_FILE, "a") as f:
            f.write(line)
        with open(config.LOG_FILE) as f:
            lines = f.readlines()
        if len(lines) > config.LOG_RETENTION_LINES:
            with open(config.LOG_FILE, "w") as f:
                f.writelines(lines[-config.LOG_RETENTION_LINES:])
    except OSError:
        pass


def cfg(name, default=None):
    r = db.one("SELECT value FROM app_config WHERE name=?", (name,))
    return r["value"] if r else default


def safe_user(u):
    return {k: u[k] for k in ("id", "email", "full_name", "role", "phone", "address", "verified", "mfa_enabled") if k in u}
