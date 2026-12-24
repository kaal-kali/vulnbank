"""Registration, login/logout, MFA, password reset and recovery.
Hosts: A05-01, A07-01..A07-10, A09-01, A09-07, A04-05, A06-05/06/09, A02-07"""
import time

from .. import db
from ..framework import HTTPError, jr, route
from ..security import (audit, auth, bind_session, current_user, issue_jwt, md5, new_sid, now, safe_user)


@route("POST", "/api/auth/register", "Register a new customer", tag="auth",
       body={"email": "carol@example.test", "password": "pw", "full_name": "Carol Example"})
def register(req):
    d = req.data()
    email, pw = d.get("email", ""), d.get("password", "")
    if not email or not pw:
        raise HTTPError(400, "email and password are required")
    # VULN[A07-01] only non-empty is required: "1" is an acceptable password
    # VULN[A07-03] distinct response confirms the email is registered
    if db.one("SELECT id FROM users WHERE email=?", (email,)):
        raise HTTPError(409, "Email already registered")
    # VULN[A06-09] no CAPTCHA / rate limit / email verification: bonus farming by script
    uid = db.insert("INSERT INTO users (email,full_name,password,role,verified,created_at) VALUES (?,?,?,?,?,?)",
                    (email, d.get("full_name", email), md5(pw), "user", 0, now()))
    db.ex("INSERT INTO accounts (user_id,account_number,type,balance) VALUES (?,?,?,?)",
          (uid, f"VB2{uid:07d}", "checking", 500))  # VULN[A06-05] unverified accounts can transact immediately
    db.ex("INSERT INTO user_sensitive (user_id) VALUES (?)", (uid,))
    audit(email, "register", f"new user id={uid} password={pw}")  # VULN[A09-07] password in log
    return {"id": uid, "email": email, "message": "Registered. Welcome bonus of $500 credited."}, 201


@route("GET", "/api/auth/session", "Start an anonymous session", tag="auth")
def anon_session(req):
    sid = md5(str(int(time.time())))
    bind_session(sid, None)
    req.cookie("sid", sid)
    return {"sid": sid}


@route("POST", "/api/auth/login", "Log in (returns JWT and sets a session cookie)", tag="auth",
       body={"email": "alice@vulnbank.test", "password": "alice123", "remember": False})
def login(req):
    d = req.data()
    email, pw = d.get("email", ""), d.get("password", "")
    # VULN[A05-01] SQL built by string concatenation
    sql = f"SELECT * FROM users WHERE email = '{email}' AND password = '{md5(pw)}'"
    try:
        row = db.one(sql)
    except Exception as e:
        # VULN[A05-02]/[A02-03] raw database error and the query are returned
        raise HTTPError(500, "Database error", detail=str(e), query=sql)
    if not row:
        # VULN[A07-03] account enumeration: different message when the email exists
        # VULN[A09-01] failed logins are not logged, no counter is enforced, no alert is raised
        # VULN[A07-02] no rate limiting / lockout
        if db.one("SELECT id FROM users WHERE email=?", (email,)):
            db.ex("UPDATE users SET failed_logins = failed_logins + 1 WHERE email=?", (email,))
            raise HTTPError(401, "Incorrect password")
        raise HTTPError(401, "No account found with that email address")
    # VULN[A07-05] session fixation: a client-supplied sid cookie is adopted instead of rotated
    sid = req.cookies.get("sid") or new_sid(row)
    bind_session(sid, row["id"])
    req.cookie("sid", sid)  # VULN[A02-08] no HttpOnly/Secure/SameSite
    if d.get("remember"):
        import base64
        req.cookie("remember", base64.b64encode(f"{row['id']}:{row['email']}".encode()).decode())  # VULN[A07-08]
    audit(row["email"], "login_ok", f"password={pw} sid={sid}")  # VULN[A09-07] credentials/session id in log
    # VULN[A07-07] MFA is "required" only as a flag; the token and session already grant full access
    return {"token": issue_jwt(row), "user": safe_user(row), "mfa_required": bool(row["mfa_enabled"]), "sid": sid}


@route("POST", "/api/auth/mfa/verify", "Submit MFA code", tag="auth", body={"code": "123456"})
def mfa_verify(req):
    auth(req)
    # VULN[A07-07] static code accepted for everyone, unlimited attempts, never enforced elsewhere
    if str(req.data().get("code")) == "123456":
        return {"verified": True}
    raise HTTPError(401, "Invalid code")


@route("POST", "/api/auth/logout", "Log out", tag="auth")
def logout(req):
    # VULN[A07-09] only the browser cookie is cleared; server session and JWT stay valid
    req.cookie("sid", "deleted; Max-Age=0")
    audit("anonymous", "logout", "")
    return {"message": "Logged out"}


@route("GET", "/api/auth/me", "Current user", tag="auth")
def me(req):
    u = auth(req)
    return {"user": safe_user(u), "via": u.get("via")}


@route("POST", "/api/auth/forgot", "Request a password reset token", tag="auth", body={"email": "alice@vulnbank.test"})
def forgot(req):
    email = req.data().get("email", "")
    if not db.one("SELECT id FROM users WHERE email=?", (email,)):
        raise HTTPError(404, "Email not registered")  # VULN[A07-03]
    # VULN[A07-04] 6 digits derived from the clock, never expires, returned to the caller
    # VULN[A06-06] unlimited requests, no throttling
    token = str(int(time.time()) % 1000000).zfill(6)
    db.ex("INSERT INTO reset_tokens (email,token,created_at,used) VALUES (?,?,?,0)", (email, token, now()))
    audit(email, "reset_requested", f"token={token}")  # VULN[A09-07]
    return {"message": "Reset token sent by e-mail (dev mode: shown here)", "reset_token": token}


@route("POST", "/api/auth/reset", "Reset password with token", tag="auth",
       body={"email": "alice@vulnbank.test", "token": "123456", "new_password": "newpass"})
def reset(req):
    d = req.data()
    row = db.one("SELECT * FROM reset_tokens WHERE email=? AND token=?", (d.get("email"), str(d.get("token"))))
    if not row:  # VULN[A07-02] unlimited guesses of a 6-digit token
        raise HTTPError(400, "Invalid token")
    # VULN[A07-04] no expiry, token not invalidated (used flag never checked), no password policy
    db.ex("UPDATE users SET password=? WHERE email=?", (md5(d.get("new_password", "")), d.get("email")))
    db.ex("UPDATE reset_tokens SET used=1 WHERE id=?", (row["id"],))
    audit(d.get("email"), "password_reset", f"new_password={d.get('new_password')}")
    return {"message": "Password updated"}


@route("GET", "/api/auth/question", "Get the security question for an account", tag="auth")
def question(req):
    row = db.one("SELECT security_question FROM users WHERE email=?", (req.query.get("email", ""),))
    if not row:
        raise HTTPError(404, "Unknown email")  # VULN[A07-03]
    return {"question": row["security_question"]}


@route("POST", "/api/auth/recover", "Recover account with security answer", tag="auth",
       body={"email": "alice@vulnbank.test", "answer": "paris", "new_password": "x"})
def recover(req):
    d = req.data()
    row = db.one("SELECT * FROM users WHERE email=?", (d.get("email", ""),))
    # VULN[A07-10] low-entropy knowledge answer, case-insensitive, unlimited guesses, no notification
    if row and str(d.get("answer", "")).strip().lower() == (row["security_answer"] or "").lower():
        db.ex("UPDATE users SET password=? WHERE id=?", (md5(d.get("new_password", "")), row["id"]))
        return {"message": "Password changed"}
    raise HTTPError(401, "Wrong answer")
