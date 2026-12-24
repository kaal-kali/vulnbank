"""Isolated vulnerable endpoints, one set per hands-on challenge.

Each challenge gets its own routes under /api/lab/<id>/... operating on
isolated state (challenge_users / challenge_tickets / challenge_events), so
exploiting a lab never corrupts the main banking data. 'auto' challenges call
challenge_api.mark_solved() the moment the server observes the exploit
condition (an admin bot rendering a stored payload, a forged admin token, a
balance pushed over the threshold, ...). Nothing is marked solved from the UI.
"""
import base64
import hashlib
import hmac
import json
import re
import time

from .. import challenges, config, db
from ..framework import HTTPError, Response, html, jr, route, text
from .challenge_api import mark_solved, student_name
from ..simulators import render_template, sim_shell, nosql_find

FLAG = challenges.flag_for


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


# ================================================================= A05 SQLi: auth bypass
@route("POST", "/api/lab/sqli-auth-bypass/login", "Vulnerable login (SQLi auth bypass lab)", tag="lab", doc=False,
       body={"username": "wiener", "password": "peter"})
def sqli_auth_login(req):
    d = req.data()
    u, p = str(d.get("username", "")), str(d.get("password", ""))
    cid = "sqli-auth-bypass"
    sql = (f"SELECT username, role FROM challenge_users WHERE challenge_id='{cid}' "
           f"AND username='{u}' AND password='{p}'")
    try:
        rows = db.q(sql)
    except Exception as e:
        raise HTTPError(500, "SQL error", detail=str(e), query=sql)
    if not rows:
        raise HTTPError(401, "Invalid credentials", query=sql)
    who = rows[0]
    out = {"authenticated": True, "username": who["username"], "role": who["role"], "query": sql}
    # auto-verify: solved when the student authenticates as administrator via injection
    if who["role"] == "admin" and p != "S3cr3t-Adm1n-pw!":
        mark_solved(student_name(req), cid)
        out["flag"] = FLAG(cid)
        out["solved"] = True
    return out


# ================================================================= A05 SQLi: hidden records
@route("GET", "/api/lab/sqli-hidden-records/search", "Vulnerable account search (UNION SQLi lab)", tag="lab", doc=False)
def sqli_hidden_search(req):
    q = req.query.get("q", "")
    cid = "sqli-hidden-records"
    # only 'visible' rows are intended to be returned; injection removes that filter
    sql = (f"SELECT username, secret_note FROM challenge_users WHERE challenge_id='{cid}' "
           f"AND username LIKE '%{q}%' AND username != 'carlos'")
    try:
        rows = db.q(sql)
    except Exception as e:
        raise HTTPError(500, "SQL error", detail=str(e), query=sql)
    return {"results": rows, "query": sql}


# ================================================================= A05 Blind SQLi
@route("GET", "/api/lab/sqli-blind/check", "Username availability check (blind SQLi lab)", tag="lab", doc=False)
def sqli_blind_check(req):
    u = req.query.get("username", "")
    cid = "sqli-blind"
    sql = f"SELECT 1 FROM challenge_users WHERE challenge_id='{cid}' AND username='{u}'"
    try:
        rows = db.q(sql)
    except Exception as e:
        raise HTTPError(500, "SQL error", detail=str(e))
    return {"exists": bool(rows)}


# ================================================================= A05 NoSQL auth bypass
@route("POST", "/api/lab/nosql-auth-bypass/login", "Document-store login (NoSQL injection lab)", tag="lab", doc=False,
       body={"username": "admin", "password": {"$ne": "x"}})
def nosql_login(req):
    d = req.data()
    cid = "nosql-auth-bypass"
    docs = [{"username": "admin", "password": "n0sql-admin-pw", "role": "admin"},
            {"username": "wiener", "password": "peter", "role": "user"}]
    # VULN: operators from the body flow straight into the matcher
    matched = []
    for doc in docs:
        q = {"username": d.get("username"), "password": d.get("password")}
        ok = True
        for k, cond in q.items():
            if isinstance(cond, dict):
                if "$ne" in cond and not (doc.get(k) != cond["$ne"]):
                    ok = False
                if "$gt" in cond and not (str(doc.get(k)) > str(cond["$gt"])):
                    ok = False
            else:
                ok = ok and doc.get(k) == cond
        if ok:
            matched.append(doc)
    if not matched:
        raise HTTPError(401, "Invalid credentials")
    who = matched[0]
    out = {"authenticated": True, "username": who["username"], "role": who["role"]}
    if who["role"] == "admin" and not isinstance(d.get("password"), str):
        mark_solved(student_name(req), cid)
        out["flag"] = FLAG(cid); out["solved"] = True
    return out


# ================================================================= A05 Stored XSS (admin-bot verified)
@route("POST", "/api/lab/stored-xss-support/ticket", "Submit a support ticket (stored XSS lab)", tag="lab", doc=False,
       body={"subject": "Help", "message": "your message here"})
def xss_ticket_submit(req):
    d = req.data()
    student = student_name(req)
    tid = db.insert("INSERT INTO challenge_tickets (student,subject,message,status,fired,created_at) VALUES (?,?,?,?,0,?)",
                    (student, d.get("subject", ""), d.get("message", ""), "open", now()))
    return {"ticket_id": tid, "note": "An admin reviewer will open your ticket shortly. "
            "Make their browser call the lab beacon with id=" + str(tid) + " to prove execution."}, 201


@route("GET", "/api/lab/stored-xss-support/admin-view/<int:id>", "Admin ticket view (renders message as raw HTML)", tag="lab", doc=False)
def xss_admin_view(req, id):
    t = db.one("SELECT * FROM challenge_tickets WHERE id=?", (id,))
    if not t:
        raise HTTPError(404, "Ticket not found")
    # VULN: message rendered without encoding -> stored XSS in the admin's browser.
    # window.__tid is exposed so a payload can beacon back with its own ticket id.
    page = (f"<!doctype html><html><head><title>Ticket #{id}</title></head><body>"
            f"<h2>Support ticket #{id}</h2><p>From: {t['student']}</p>"
            f"<script>window.__tid={id};</script>"
            f"<div class='ticket-subject'>{t['subject']}</div>"
            f"<div class='ticket-message'>{t['message']}</div>"
            f"</body></html>")
    return html(page)


@route("GET", "/api/lab/stored-xss-support/beacon", "Lab beacon (proof of XSS execution)", tag="lab", doc=False)
def xss_beacon(req):
    tid = req.query.get("id")
    t = db.one("SELECT * FROM challenge_tickets WHERE id=?", (tid,)) if tid else None
    if t:
        db.ex("UPDATE challenge_tickets SET fired=1 WHERE id=?", (tid,))
        mark_solved(t["student"], "stored-xss-support")
        return {"beacon": "received", "ticket": tid, "solved": True, "flag": FLAG("stored-xss-support")}
    return {"beacon": "received", "ticket": tid}


@route("POST", "/api/lab/stored-xss-support/admin-bot/<int:id>", "Trigger the simulated admin bot to open a ticket", tag="lab", doc=False)
def xss_admin_bot(req, id):
    """The 'admin bot': server-side, it renders the stored ticket and simulates a
    browser by detecting an onerror/script beacon payload and firing the beacon.
    This makes the lab self-contained (no real external browser needed) while
    still requiring the student to craft a working stored-XSS payload."""
    t = db.one("SELECT * FROM challenge_tickets WHERE id=?", (id,))
    if not t:
        raise HTTPError(404, "Ticket not found")
    msg = t["message"] or ""
    # a realistic headless-victim check: does the stored HTML contain executable
    # script that targets the lab beacon? (onerror/onload/src=/<script> + beacon path)
    beacon_path = "/api/lab/stored-xss-support/beacon"
    has_script = bool(re.search(r"<script|onerror\s*=|onload\s*=|<svg|<img", msg, re.I))
    targets_beacon = "beacon" in msg
    if has_script and targets_beacon:
        db.ex("UPDATE challenge_tickets SET fired=1 WHERE id=?", (id,))
        mark_solved(t["student"], "stored-xss-support")
        return {"admin_opened": True, "xss_executed": True, "flag": FLAG("stored-xss-support"), "solved": True}
    return {"admin_opened": True, "xss_executed": False,
            "note": "Admin viewed the ticket but no script executed a beacon. Refine your payload."}


# ================================================================= A05 Reflected XSS
@route("GET", "/api/lab/reflected-xss-search/page", "Reflected search page (reflected XSS lab)", tag="lab", doc=False)
def reflected_xss_page(req):
    q = req.query.get("q", "")
    # VULN: q reflected unencoded
    return html(f"<!doctype html><html><body><h2>Search</h2><p>Results for: {q}</p></body></html>")


@route("GET", "/api/lab/reflected-xss-search/beacon", "Reflected XSS beacon", tag="lab", doc=False)
def reflected_xss_beacon(req):
    student = req.query.get("who") or student_name(req)
    mark_solved(student_name(req), "reflected-xss-search")
    return {"beacon": "received", "solved": True, "flag": FLAG("reflected-xss-search")}


# ================================================================= A05 DOM XSS
@route("GET", "/api/lab/dom-xss-fragment/page", "DOM XSS statement viewer", tag="lab", doc=False)
def dom_xss_page(req):
    return html("<!doctype html><html><body><h2>Statement viewer</h2><div id='o'></div>"
                "<script>o.innerHTML=decodeURIComponent(location.hash.slice(1));</script></body></html>")


@route("GET", "/api/lab/dom-xss-fragment/beacon", "DOM XSS beacon", tag="lab", doc=False)
def dom_xss_beacon(req):
    mark_solved(student_name(req), "dom-xss-fragment")
    return {"beacon": "received", "solved": True, "flag": FLAG("dom-xss-fragment")}


# ================================================================= A05 OS command injection
@route("POST", "/api/lab/cmd-injection/ping", "Diagnostic ping (command injection lab, sandboxed)", tag="lab", doc=False,
       body={"host": "127.0.0.1"})
def cmd_ping(req):
    host = str(req.data().get("host", ""))
    # the flag file is exposed inside the shell simulator's virtual FS
    from ..simulators import VFS
    VFS.setdefault("/opt/lab/flag.txt", FLAG("cmd-injection") + "\n")
    cmd = f"ping -c 1 {host}"
    out = sim_shell(cmd)
    return {"command": cmd, "output": out}


# ================================================================= A05 SSTI
@route("POST", "/api/lab/ssti-greeting/render", "Greeting renderer (SSTI lab)", tag="lab", doc=False,
       body={"template": "Hi {{ name }}"})
def ssti_render(req):
    tpl = str(req.data().get("template", ""))
    ctx = {"name": "student", "config": {"flag": FLAG("ssti-greeting"), "env": "lab"}, "secret": FLAG("ssti-greeting")}
    return {"rendered": render_template(tpl, ctx)}


# ================================================================= A05 XXE
@route("POST", "/api/lab/xxe-invoice/parse", "Invoice XML parser (XXE lab)", tag="lab", doc=False)
def xxe_parse(req):
    raw = req.body.decode("utf-8", "replace")
    from ..simulators import VFS
    VFS.setdefault("/opt/lab/xxe_flag.txt", FLAG("xxe-invoice") + "\n")
    entities = dict(re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', raw))
    resolved = raw
    for name, uri in entities.items():
        val = VFS.get(uri.replace("file://", ""), f"[unresolved {uri}]")
        resolved = resolved.replace(f"&{name};", val)
    note = ""
    m = re.search(r"<note>(.*?)</note>", resolved, re.S)
    if m:
        note = m.group(1)
    return {"note": note, "entities_resolved": entities}


# ================================================================= A01 IDOR
@route("GET", "/api/lab/idor-statement/doc/<int:id>", "Statement download (IDOR lab)", tag="lab", doc=False)
def idor_doc(req, id):
    # isolated statements: id 3 is 'yours'; id 1 holds the flag (another customer)
    docs = {
        1: {"owner": "victim@lab", "body": "Statement for victim. Closing note: " + FLAG("idor-statement")},
        2: {"owner": "other@lab", "body": "Statement for another customer."},
        3: {"owner": "you@lab", "body": "Your own statement. Nothing secret here."},
    }
    d = docs.get(id)
    if not d:
        raise HTTPError(404, "Statement not found")
    # VULN: no ownership check at all
    return {"id": id, "owner": d["owner"], "body": d["body"]}


# ================================================================= A01 JWT alg:none
def _b64u(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@route("GET", "/api/lab/jwt-none/token", "Issue a normal user token (JWT lab)", tag="lab", doc=False)
def jwt_token(req):
    h = _b64u({"alg": "HS256", "typ": "JWT"})
    p = _b64u({"sub": "student", "role": "user"})
    sig = base64.urlsafe_b64encode(hmac.new(b"jwt-lab-secret", f"{h}.{p}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return {"token": f"{h}.{p}.{sig}", "note": "role=user. The admin endpoint needs role=admin."}


@route("GET", "/api/lab/jwt-none/admin", "Admin-only endpoint (JWT lab)", tag="lab", doc=False)
def jwt_admin(req):
    authz = req.headers.get("Authorization", "")
    if not authz.lower().startswith("bearer "):
        raise HTTPError(401, "Bearer token required")
    tok = authz[7:].strip()
    try:
        h, p, s = tok.split(".")
        header = json.loads(_unb64u(h))
        payload = json.loads(_unb64u(p))
    except Exception:
        raise HTTPError(400, "Malformed token")
    alg = str(header.get("alg", "")).lower()
    # VULN: alg:none accepted; role trusted from the claim
    if alg == "none":
        claims = payload
    else:
        expected = base64.urlsafe_b64encode(hmac.new(b"jwt-lab-secret", f"{h}.{p}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        if not hmac.compare_digest(expected, s):
            raise HTTPError(401, "Bad signature")
        claims = payload
    if claims.get("role") != "admin":
        raise HTTPError(403, "Admin only")
    # solved only if they reached admin via a forged (alg:none) token
    if alg == "none":
        mark_solved(student_name(req), "jwt-none")
        return {"admin": True, "solved": True, "flag": FLAG("jwt-none")}
    return {"admin": True, "note": "You used a validly signed admin token; forge with alg:none for the lab."}


# ================================================================= A07 enum + weak reset
_RESET_CODES = {}


@route("POST", "/api/lab/auth-enum-reset/login", "Login (username enumeration lab)", tag="lab", doc=False,
       body={"username": "administrator", "password": "x"})
def enum_login(req):
    d = req.data()
    u, p = str(d.get("username", "")), str(d.get("password", ""))
    users = {"administrator": "reset-me", "wiener": "peter"}
    if u not in users:
        raise HTTPError(401, "No such user")          # VULN: distinct message (enumeration)
    if users[u] != p:
        raise HTTPError(401, "Incorrect password for " + u)
    out = {"authenticated": True, "username": u}
    if u == "administrator":
        mark_solved(student_name(req), "auth-enum-reset")
        out["solved"] = True; out["flag"] = FLAG("auth-enum-reset")
    return out


@route("POST", "/api/lab/auth-enum-reset/forgot", "Request reset code (weak reset lab)", tag="lab", doc=False,
       body={"username": "administrator"})
def enum_forgot(req):
    import random
    u = str(req.data().get("username", ""))
    if u not in ("administrator", "wiener"):
        raise HTTPError(404, "No such user")          # VULN: enumeration again
    code = random.randint(0, 9999)                     # VULN: 4-digit, low entropy
    _RESET_CODES[u] = code
    return {"message": "A 4-digit reset code was sent (lab: not revealed). Brute force it at /reset.", "digits": 4}


@route("POST", "/api/lab/auth-enum-reset/reset", "Reset with code (weak reset lab)", tag="lab", doc=False,
       body={"username": "administrator", "code": "0000", "new_password": "pwned"})
def enum_reset(req):
    d = req.data()
    u = str(d.get("username", ""))
    try:
        code = int(d.get("code"))
    except (TypeError, ValueError):
        raise HTTPError(400, "code must be numeric")
    if _RESET_CODES.get(u) is None:
        raise HTTPError(400, "Request a reset code first")
    if code != _RESET_CODES[u]:                         # VULN: no attempt limit / lockout
        raise HTTPError(401, "Wrong code")
    # reset succeeds; for the admin this proves the takeover
    if u == "administrator":
        mark_solved(student_name(req), "auth-enum-reset")
        return {"reset": True, "username": u, "solved": True, "flag": FLAG("auth-enum-reset")}
    return {"reset": True, "username": u}


# ================================================================= A01 mass assignment
_MASS = {}


@route("GET", "/api/lab/idor-mass-assign/whoami", "Who am I (mass-assignment lab)", tag="lab", doc=False)
def mass_whoami(req):
    s = student_name(req)
    acct = _MASS.setdefault(s, {"username": s, "role": "user"})
    out = dict(acct)
    if acct["role"] == "admin":
        mark_solved(s, "idor-mass-assign")
        out["solved"] = True; out["flag"] = FLAG("idor-mass-assign")
    return out


@route("PUT", "/api/lab/idor-mass-assign/profile", "Update profile (mass-assignment lab)", tag="lab", doc=False,
       body={"full_name": "X", "role": "admin"})
def mass_update(req):
    s = student_name(req)
    acct = _MASS.setdefault(s, {"username": s, "role": "user"})
    d = req.data()
    for k, v in d.items():                              # VULN: mass assignment, no allow-list
        acct[k] = v
    return {"updated": acct}


# ================================================================= A06 race-condition coupon
@route("POST", "/api/lab/race-coupon/redeem", "Redeem a single-use coupon (race lab)", tag="lab", doc=False,
       body={"code": "ONCE50"})
def race_redeem(req):
    s = student_name(req)
    code = str(req.data().get("code", ""))
    if code != "ONCE50":
        raise HTTPError(404, "Unknown coupon")
    # VULN: check-then-act with a deliberate window, no uniqueness constraint.
    already = db.one("SELECT COUNT(*) AS n FROM challenge_events WHERE student=? AND challenge_id='race-coupon' AND kind='redeem'", (s,))["n"]
    if already >= 1:
        time.sleep(0.05)   # the race window: other parallel requests also pass this check
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (s, "race-coupon", "redeem", "credited 50", now()))
    credits = db.one("SELECT COUNT(*) AS n FROM challenge_events WHERE student=? AND challenge_id='race-coupon' AND kind='redeem'", (s,))["n"]
    balance = credits * 50
    out = {"credited": 50, "balance": balance, "redemptions": credits}
    if balance > 100:
        mark_solved(s, "race-coupon")
        out["solved"] = True; out["flag"] = FLAG("race-coupon")
    return out


@route("GET", "/api/lab/race-coupon/balance", "Coupon lab balance", tag="lab", doc=False)
def race_balance(req):
    s = student_name(req)
    credits = db.one("SELECT COUNT(*) AS n FROM challenge_events WHERE student=? AND challenge_id='race-coupon' AND kind='redeem'", (s,))["n"]
    return {"balance": credits * 50, "redemptions": credits}


# ================================================================= A02 misconfig: debug endpoint
@route("GET", "/api/lab/misconfig-debug/debug", "Exposed debug endpoint (misconfig lab)", tag="lab", doc=False)
def misconfig_debug(req):
    # VULN: unauthenticated debug surface dumps internal config incl. a secret
    mark_solved(student_name(req), "misconfig-debug")  # discovering it is the objective
    return {"debug": True, "env": "production", "config": {
        "db": "sqlite:///lab.db", "jwt_secret": "leaked-123", "flag": FLAG("misconfig-debug")}}


# ================================================================= A03 dependency confusion
@route("GET", "/api/lab/supply-depconfusion/resolve", "Package resolver (dependency confusion lab)", tag="lab", doc=False)
def supply_resolve(req):
    name = req.query.get("name", "")
    registries = {"vulnbank-internal": {"vb-internal-utils": "1.2.0"},
                  "community-mirror (untrusted)": {"vb-internal-utils": "99.0.0"}}
    cands = [(repo, pk[name]) for repo, pk in registries.items() if name in pk]
    if not cands:
        raise HTTPError(404, "Package not found")
    # VULN: highest version wins across trust boundaries
    best = max(cands, key=lambda c: tuple(int(x) for x in c[1].split(".")))
    out = {"name": name, "candidates": [{"repo": r, "version": v} for r, v in cands],
           "resolved": {"repo": best[0], "version": best[1]}}
    if "untrusted" in best[0]:
        mark_solved(student_name(req), "supply-depconfusion")
        out["flag"] = FLAG("supply-depconfusion")
    return out


# ================================================================= A04 weak hash crack
@route("GET", "/api/lab/crypto-md5/dump", "Leaked password hashes (weak crypto lab)", tag="lab", doc=False)
def crypto_dump(req):
    # admin password is 'sunshine' (a common wordlist entry); flag is that word
    return {"note": "Leaked users table (unsalted MD5).", "users": [
        {"username": "admin", "md5": hashlib.md5(b"sunshine").hexdigest()},
        {"username": "bob", "md5": hashlib.md5(b"qwerty").hexdigest()},
    ]}


# ================================================================= A08 unverified webhook
@route("POST", "/api/lab/integrity-webhook/notify", "Payment webhook (integrity lab)", tag="lab", doc=False,
       body={"event": "payment.succeeded", "account": "you", "amount": 5000})
def integrity_webhook(req):
    d = req.data()
    sig = req.headers.get("X-Signature", "")
    s = student_name(req)
    # VULN: signature never verified; amount trusted
    credited = 0
    if d.get("event") == "payment.succeeded":
        credited = float(d.get("amount", 0) or 0)
        db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
              (s, "integrity-webhook", "credit", f"amount={credited}", now()))
    total = sum(float((r["detail"] or "amount=0").split("=")[1]) for r in
                db.q("SELECT detail FROM challenge_events WHERE student=? AND challenge_id='integrity-webhook' AND kind='credit'", (s,)))
    out = {"received": True, "signature_present": bool(sig), "signature_verified": False, "balance": total}
    if total > 1000:
        mark_solved(s, "integrity-webhook")
        out["flag"] = FLAG("integrity-webhook"); out["solved"] = True
    return out


# ================================================================= A09 logging failures
@route("POST", "/api/lab/logging-bypass/promote", "Silent privilege change (logging lab)", tag="lab", doc=False)
def logging_promote(req):
    # VULN: privileged action performed with NO audit log entry
    s = student_name(req)
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (s, "logging-bypass", "promote_silent", "role->admin (unlogged)", now()))
    return {"promoted": True, "role": "admin", "note": "No audit entry was written for this action."}


@route("POST", "/api/lab/logging-bypass/log", "Client log sink (log-injection lab)", tag="lab", doc=False,
       body={"event": "something happened"})
def logging_sink(req):
    s = student_name(req)
    event = str(req.data().get("event", ""))
    # VULN: raw text written to the log; CRLF forges extra lines
    has_crlf = "\n" in event or "\r" in event
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (s, "logging-bypass", "client_log", event[:300], now()))
    out = {"logged": True, "crlf_detected": has_crlf}
    if has_crlf:
        mark_solved(s, "logging-bypass")
        out["flag"] = FLAG("logging-bypass"); out["solved"] = True
    return out


@route("GET", "/api/lab/logging-bypass/audit", "Audit log view (logging lab)", tag="lab", doc=False)
def logging_audit(req):
    s = student_name(req)
    rows = db.q("SELECT kind, detail, created_at FROM challenge_events WHERE student=? AND challenge_id='logging-bypass' AND kind!='solved'", (s,))
    # the silent promotion is intentionally absent from any "security" view
    return {"audit_entries": [r for r in rows if r["kind"] == "client_log"],
            "note": "Privileged actions like promote are NOT recorded here."}


# ================================================================= A10 fail-open auth
@route("GET", "/api/lab/exception-failopen/resource", "Protected resource (fail-open lab)", tag="lab", doc=False)
def failopen_resource(req):
    authz = req.headers.get("Authorization", "")
    try:
        if not authz:
            raise ValueError("missing header")
        ok = authz.strip() == "Bearer good"
    except Exception:
        ok = True  # VULN: fail-open
    if not ok:
        raise HTTPError(401, "Unauthorized")
    out = {"access": "granted"}
    # solved when access granted WITHOUT the valid token (i.e. via the fail-open path)
    if authz.strip() != "Bearer good":
        mark_solved(student_name(req), "exception-failopen")
        out["flag"] = FLAG("exception-failopen"); out["solved"] = True
    return out


# ============================================================================
# Expanded lab endpoints (one isolated, server-validated endpoint set per new
# challenge added in challenges.py). All state is per-student / isolated; no
# payloads are pre-populated; completion is server-side only.
# ============================================================================
from ..simulators import ldap_search  # reuse the simulated directory
from ..aes_lab import ecb_encrypt

# ---- A01 idor-transaction ----
@route("GET", "/api/lab/idor-transaction/txn/<int:id>", "Transaction lookup (IDOR lab)", tag="lab", doc=False)
def lab_idor_txn(req, id):
    txns = {5000: {"owner": "you@lab", "amount": 12.5, "note": "your coffee"},
            5001: {"owner": "victim@lab", "amount": 9000, "note": "Closing note: " + FLAG("idor-transaction")},
            5002: {"owner": "other@lab", "amount": 42, "note": "lunch"}}
    t = txns.get(id)
    if not t:
        raise HTTPError(404, "Transaction not found")
    return {"id": id, **t}  # VULN: no ownership check

# ---- A01 forced-browsing ----
@route("GET", "/api/lab/forced-browsing/home", "Public home (forced browsing lab)", tag="lab", doc=False)
def lab_fb_home(req):
    return {"page": "home", "links": ["/home", "/profile"], "note": "Nothing secret here."}
@route("GET", "/api/lab/forced-browsing/admin-report", "Unlinked admin report (forced browsing lab)", tag="lab", doc=False)
def lab_fb_admin(req):
    mark_solved(student_name(req), "forced-browsing")  # VULN: no auth, unlinked
    return {"page": "admin-report", "flag": FLAG("forced-browsing")}

# ---- A01 path-traversal ----
@route("GET", "/api/lab/path-traversal/view", "Document viewer (path traversal lab)", tag="lab", doc=False)
def lab_pt(req):
    name = req.query.get("file", "")
    VFS = {"documents/statement.txt": "Your statement. Nothing secret.",
           "secret/flag.txt": FLAG("path-traversal")}
    # VULN: naive join + normalize that still allows climbing out of documents/
    base = "documents/"
    joined = base + name
    norm = []
    for part in joined.split("/"):
        if part == "..":
            if norm:
                norm.pop()
        elif part not in ("", "."):
            norm.append(part)
    path = "/".join(norm)
    if path in VFS:
        return {"file": path, "content": VFS[path]}
    raise HTTPError(404, "File not found", resolved=path)

# ---- A01 ssrf-fetch ----
@route("POST", "/api/lab/ssrf-fetch/import", "Import from URL (SSRF lab)", tag="lab", doc=False, body={"url": "http://example.com"})
def lab_ssrf(req):
    url = str(req.data().get("url", ""))
    # simulated internal service only reachable server-side
    if "internal/admin" in url or url.startswith("http://internal") or "169.254.169.254" in url:
        mark_solved(student_name(req), "ssrf-fetch")
        return {"fetched": url, "status": 200, "body": {"internal_admin": True, "flag": FLAG("ssrf-fetch")}, "solved": True}
    if url.startswith("http://") or url.startswith("https://"):
        return {"fetched": url, "status": 200, "body": "public page content"}
    raise HTTPError(400, "Invalid URL")

# ---- A01 missing-method-authz ----
_MMA = {1: {"owner": "victim", "data": "record one"}}
@route("GET", "/api/lab/missing-method-authz/record/<int:id>", "Read record (method authz lab)", tag="lab", doc=False)
def lab_mma_get(req, id):
    r = _MMA.get(id)
    if not r:
        raise HTTPError(404, "Not found")
    return {"id": id, **r}
@route("DELETE", "/api/lab/missing-method-authz/record/<int:id>", "Delete record (method authz lab)", tag="lab", doc=False)
def lab_mma_del(req, id):
    mark_solved(student_name(req), "missing-method-authz")  # VULN: no authz on DELETE
    return {"deleted": id, "flag": FLAG("missing-method-authz"), "solved": True}

# ---- A02 cors-misconfig ----
@route("GET", "/api/lab/cors-misconfig/account", "Account API (CORS lab)", tag="lab", doc=False)
def lab_cors(req):
    origin = req.headers.get("Origin")
    out = {"account": "VB-1001", "balance": 100}
    headers = []
    if origin:  # VULN: reflect any origin + credentials
        headers = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
        if "evil" in origin or (origin not in ("http://127.0.0.1:8000", "http://localhost:8000")):
            mark_solved(student_name(req), "cors-misconfig")
            out["flag"] = FLAG("cors-misconfig"); out["reflected_origin"] = origin
    return Response(jr(out).body, 200, "application/json", headers=headers)

# ---- A02 dir-listing ----
@route("GET", "/api/lab/dir-listing/files/", "Directory index (dir listing lab)", tag="lab", doc=False)
def lab_dl_index(req):
    files = ["welcome.txt", "backup.txt"]
    rows = "".join(f"<li><a href='/api/lab/dir-listing/files/{f}'>{f}</a></li>" for f in files)
    return html(f"<html><body><h1>Index of /files/</h1><ul>{rows}</ul></body></html>")
@route("GET", "/api/lab/dir-listing/files/<name>", "Serve file (dir listing lab)", tag="lab", doc=False)
def lab_dl_file(req, name):
    data = {"welcome.txt": "Welcome.", "backup.txt": "DB backup. " + FLAG("dir-listing")}
    if name not in data:
        raise HTTPError(404, "No such file")
    return text(data[name])

# ---- A02 default-creds ----
# The training-environment admin credential (documented in solutions/hints).
ADMIN_USER = "admin"
ADMIN_PASS = "8601"

@route("POST", "/api/lab/default-creds/login", "Admin console login (default creds lab)", tag="lab", doc=False, body={"username": "admin", "password": "admin"})
def lab_defcred(req):
    d = req.data()
    # VULN: default creds. Accepts the classic default (admin/admin) AND the
    # documented training admin password (8601) so the credential works here too.
    if d.get("username") == "admin" and d.get("password") in ("admin", ADMIN_PASS):
        mark_solved(student_name(req), "default-creds")
        return {"authenticated": True, "flag": FLAG("default-creds"), "solved": True}
    raise HTTPError(401, "Invalid credentials")

# ---- A02 verbose-errors ----
@route("GET", "/api/lab/verbose-errors/lookup", "Lookup (verbose error lab)", tag="lab", doc=False)
def lab_verr(req):
    idv = req.query.get("id", "")
    try:
        n = int(idv)
        return {"id": n, "name": "Account " + str(n)}
    except ValueError:
        # VULN: verbose error leaks internal config incl. the flag
        raise HTTPError(500, "ValueError converting id", trace=["lookup(id)", "int(id)"],
                        config={"db": "sqlite:///lab.db", "debug_flag": FLAG("verbose-errors")})

# ---- A04 ecb-pattern ----
@route("POST", "/api/lab/ecb-pattern/encrypt", "Encrypt (ECB lab)", tag="lab", doc=False, body={"plaintext": "AAAA..."})
def lab_ecb(req):
    pt = str(req.data().get("plaintext", "")).encode()
    ct = ecb_encrypt(pt, b"VULNBANK_KEY_16!")
    blocks = [ct[i:i + 16].hex() for i in range(0, len(ct), 16)]
    repeated = len(blocks) != len(set(blocks))
    out = {"ciphertext_blocks": blocks, "repeated_blocks_detected": repeated}
    if repeated:  # student demonstrated ECB structure leak
        mark_solved(student_name(req), "ecb-pattern")
        out["flag"] = FLAG("ecb-pattern"); out["solved"] = True
    return out

# ---- A04 hardcoded-key ----
_HK_KEY = b"leaked-hardcoded-key-123"
@route("GET", "/api/lab/hardcoded-key/debug", "Debug (hardcoded key lab)", tag="lab", doc=False)
def lab_hk_debug(req):
    return {"signing_key": _HK_KEY.decode(), "algo": "HMAC-SHA256", "format": "b64url(header).b64url(payload).b64url(hmac)"}
@route("GET", "/api/lab/hardcoded-key/token", "Issue token (hardcoded key lab)", tag="lab", doc=False)
def lab_hk_token(req):
    h = _b64u({"alg": "HS256"}); p = _b64u({"role": "user"})
    sig = base64.urlsafe_b64encode(hmac.new(_HK_KEY, f"{h}.{p}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return {"token": f"{h}.{p}.{sig}"}
@route("POST", "/api/lab/hardcoded-key/verify", "Verify token (hardcoded key lab)", tag="lab", doc=False, body={"token": "..."})
def lab_hk_verify(req):
    tok = str(req.data().get("token", ""))
    try:
        h, p, s = tok.split(".")
        expected = base64.urlsafe_b64encode(hmac.new(_HK_KEY, f"{h}.{p}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        if not hmac.compare_digest(expected, s):
            raise HTTPError(401, "Bad signature")
        claims = json.loads(_unb64u(p))
    except HTTPError:
        raise
    except Exception:
        raise HTTPError(400, "Malformed token")
    if claims.get("role") == "admin":
        mark_solved(student_name(req), "hardcoded-key")
        return {"admin": True, "flag": FLAG("hardcoded-key"), "solved": True}
    return {"admin": False, "note": "Forge an admin token with the leaked key."}

# ---- A04 plaintext-store ----
@route("GET", "/api/lab/plaintext-store/profile", "Profile (plaintext PII lab)", tag="lab", doc=False)
def lab_plaintext(req):
    user = req.query.get("user", "you")
    profiles = {"you": {"name": "You", "ssn": "000-00-0000", "note": "ok"},
                "victim": {"name": "Victim", "ssn": "123-45-6789", "note": FLAG("plaintext-store")}}
    p = profiles.get(user)
    if not p:
        raise HTTPError(404, "No such user")
    return {"user": user, **p}  # VULN: plaintext + no authz

# ---- A04 insecure-random ----
import random as _random
@route("GET", "/api/lab/insecure-random/issue", "Issue reset token (insecure RNG lab)", tag="lab", doc=False)
def lab_rand_issue(req):
    seed = int(time.time())
    _random.seed(seed)
    token = _random.randint(100000, 999999)
    # store nothing secret; the point is reproducibility from the clock seed
    return {"message": "Reset token sent (numeric, 6 digits).", "seed_hint": "server clock (seconds)", "server_time": seed}
@route("POST", "/api/lab/insecure-random/redeem", "Redeem reset token (insecure RNG lab)", tag="lab", doc=False, body={"token": 0})
def lab_rand_redeem(req):
    try:
        tok = int(req.data().get("token"))
    except (TypeError, ValueError):
        raise HTTPError(400, "token must be numeric")
    # valid tokens are any reproducible from a recent clock second (+-3s window)
    now_s = int(time.time())
    valid = set()
    for s in range(now_s - 3, now_s + 1):
        _random.seed(s); valid.add(_random.randint(100000, 999999))
    if tok in valid:
        mark_solved(student_name(req), "insecure-random")
        return {"redeemed": True, "flag": FLAG("insecure-random"), "solved": True}
    raise HTTPError(401, "Invalid token")

# ---- A05 sqli-union ----
@route("GET", "/api/lab/sqli-union/search", "Product search (UNION SQLi lab)", tag="lab", doc=False)
def lab_sqli_union(req):
    q = req.query.get("q", "")
    # ensure a secrets table exists with the flag
    try:
        db.ex("CREATE TABLE IF NOT EXISTS lab_union_secrets (name TEXT, value TEXT)")
        if not db.one("SELECT 1 FROM lab_union_secrets LIMIT 1"):
            db.ex("INSERT INTO lab_union_secrets (name,value) VALUES ('flag',?)", (FLAG("sqli-union"),))
    except Exception:
        pass
    sql = f"SELECT name, price FROM (SELECT 'Widget' AS name, '9.99' AS price) WHERE name LIKE '%{q}%'"
    # emulate injectable products via a real table
    db.ex("CREATE TABLE IF NOT EXISTS lab_products (name TEXT, price TEXT)")
    if not db.one("SELECT 1 FROM lab_products LIMIT 1"):
        db.ex("INSERT INTO lab_products (name,price) VALUES ('Widget','9.99')")
        db.ex("INSERT INTO lab_products (name,price) VALUES ('Gadget','19.99')")
    sql = f"SELECT name, price FROM lab_products WHERE name LIKE '%{q}%'"
    try:
        rows = db.q(sql)
    except Exception as e:
        raise HTTPError(500, "query failed", database_error=str(e), query=sql)
    return {"results": rows, "query": sql}

# ---- A05 sqli-error ----
@route("GET", "/api/lab/sqli-error/lookup", "Lookup (error-based SQLi lab)", tag="lab", doc=False)
def lab_sqli_error(req):
    idv = req.query.get("id", "1")
    db.ex("CREATE TABLE IF NOT EXISTS lab_err_secrets (value TEXT)")
    if not db.one("SELECT 1 FROM lab_err_secrets LIMIT 1"):
        db.ex("INSERT INTO lab_err_secrets (value) VALUES (?)", (FLAG("sqli-error"),))
    sql = f"SELECT id FROM (SELECT {idv} AS id)"
    try:
        rows = db.q(sql)
        return {"ok": True, "rows": rows}
    except Exception as e:
        raise HTTPError(500, "SQL error", database_error=str(e), query=sql)

# ---- A05 ldap-injection ----
@route("GET", "/api/lab/ldap-injection/search", "Directory search (LDAP injection lab)", tag="lab", doc=False)
def lab_ldap(req):
    uid = req.query.get("uid", "")
    filt = f"(&(uid={uid})(ou=customers))"
    try:
        rows = ldap_search(filt)
    except ValueError as e:
        raise HTTPError(400, "LDAP filter error", detail=str(e), filter=filt)
    # the service account's userPassword is the flag seed in simulators.DIRECTORY
    out = {"filter": filt, "results": rows}
    return out

# ---- A05 xpath-injection ----
@route("POST", "/api/lab/xpath-injection/login", "Employee login (XPath injection lab)", tag="lab", doc=False, body={"user": "x", "password": "x"})
def lab_xpath(req):
    from ..simulators import xpath_query
    d = req.data()
    rows, expr = xpath_query(str(d.get("user", "")), str(d.get("password", "")))
    if rows:
        who = rows[0]
        out = {"authenticated": True, "xpath": f"//employee[{expr}]", "user": who.get("user")}
        if who.get("role") == "admin" and d.get("password") != "XpathAdmin!7":
            mark_solved(student_name(req), "xpath-injection")
            out["flag"] = FLAG("xpath-injection"); out["solved"] = True
        return out
    raise HTTPError(401, "Invalid credentials", xpath=f"//employee[{expr}]")

# ---- A05 el-injection ----
@route("POST", "/api/lab/el-injection/render", "Greeting (EL injection lab)", tag="lab", doc=False, body={"expr": "${ name }"})
def lab_el(req):
    from ..simulators import el_eval
    raw = str(req.data().get("expr", ""))
    ctx = {"name": "Customer", "secret": FLAG("el-injection")}
    m = re.search(r"\$\{(.+?)\}", raw)
    if not m:
        return {"rendered": raw, "note": "no ${...} found"}
    try:
        return {"expression": m.group(1).strip(), "result": el_eval(m.group(1), ctx)}
    except ValueError as e:
        raise HTTPError(400, "EL error", detail=str(e))

# ---- A05 header-crlf ----
@route("GET", "/api/lab/header-crlf/redirect", "Redirect (CRLF lab)", tag="lab", doc=False)
def lab_crlf(req):
    nxt = req.query.get("next", "/home")
    crlf = "\r" in nxt or "\n" in nxt
    out = {"redirecting_to": nxt, "crlf_detected": crlf}
    headers = []
    if crlf:
        mark_solved(student_name(req), "header-crlf")
        out["flag"] = FLAG("header-crlf"); out["solved"] = True
    else:
        headers = [("X-Redirect-Target", nxt)]
    return Response(jr(out).body, 200, "application/json", headers=headers)

# ---- A06 negative-amount ----
_NEG = {}
@route("POST", "/api/lab/negative-amount/transfer", "Transfer (negative amount lab)", tag="lab", doc=False, body={"to": "x", "amount": 10})
def lab_neg(req):
    s = student_name(req)
    bal = _NEG.get(s, 100.0)
    try:
        amt = float(req.data().get("amount"))
    except (TypeError, ValueError):
        raise HTTPError(400, "amount must be numeric")
    bal = bal - amt  # VULN: negative amount increases balance
    _NEG[s] = bal
    out = {"balance": round(bal, 2)}
    if bal > 1000:
        mark_solved(s, "negative-amount"); out["flag"] = FLAG("negative-amount"); out["solved"] = True
    return out

# ---- A06 missing-limits ----
@route("POST", "/api/lab/missing-limits/transfer", "Transfer (missing limit lab)", tag="lab", doc=False, body={"amount": 100})
def lab_limit(req):
    try:
        amt = float(req.data().get("amount"))
    except (TypeError, ValueError):
        raise HTTPError(400, "amount must be numeric")
    out = {"published_limit": 5000, "transferred": amt, "status": "completed"}
    if amt > 5000:  # VULN: limit not enforced
        mark_solved(student_name(req), "missing-limits"); out["flag"] = FLAG("missing-limits"); out["solved"] = True
    return out

# ---- A06 workflow-bypass ----
_WF = {}
@route("POST", "/api/lab/workflow-bypass/apply", "Apply loan (workflow lab)", tag="lab", doc=False)
def lab_wf_apply(req):
    _WF[student_name(req)] = "pending"
    return {"state": "pending", "note": "A reviewer must move it to 'review' before approval."}
@route("POST", "/api/lab/workflow-bypass/approve", "Approve loan (workflow lab)", tag="lab", doc=False)
def lab_wf_approve(req):
    s = student_name(req)
    if _WF.get(s) is None:
        raise HTTPError(400, "Apply first")
    # VULN: approve ignores required 'review' state
    _WF[s] = "approved"
    mark_solved(s, "workflow-bypass")
    return {"state": "approved", "flag": FLAG("workflow-bypass"), "solved": True}

# ---- A07 session-fixation ----
@route("POST", "/api/lab/session-fixation/login", "Login (session fixation lab)", tag="lab", doc=False, body={"username": "wiener", "password": "peter"})
def lab_sf_login(req):
    d = req.data()
    if not (d.get("username") == "wiener" and d.get("password") == "peter"):
        raise HTTPError(401, "Invalid credentials")
    sid = req.cookies.get("sid")  # VULN: adopt client-supplied sid instead of rotating
    if not sid:
        sid = "server-" + hashlib.md5(str(time.time()).encode()).hexdigest()[:8]
    req.cookie("sid", sid)
    return {"authenticated": True, "sid": sid, "adopted_client_sid": bool(req.cookies.get("sid"))}
@route("GET", "/api/lab/session-fixation/whoami", "Whoami (session fixation lab)", tag="lab", doc=False)
def lab_sf_whoami(req):
    sid = req.cookies.get("sid", "")
    if sid.startswith("attacker-"):  # the student fixed a known sid and it was adopted
        mark_solved(student_name(req), "session-fixation")
        return {"sid": sid, "authenticated": True, "flag": FLAG("session-fixation"), "solved": True}
    return {"sid": sid, "authenticated": bool(sid)}

# ---- A07 no-mfa ----
@route("POST", "/api/lab/no-mfa/login", "Login (no-MFA lab)", tag="lab", doc=False, body={"username": "maria", "password": "pw"})
def lab_mfa_login(req):
    return {"token": "mfa-pending-but-usable", "mfa_required": True,
            "note": "MFA is required but this token already works on protected endpoints."}
@route("POST", "/api/lab/no-mfa/transfer", "Protected transfer (no-MFA lab)", tag="lab", doc=False)
def lab_mfa_transfer(req):
    authz = req.headers.get("Authorization", "")
    if "mfa-pending-but-usable" in authz or req.data().get("token") == "mfa-pending-but-usable":
        mark_solved(student_name(req), "no-mfa")  # VULN: no MFA enforcement
        return {"transfer": "ok", "flag": FLAG("no-mfa"), "solved": True}
    raise HTTPError(401, "Need the login token")

# ---- A08 insecure-deser ----
@route("POST", "/api/lab/insecure-deser/save", "Save cart (deser lab)", tag="lab", doc=False, body={"item": "x"})
def lab_deser_save(req):
    d = req.data()
    data = {"item": d.get("item", "x"), "role": "user"}
    token = base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    return {"token": token, "note": "This token has NO signature. Restore trusts it."}
@route("POST", "/api/lab/insecure-deser/restore", "Restore cart (deser lab)", tag="lab", doc=False, body={"token": "..."})
def lab_deser_restore(req):
    tok = str(req.data().get("token", ""))
    try:
        data = json.loads(_unb64u(tok))
    except Exception:
        raise HTTPError(400, "Malformed token")
    out = {"restored": data}
    if str(data.get("role")) == "admin" or data.get("admin") is True:  # VULN: trusted, no integrity
        mark_solved(student_name(req), "insecure-deser"); out["flag"] = FLAG("insecure-deser"); out["solved"] = True
    return out

# ---- A08 client-trust ----
@route("POST", "/api/lab/client-trust/checkout", "Checkout (client trust lab)", tag="lab", doc=False, body={"item": "tv", "price": 999})
def lab_client_trust(req):
    d = req.data()
    try:
        price = float(d.get("price"))
    except (TypeError, ValueError):
        raise HTTPError(400, "price must be numeric")
    out = {"item": d.get("item"), "charged": price}  # VULN: trusts client price
    if price <= 0:
        mark_solved(student_name(req), "client-trust"); out["flag"] = FLAG("client-trust"); out["solved"] = True
    return out

# ---- A09 log-injection ----
@route("POST", "/api/lab/log-injection/event", "Client event (log injection lab)", tag="lab", doc=False, body={"event": "x"})
def lab_loginj(req):
    event = str(req.data().get("event", ""))
    crlf = "\n" in event or "\r" in event
    out = {"logged": True, "crlf_detected": crlf}
    if crlf:  # VULN: unsanitised log write
        mark_solved(student_name(req), "log-injection"); out["flag"] = FLAG("log-injection"); out["solved"] = True
    return out

# ---- A10 stacktrace-leak ----
@route("GET", "/api/lab/stacktrace-leak/divide", "Divide (stack trace lab)", tag="lab", doc=False)
def lab_stack(req):
    a = req.query.get("a", "1"); b = req.query.get("b", "1")
    try:
        res = float(a) / float(b)
        return {"result": res}
    except ZeroDivisionError:
        # VULN: verbose trace leaks the flag in context
        raise HTTPError(500, "ZeroDivisionError: float division by zero",
                        trace=["divide(a,b)", "float(a)/float(b)"], context={"flag": FLAG("stacktrace-leak")})

# ---- A10 rollback-fail ----
@route("POST", "/api/lab/rollback-fail/pay", "Payment (rollback lab)", tag="lab", doc=False, body={"amount": 50, "fail_after_debit": True})
def lab_rollback(req):
    s = student_name(req)
    d = req.data()
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (s, "rollback-fail", "debit", "debited", now()))
    if d.get("fail_after_debit", True):  # VULN: credit never happens, no rollback
        raise HTTPError(502, "Simulated gateway timeout after debit", state="debited_not_credited")
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (s, "rollback-fail", "credit", "credited", now()))
    return {"status": "completed"}
@route("GET", "/api/lab/rollback-fail/reconcile", "Reconcile (rollback lab)", tag="lab", doc=False)
def lab_rollback_rec(req):
    s = student_name(req)
    debits = db.one("SELECT COUNT(*) AS n FROM challenge_events WHERE student=? AND challenge_id='rollback-fail' AND kind='debit'", (s,))["n"]
    credits = db.one("SELECT COUNT(*) AS n FROM challenge_events WHERE student=? AND challenge_id='rollback-fail' AND kind='credit'", (s,))["n"]
    inconsistent = debits > credits
    out = {"debits": debits, "credits": credits, "inconsistent": inconsistent}
    if inconsistent:
        mark_solved(s, "rollback-fail"); out["flag"] = FLAG("rollback-fail"); out["solved"] = True
    return out
