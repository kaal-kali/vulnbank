"""A05:2025 Injection: SQLi (error/blind/union already in core_*), NoSQLi, OS command
injection (simulated), LDAP injection (simulated), SSTI, XXE (simulated), ORM injection, XSS.
"""
import re
import time
import xml.etree.ElementTree as ET

from .. import db
from ..framework import HTTPError, html, jr, route, text
from ..security import auth, md5
from ..simulators import ldap_search, nosql_find, render_template, sim_shell


# ------------------------------------------------------------------ SQL injection (dedicated playground)
@route("GET", "/api/injection/sql/lookup", "Look up an account by nickname (vulnerable demo)", tag="injection")
def sql_lookup(req):
    nick = req.query.get("nickname", "")
    # VULN[A05-01] classic string-built SQL, UNION-friendly, returns full rows including password hash
    sql = f"SELECT id, email, full_name, role, password FROM users WHERE full_name LIKE '%{nick}%'"
    try:
        return {"results": db.q(sql), "query": sql}
    except Exception as e:
        raise HTTPError(500, "query failed", database_error=str(e), query=sql)


@route("GET", "/api/injection/sql/blind", "True/false existence check (blind SQLi demo)", tag="injection")
def sql_blind(req):
    uid = req.query.get("id", "1")
    # VULN[A05-02] classic boolean-blind injection point; also vulnerable to time-based via SLEEP/randomblob
    sql = f"SELECT 1 FROM users WHERE id = {uid}"
    t0 = time.time()
    try:
        rows = db.q(sql)
    except Exception as e:
        raise HTTPError(500, "query failed", database_error=str(e))
    return {"found": bool(rows), "elapsed_ms": round((time.time() - t0) * 1000, 1)}


# ------------------------------------------------------------------ NoSQL injection
@route("POST", "/api/injection/nosql/login", "NoSQL-backed login demo (separate from main auth)", tag="injection",
       body={"username": "admin", "password": {"$ne": "x"}})
def nosql_login(req):
    d = req.data()
    # VULN[A05-04] operators from the request body are passed straight into the query
    # e.g. {"username": "admin", "password": {"$ne": "nope"}} authenticates without the password
    q = {"username": d.get("username", ""), "password": d.get("password", "")}
    rows = nosql_find(q)
    if rows:
        return {"authenticated": True, "user": {k: v for k, v in rows[0].items() if k != "password"}}
    raise HTTPError(401, "Invalid credentials")


@route("GET", "/api/injection/nosql/search", "NoSQL search demo", tag="injection")
def nosql_search(req):
    import json
    raw = req.query.get("filter", '{"role":"customer"}')
    try:
        q = json.loads(raw)
    except Exception as e:
        raise HTTPError(400, "Invalid filter JSON", detail=str(e))
    return {"results": nosql_find(q)}  # VULN[A05-04] arbitrary operators ($or, $regex, ...) accepted from the client


# ------------------------------------------------------------------ OS command injection (sandboxed simulator)
@route("POST", "/api/injection/ping", "Diagnostic: ping a host (sandboxed simulator)", tag="injection",
       body={"host": "10.0.0.5"})
def ping(req):
    auth(req)
    host = str(req.data().get("host", ""))
    # VULN[A05-05] host is concatenated into a shell command string; metacharacters are not filtered.
    # Execution happens only inside sim_shell() (no real process is spawned).
    cmd = f"ping -c 1 {host}"
    return {"command": cmd, "output": sim_shell(cmd)}


# ------------------------------------------------------------------ LDAP injection (simulated directory)
@route("GET", "/api/injection/ldap/lookup", "Directory lookup by uid (simulated LDAP)", tag="injection")
def ldap_lookup(req):
    uid = req.query.get("uid", "alice")
    # VULN[A05-06] filter built by concatenation: uid=*)(|(uid=* bypasses the intended single-entry match
    filt = f"(&(uid={uid})(ou=customers))"
    try:
        rows = ldap_search(filt)
    except ValueError as e:
        raise HTTPError(400, "LDAP filter error", detail=str(e), filter=filt)
    return {"filter": filt, "results": rows}


# ------------------------------------------------------------------ Server-Side Template Injection
@route("POST", "/api/injection/render", "Render a statement greeting template", tag="injection",
       body={"template": "Hello {{ name }}, balance {{ balance }}"})
def render(req):
    d = req.data()
    ctx = {"name": d.get("name", "Customer"), "balance": d.get("balance", 0), "config": {"jwt_secret": "secret123"}}
    # VULN[A05-07] user-supplied template string is rendered server-side (SSTI); sandboxed evaluator
    # still leaks app context via attribute/dict access (e.g. {{ config.jwt_secret }})
    out = render_template(str(d.get("template", "")), ctx)
    return {"rendered": out}


# ------------------------------------------------------------------ XXE (simulated parser)
@route("POST", "/api/injection/xml/parse", "Parse an XML payment notification", tag="injection", doc=True)
def xml_parse(req):
    raw = req.body.decode("utf-8", "replace")
    # VULN[A05-10] DOCTYPE/ENTITY declarations are expanded by a naive preprocessor before the XML
    # parser runs, simulating a classic XXE-vulnerable parser without touching the real filesystem.
    entities = dict(re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', raw))
    resolved = raw
    from ..simulators import VFS
    for name, uri in entities.items():
        value = VFS.get(uri.replace("file://", ""), f"[unresolved external entity: {uri}]")
        resolved = resolved.replace(f"&{name};", value)
    try:
        # strip the (already-expanded) DOCTYPE internal subset non-greedily up to its closing '>'
        safe_xml = re.sub(r"<!DOCTYPE\b.*?\]>", "", resolved, flags=re.S)
        safe_xml = re.sub(r"<!DOCTYPE\b[^\[>]*>", "", safe_xml)  # DOCTYPE with no internal subset
        root = ET.fromstring(safe_xml)
        amount = root.findtext(".//amount", "?")
        note = root.findtext(".//note", "")
    except ET.ParseError as e:
        raise HTTPError(400, "XML parse error", detail=str(e), resolved=resolved)
    return {"amount": amount, "note": note, "entities_resolved": entities, "resolved_xml": resolved}


# ------------------------------------------------------------------ ORM injection
@route("GET", "/api/injection/orm/filter", "ORM-style dynamic filter demo", tag="injection")
def orm_filter(req):
    field = req.query.get("field", "role")
    value = req.query.get("value", "user")
    # VULN[A05-11] "ORM" convenience layer interpolates the field name directly into SQL
    # (mirrors real-world raw .filter(f"{field} = '{value}'") misuse of query builders)
    sql = f"SELECT id, email, role FROM users WHERE {field} = '{value}'"
    try:
        return {"query": sql, "results": db.q(sql)}
    except Exception as e:
        raise HTTPError(500, "ORM filter failed", database_error=str(e), query=sql)


# ------------------------------------------------------------------ XSS demo endpoints
@route("GET", "/api/injection/xss/comment", "Public guestbook (stored XSS)", tag="injection")
def xss_list(req):
    rows = db.q("SELECT id, subject AS author, message AS comment FROM support_tickets WHERE subject LIKE 'GUESTBOOK:%'")
    return {"comments": rows}


@route("POST", "/api/injection/xss/comment", "Post to the public guestbook (stored XSS)", tag="injection",
       body={"author": "visitor", "comment": "<script>alert(1)</script>"})
def xss_post(req):
    d = req.data()
    # VULN[A05-09] stored XSS: comment is rendered unescaped by the guestbook page below
    cid = db.insert("INSERT INTO support_tickets (user_id,subject,message,status,created_at) VALUES (0,?,?,?,?)",
                    (f"GUESTBOOK:{d.get('author','visitor')}", d.get("comment", ""), "guestbook", "now"))
    return {"id": cid}, 201


@route("GET", "/guestbook", "Guestbook page (renders comments unescaped)", doc=False, tag="web")
def guestbook_page(req):
    rows = db.q("SELECT subject, message FROM support_tickets WHERE subject LIKE 'GUESTBOOK:%' ORDER BY id DESC")
    items = "".join(f"<li><b>{r['subject'][10:]}</b>: {r['message']}</li>" for r in rows)  # VULN[A05-09] no HTML-escaping
    return html(f"<html><body><h2>VulnBank Public Guestbook</h2><ul>{items}</ul>"
                f"<form method=post action='/api/injection/xss/comment' onsubmit='return false'></form></body></html>")


@route("GET", "/dom-demo", "DOM-based XSS demo page", doc=False, tag="web")
def dom_demo(req):
    # VULN[A05-09c] DOM XSS: client JS writes location.hash into innerHTML with no sanitisation
    return html("""<html><body>
<h2>VulnBank statement viewer</h2>
<div id="out"></div>
<script>
  // location.hash (attacker controlled, e.g. #<img src=x onerror=alert(1)>) is rendered via innerHTML
  document.getElementById('out').innerHTML = "Statement note: " + decodeURIComponent(location.hash.slice(1));
</script>
</body></html>""")
