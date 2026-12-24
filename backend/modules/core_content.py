"""Documents, support tickets, admin console, system config.
Hosts: A01-06,07,11  A05-08,09  A02-10  A09-02,05,06,09"""
import base64
import html as htmllib
import mimetypes
import os
from email.parser import BytesParser
from email.policy import default as email_policy

from .. import config, db
from ..framework import HTTPError, Response, html, jr, route, text
from ..security import audit, auth, cfg, now, safe_user


def lab_confine(path):
    """Safety net, not a vulnerability: nothing outside the lab data dir is ever touched."""
    real = os.path.realpath(path)
    root = os.path.realpath(config.DATA_DIR)
    if real != root and not real.startswith(root + os.sep):
        raise HTTPError(400, "Path is outside the lab sandbox (lab safety guard)")
    return real


def parse_multipart(req):
    ct = req.headers.get("Content-Type") or ""
    msg = BytesParser(policy=email_policy).parsebytes(b"Content-Type: " + ct.encode() + b"\r\n\r\n" + req.body)
    fields = {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        fn = part.get_filename()
        fields[name] = {"filename": fn, "content": part.get_payload(decode=True)} if fn else part.get_content()
    return fields


def serve_file(path, name):
    ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
    with open(path, "rb") as f:
        # VULN[A05-09] HTML/SVG uploads are served inline from the app origin (stored XSS)
        return Response(f.read(), 200, ctype, [("Content-Disposition", f'inline; filename="{os.path.basename(name)}"')])


# ------------------------------------------------------------------ documents
@route("GET", "/api/documents", "My documents", tag="documents")
def docs(req):
    u = auth(req)
    return {"documents": db.q("SELECT * FROM documents WHERE user_id=?", (u["id"],))}


@route("POST", "/api/documents/upload", "Upload a document (multipart or JSON)", tag="documents",
       body={"filename": "note.txt", "content": "hello"})
def upload(req):
    u = auth(req)
    if "multipart/form-data" in (req.headers.get("Content-Type") or ""):
        f = parse_multipart(req).get("file")
        if not isinstance(f, dict):
            raise HTTPError(400, "multipart field 'file' required")
        filename, content = f["filename"], f["content"]
    else:
        d = req.data()
        filename = d.get("filename", "upload.txt")
        content = base64.b64decode(d["content_b64"]) if d.get("content_b64") else str(d.get("content", "")).encode()
    # VULN[A01-07b] filename is not sanitised (path traversal on write, confined to the lab dir)
    # VULN[A05-09] no extension / content-type allow-list, files overwrite each other
    dest = lab_confine(os.path.join(config.UPLOAD_DIR, filename))
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as fh:
        fh.write(content)
    did = db.insert("INSERT INTO documents (user_id,filename,stored_name,uploaded_at) VALUES (?,?,?,?)",
                    (u["id"], os.path.basename(filename), filename, now()))
    return {"id": did, "stored_as": filename}, 201


@route("GET", "/api/documents/download", "Download a document by file name", tag="documents")
def download(req):
    auth(req)
    name = req.query.get("file", "")
    # VULN[A01-07] path traversal: join() without normalisation, no basename(), no allow-list
    path = lab_confine(os.path.join(config.UPLOAD_DIR, name))
    if not os.path.isfile(path):
        raise HTTPError(404, "File not found", path=path)  # also leaks the absolute path (A02-03)
    return serve_file(path, name)


@route("GET", "/api/documents/<int:id>", "Download a document by id", tag="documents")
def download_id(req, id):
    auth(req)
    # VULN[A01-11] missing object ownership validation on documents
    row = db.one("SELECT * FROM documents WHERE id=?", (id,))
    if not row:
        raise HTTPError(404, "Document not found")
    return serve_file(lab_confine(os.path.join(config.UPLOAD_DIR, row["stored_name"])), row["filename"])


# ------------------------------------------------------------------ support
@route("POST", "/api/support/tickets", "Open a support ticket", tag="support",
       body={"subject": "Help", "message": "I need help"})
def ticket_new(req):
    u = auth(req)
    d = req.data()
    # VULN[A05-09] subject/message stored raw; agents' console renders them with innerHTML
    tid = db.insert("INSERT INTO support_tickets (user_id,subject,message,status,created_at) VALUES (?,?,?,?,?)",
                    (u["id"], d.get("subject", ""), d.get("message", ""), "open", now()))
    return {"id": tid}, 201


@route("GET", "/api/support/tickets", "List tickets (own, or all for staff)", tag="support")
def ticket_list(req):
    u = auth(req)
    if u["role"] in ("support", "manager", "admin"):
        return {"tickets": db.q("SELECT * FROM support_tickets ORDER BY id DESC")}
    return {"tickets": db.q("SELECT * FROM support_tickets WHERE user_id=? ORDER BY id DESC", (u["id"],))}


@route("GET", "/api/support/tickets/<int:id>", "Get a ticket", tag="support")
def ticket_get(req, id):
    auth(req)  # VULN[A01-02b] IDOR on tickets (contain other customers' personal data)
    row = db.one("SELECT * FROM support_tickets WHERE id=?", (id,))
    if not row:
        raise HTTPError(404, "Ticket not found")
    return row


@route("POST", "/api/support/tickets/<int:id>/reply", "Reply to a ticket (staff)", tag="support", body={"reply": "Fixed"})
def ticket_reply(req, id):
    auth(req)  # VULN[A01-10b] should require role support; any user can answer / close tickets
    d = req.data()
    db.ex("UPDATE support_tickets SET reply=?, status=? WHERE id=?", (d.get("reply", ""), d.get("status", "answered"), id))
    return db.one("SELECT * FROM support_tickets WHERE id=?", (id,))


# ------------------------------------------------------------------ search page (reflected XSS)
@route("GET", "/search", "Server-rendered search page", doc=False, tag="web")
def search_page(req):
    q = req.query.get("q", "")
    # VULN[A05-08] reflected XSS: q is echoed into HTML without encoding
    return html(f"<!doctype html><html><head><title>Search</title></head><body style='font-family:sans-serif'>"
                f"<h2>Search results for: {q}</h2><p>No public results found.</p><a href='/'>Back to VulnBank</a></body></html>")


# ------------------------------------------------------------------ admin
@route("GET", "/api/admin/users", "List all users (admin console)", tag="admin")
def admin_users(req):
    auth(req)  # VULN[A01-06] only authentication is checked, not the admin role (vertical escalation)
    return {"users": db.q("SELECT id,email,full_name,role,verified,mfa_enabled,failed_logins,created_at FROM users ORDER BY id")}


@route("DELETE", "/api/admin/users/<int:id>", "Delete a user", tag="admin")
def admin_delete_user(req, id):
    auth(req, "admin")
    db.ex("DELETE FROM users WHERE id=?", (id,))
    # VULN[A09-02] administrator actions leave no audit trail
    return {"deleted": id}


@route("GET", "/api/admin/stats", "Dashboard statistics", tag="admin")
def admin_stats(req):
    auth(req, "manager", "admin")
    return {"users": db.one("SELECT COUNT(*) AS n FROM users")["n"],
            "accounts": db.one("SELECT COUNT(*) AS n FROM accounts")["n"],
            "transactions": db.one("SELECT COUNT(*) AS n FROM transactions")["n"],
            "total_balance": db.one("SELECT SUM(balance) AS s FROM accounts")["s"],
            "open_tickets": db.one("SELECT COUNT(*) AS n FROM support_tickets WHERE status='open'")["n"]}


@route("GET", "/api/admin/audit", "Audit log (database)", tag="admin")
def admin_audit(req):
    auth(req, "support", "manager", "admin")
    return {"logs": db.q("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100")}


@route("GET", "/api/admin/logs", "Application log file", tag="admin")
def admin_logs(req):
    auth(req, "manager", "admin")
    try:
        content = open(config.LOG_FILE).read()
    except OSError:
        content = ""
    return text(content)  # VULN[A09-08] forged lines (CRLF injection) are indistinguishable from real ones


@route("GET", "/api/admin/alerts", "Security alerts", tag="admin")
def admin_alerts(req):
    auth(req, "manager", "admin")
    # VULN[A09-05] nothing ever raises an alert: no brute-force, no privilege-change, no anomaly rules
    return {"alerts": [], "rules": [], "note": "No alert rules configured"}


@route("GET", "/api/admin/monitoring", "Monitoring status", tag="admin")
def admin_monitoring(req):
    auth(req, "manager", "admin")
    # VULN[A09-09] no SIEM forwarding, no health probes of security controls
    return {"siem_forwarding": False, "log_retention_lines": config.LOG_RETENTION_LINES, "failed_login_monitoring": False,
            "last_review": None}


@route("PUT", "/api/admin/config", "Update application settings", tag="admin",
       body={"name": "daily_transfer_limit", "value": "5000"})
def admin_set_config(req):
    auth(req, "admin")
    d = req.data()
    if db.one("SELECT name FROM app_config WHERE name=?", (d.get("name"),)):
        db.ex("UPDATE app_config SET value=? WHERE name=?", (str(d.get("value")), d.get("name")))
    else:
        db.ex("INSERT INTO app_config (name,value) VALUES (?,?)", (d.get("name"), str(d.get("value"))))
    return {"ok": True}  # VULN[A09-02] configuration changes not logged


@route("GET", "/api/system/config", "Public system settings", tag="system")
def system_config(req):
    # VULN[A02-10] unauthenticated; returns operational settings and internal secrets
    rows = {r["name"]: r["value"] for r in db.q("SELECT * FROM app_config")}
    return {"settings": rows, "jwt_secret": config.JWT_SECRET, "aes_key": config.AES_KEY.decode(),
            "database_url": config.DATABASE_URL, "admin_api_key": config.ADMIN_API_KEY, "debug": config.DEBUG}
