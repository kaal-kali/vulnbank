"""A09:2025 Security Logging and Alerting Failures: dedicated demonstration endpoints.
(Silent failed logins, unlogged privilege/transaction changes and log forging already
live in core_auth.py / core_banking.py / security.audit.)"""
from .. import config, db
from ..framework import jr, route, text
from ..security import audit, auth, now


@route("POST", "/api/logs/client-event", "Client-side event sink (trusted blindly)", tag="logging", body={"event": "x"})
def client_event(req):
    d = req.data()
    # VULN[A09-08] client-supplied text written to the log verbatim: CRLF/ANSI/format-string log injection
    # e.g. event="fake line\\n2025-01-01T00:00:00 actor=admin action=login_ok detail=forged"
    audit("client", "client_event", str(d.get("event", "")))
    return {"logged": True}


@route("GET", "/api/logs/raw", "Raw log tail (debug)", tag="logging", doc=False)
def raw_logs(req):
    # VULN[A09-08]/[A02-05] unauthenticated; forged lines are indistinguishable from genuine ones
    try:
        return text(open(config.LOG_FILE).read())
    except OSError:
        return text("")


@route("GET", "/api/logs/failed-logins", "Failed login counters", tag="logging")
def failed_logins(req):
    auth(req, "manager", "admin")
    rows = db.q("SELECT email, failed_logins FROM users WHERE failed_logins > 0")
    # VULN[A09-01]/[A09-10] counters exist but nothing reads them automatically or raises an alert
    return {"accounts": rows, "alerting_configured": False}


@route("GET", "/api/logs/retention-policy", "Log retention policy", tag="logging")
def retention(req):
    # VULN[A09-06] inadequate retention: last N lines / 100 DB rows only, no archive, no WORM storage
    return {"app_log_lines_kept": config.LOG_RETENTION_LINES, "audit_log_rows_kept": 100, "archived": False}
