"""A01:2025 Broken Access Control: extra modules (SSRF). Other A01 findings sit in
core_banking.py, core_content.py and security.py (JWT)."""
from ..framework import route
from ..security import auth
from ..simulators import fetch_lab_url


@route("POST", "/api/documents/import-url", "Import a statement from a URL", tag="documents",
       body={"url": "http://internal-service:9100/"})
def import_url(req):
    auth(req)
    url = req.data().get("url", "")
    # VULN[A01-08] SSRF: user-controlled URL fetched by the server with no allow-list or
    # internal-range blocking; the simulated internal service answers (no real network).
    status, body = fetch_lab_url(url)
    return {"fetched": url, "status": status, "body": body}
