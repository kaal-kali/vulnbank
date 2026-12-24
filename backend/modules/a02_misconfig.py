"""A02:2025 Security Misconfiguration: debug/test endpoints, directory listing, unnecessary methods."""
import os
import platform
import sys

from .. import config, db
from ..framework import HTTPError, Response, html, jr, route, text
from ..security import cfg


@route("GET", "/debug/info", "", doc=False, tag="debug")
def debug_info(req):
    # VULN[A02-04] debug endpoint, no authentication, reveals simulated configuration
    return {"app": "VulnBank", "debug": config.DEBUG, "python": sys.version, "platform": platform.platform(),
            "cwd": os.getcwd(), "env": {k: v for k, v in os.environ.items() if k.startswith(("VULNBANK", "DATABASE", "LAB"))},
            "database_url": config.DATABASE_URL, "jwt_secret": config.JWT_SECRET, "aes_key": config.AES_KEY.decode(),
            "webhook_secret": config.WEBHOOK_SECRET, "admin_api_key": config.ADMIN_API_KEY,
            "data_dir": config.DATA_DIR, "routes": len(__import__("backend.framework", fromlist=["ROUTES"]).ROUTES)}


@route("GET", "/api/debug/routes", "", doc=False, tag="debug")
def debug_routes(req):
    from ..framework import ROUTES
    return {"routes": [{"method": r["method"], "path": r["pattern"], "documented": r["doc"]} for r in ROUTES]}


@route("GET", "/api/test/users", "", doc=False, tag="debug")
def test_users(req):
    # VULN[A02-05] leftover test endpoint: dumps every user including password hashes
    return {"users": db.q("SELECT id,email,password,role FROM users")}


@route("POST", "/api/test/echo", "", doc=False, tag="debug")
def test_echo(req):
    return {"headers": dict(req.headers.items()), "query": req.query, "body": req.body.decode("utf-8", "replace"),
            "cookies": req.cookies}


@route("GET", "/api/test/error", "", doc=False, tag="debug")
def test_error(req):
    raise RuntimeError("Intentional test exception from /api/test/error")  # VULN[A02-03] stack trace sample


@route("GET", "/files/", "Public file listing", doc=False, tag="web")
def files_index(req):
    # VULN[A02-06] directory listing enabled; the folder also holds files it should not
    names = sorted(os.listdir(config.PUBLIC_DIR))
    rows = "".join(f"<li><a href='/files/{n}'>{n}</a></li>" for n in names)
    return html(f"<html><body><h1>Index of /files/</h1><ul>{rows}</ul></body></html>")


@route("GET", "/files/<name>", "", doc=False, tag="web")
def files_get(req, name):
    path = os.path.join(config.PUBLIC_DIR, os.path.basename(name))
    if not os.path.isfile(path):
        raise HTTPError(404, "No such file")
    return text(open(path).read())


@route("PUT", "/files/<name>", "", doc=False, tag="web")
def files_put(req, name):
    # VULN[A02-09] unnecessary HTTP method: anonymous upload into the public folder
    with open(os.path.join(config.PUBLIC_DIR, os.path.basename(name)), "wb") as f:
        f.write(req.body)
    return jr({"stored": name}, 201)


@route("DELETE", "/files/<name>", "", doc=False, tag="web")
def files_delete(req, name):
    p = os.path.join(config.PUBLIC_DIR, os.path.basename(name))
    if os.path.isfile(p):
        os.remove(p)  # VULN[A02-09] anonymous delete
    return {"deleted": name}
