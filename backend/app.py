"""VulnBank application entrypoint. Wires modules, static file serving, OpenAPI
document and the lab reset control.

!!! INTENTIONALLY VULNERABLE. Local educational / authorized-testing use only.
"""
import importlib
import mimetypes
import os
import sys

from . import config, db
from .framework import HTTPError, Response, dispatch, jr, route, serve, text
from .security import audit

MODULE_NAMES = [
    # labs-only build: the hands-on challenge engine is self-contained.
    # (The former banking + OWASP-reference modules were removed; their code
    # lives in git history / earlier branches if ever needed.)
    "challenge_api", "challenge_labs",
]
for _m in MODULE_NAMES:
    importlib.import_module(f".modules.{_m}", __package__)


def static_handler(req):
    if req.method != "GET":
        return None
    rel = req.path.lstrip("/") or "index.html"
    path = os.path.normpath(os.path.join(config.FRONTEND_DIR, rel))
    if not path.startswith(os.path.realpath(config.FRONTEND_DIR)):
        path = os.path.join(config.FRONTEND_DIR, "index.html")
    if os.path.isdir(path):
        path = os.path.join(path, "index.html")
    if not os.path.isfile(path):
        if "." not in os.path.basename(rel):   # SPA client-side routing fallback
            path = os.path.join(config.FRONTEND_DIR, "index.html")
        else:
            return None
    ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
    with open(path, "rb") as f:
        return Response(f.read(), 200, ctype)


@route("GET", "/api/openapi.json", "OpenAPI 3.0 document", tag="meta")
def openapi(req):
    from .framework import ROUTES
    paths = {}
    for r in ROUTES:
        if not r["doc"]:
            continue
        p = r["pattern"]
        for name in ("id", "name"):
            p = p.replace(f"<int:{name}>", "{" + name + "}").replace(f"<{name}>", "{" + name + "}")
        entry = paths.setdefault(p, {})
        op = {"summary": r["summary"], "tags": [r["tag"]], "responses": {"200": {"description": "OK"}}}
        params = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}}
                  for n in __import__("re").findall(r"<(?:int:)?(\w+)>", r["pattern"])]
        if params:
            op["parameters"] = params
        if r["body"]:
            op["requestBody"] = {"content": {"application/json": {"schema": {"example": r["body"]}}}}
        entry[r["method"].lower()] = op
    return {"openapi": "3.0.3", "info": {"title": "VulnBank API", "version": config.APP_VERSION,
            "description": "INTENTIONALLY VULNERABLE lab API. See /vulnerabilities for the full index."},
            "paths": paths}


@route("GET", "/api/health", "Health check", tag="meta")
def health(req):
    return {"status": "ok", "app": "VulnBank", "version": config.APP_VERSION, "warning": config.BANNER}


@route("POST", "/api/lab/reset", "Reset the lab database and files to the seed state", tag="meta")
def lab_reset(req):
    from . import seed
    seed.reset()
    audit("lab", "reset", "Lab database and files reset to seed state")
    return {"message": "Lab reset to initial seed state"}


@route("GET", "/api/lab/status", "Lab status", tag="meta")
def lab_status(req):
    return {"app": "VulnBank", "intentionally_vulnerable": True, "database": "postgresql" if db.IS_PG else "sqlite",
            "warning": config.BANNER}


def main():
    os.makedirs(config.DATA_DIR, exist_ok=True)
    if not db.exists():
        from . import seed
        print("No existing database found, seeding VulnBank lab data...", flush=True)
        seed.reset()
    srv = serve(config.BIND_HOST, config.PORT)
    print(f"{config.BANNER}\nVulnBank Academy listening on http://{config.BIND_HOST}:{config.PORT}", flush=True)
    print("Open the hands-on labs at the URL above.", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
