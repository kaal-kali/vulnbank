"""Minimal HTTP framework on the stdlib (no third-party packages needed).

Deliberate A02 weaknesses live here: no security headers, reflected-origin
CORS with credentials, TRACE enabled, verbose 500s with stack traces.
"""
import json
import re
import sys
import traceback
import urllib.parse
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import config

ROUTES = []


class HTTPError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


class Response:
    def __init__(self, body=b"", status=200, ctype="application/json", headers=None):
        self.body = body.encode() if isinstance(body, str) else body
        self.status, self.ctype, self.headers = status, ctype, headers or []


def _enc(o):
    if isinstance(o, Decimal):
        return float(o)
    if isinstance(o, bytes):
        return o.decode("latin-1")
    return str(o)


def jr(data, status=200, headers=None):
    return Response(json.dumps(data, default=_enc, indent=2), status, "application/json", headers)


def html(text, status=200):
    return Response(text, status, "text/html; charset=utf-8")


def text(t, status=200):
    return Response(t, status, "text/plain; charset=utf-8")


class Request:
    def __init__(self, handler, method, raw_path, headers, body):
        parts = urllib.parse.urlsplit(raw_path)
        self.method = method
        self.raw_path = raw_path
        self.path = urllib.parse.unquote(parts.path)
        self.raw_query = parts.query
        self.query = {k: v[0] for k, v in urllib.parse.parse_qs(parts.query, keep_blank_values=True).items()}
        self.headers = headers
        self.body = body
        self.ip = handler.client_address[0]
        self.cookies = {}
        for c in (headers.get("Cookie") or "").split(";"):
            if "=" in c:
                k, v = c.strip().split("=", 1)
                self.cookies[k] = v
        self.user = None
        self.user_resolved = False
        self.set_cookies = []

    def json(self):
        try:
            v = json.loads(self.body.decode() or "{}")
        except Exception:
            raise HTTPError(400, "Invalid JSON body")
        return v

    def data(self):
        ct = (self.headers.get("Content-Type") or "").lower()
        if "json" in ct or self.body[:1] in (b"{", b"["):
            v = self.json()
            return v if isinstance(v, dict) else {"_": v}
        if "x-www-form-urlencoded" in ct:
            return {k: v[0] for k, v in urllib.parse.parse_qs(self.body.decode(), keep_blank_values=True).items()}
        return {}

    def cookie(self, name, value, flags=""):
        # A02-08: no HttpOnly / Secure / SameSite flags by default
        self.set_cookies.append(f"{name}={value}; Path=/{flags}")


def route(method, pattern, summary="", doc=True, tag="misc", body=None):
    """Register a route. doc=False keeps it out of the OpenAPI document
    (hidden endpoints that testers must discover)."""
    rx, last = "", 0
    for m in re.finditer(r"<(?:(int|path):)?(\w+)>", pattern):
        rx += re.escape(pattern[last:m.start()])
        rx += r"(?P<%s>\d+)" % m.group(2) if m.group(1) == "int" else (
            r"(?P<%s>.+)" % m.group(2) if m.group(1) == "path" else r"(?P<%s>[^/]+)" % m.group(2))
        last = m.end()
    rx += re.escape(pattern[last:])
    cre = re.compile("^" + rx + "$")

    def deco(fn):
        ROUTES.append({"method": method, "pattern": pattern, "re": cre, "fn": fn, "summary": summary or fn.__name__,
                       "doc": doc, "tag": tag, "body": body,
                       "ints": [m.group(1) for m in re.finditer(r"<int:(\w+)>", pattern)]})
        return fn
    return deco


def dispatch(req):
    allowed, matched = [], None
    for r in ROUTES:
        m = r["re"].match(req.path)
        if not m:
            continue
        allowed.append(r["method"])
        if r["method"] == req.method or (req.method == "HEAD" and r["method"] == "GET"):
            matched = (r, m)
            break
    if not matched:
        return None, allowed
    r, m = matched
    kw = m.groupdict()
    for k in r["ints"]:
        kw[k] = int(kw[k])
    return (r, kw), allowed


def _cors(req, resp):
    origin = req.headers.get("Origin")
    if origin:  # A02-02: reflects any origin AND allows credentials
        resp.headers += [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"),
                         ("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS,TRACE"),
                         ("Access-Control-Allow-Headers", req.headers.get("Access-Control-Request-Headers") or "*")]


def handle(req, static_handler):
    try:
        if req.method == "OPTIONS":
            resp = Response(b"", 204)
            resp.headers.append(("Allow", "GET,POST,PUT,PATCH,DELETE,OPTIONS,TRACE,HEAD"))
        elif req.method == "TRACE":  # A02-09 TRACE echoes the request, cookies included
            raw = f"{req.method} {req.raw_path}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in req.headers.items())
            resp = Response(raw, 200, "message/http")
        else:
            found, allowed = dispatch(req)
            if found:
                r, kw = found
                out = r["fn"](req, **kw)
                if isinstance(out, Response):
                    resp = out
                elif isinstance(out, tuple):
                    resp = jr(out[0], out[1])
                else:
                    resp = jr(out)
            else:
                resp = static_handler(req)
                if resp is None:
                    if allowed:
                        resp = jr({"error": "Method not allowed", "allowed": allowed}, 405)
                    else:
                        resp = jr({"error": "Not found", "path": req.path}, 404)
    except HTTPError as e:
        resp = jr({"error": e.message, **e.extra}, e.status)
    except Exception as e:  # A02-03 / A10-01: verbose error + stack trace
        tb = traceback.format_exc()
        sys.stderr.write(tb)
        body = {"error": "Internal Server Error", "exception": f"{type(e).__name__}: {e}"}
        if config.DEBUG:
            body["trace"] = tb.splitlines()
            body["debug"] = {"path": req.path, "query": req.query, "db": config.DATABASE_URL}
        resp = jr(body, 500)
    for c in req.set_cookies:
        resp.headers.append(("Set-Cookie", c))
    _cors(req, resp)
    resp.headers.append(("Server", f"VulnBank/{config.APP_VERSION} Python/{sys.version.split()[0]} (debug)"))
    resp.headers.append(("X-Powered-By", "VulnBank-Lab"))
    resp.headers.append(("X-Lab-Warning", "Intentionally vulnerable application"))
    return resp


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnBank"
    sys_version = ""

    def _serve(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(n, 8 * 1024 * 1024)) if n else b""
        req = Request(self, self.command, self.path, self.headers, body)
        from . import app as appmod
        resp = handle(req, appmod.static_handler)
        self.send_response(resp.status)
        self.send_header("Content-Type", resp.ctype)
        self.send_header("Content-Length", str(len(resp.body)))
        for k, v in resp.headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(resp.body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_TRACE = _serve

    def log_message(self, fmt, *args):
        sys.stdout.write("%s - %s\n" % (self.address_string(), fmt % args))


def serve(host, port):
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer.request_queue_size = 64
    ThreadingHTTPServer.allow_reuse_address = True  # avoid TIME_WAIT bind failures on quick restart
    try:
        srv = ThreadingHTTPServer((host, port), Handler)
    except OSError as e:
        if getattr(e, "errno", None) in (48, 98) or "address already in use" in str(e).lower():
            msg = (f"\n[!] Port {port} is already in use on {host}.\n"
                   f"    Another VulnBank (or app) is probably still running.\n"
                   f"    Fix it one of these ways:\n"
                   f"      1) Free the port:   kill -9 $(lsof -t -i :{port})   # macOS/Linux\n"
                   f"      2) Use another port: PORT={port + 1} python3 run.py\n")
            sys.stderr.write(msg)
            raise SystemExit(1)
        raise
    return srv
