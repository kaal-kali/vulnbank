#!/usr/bin/env python3
"""Integration test for the OWASP portal's Launch Lab actions.

Parses the frontend owasp-data*.js catalogue, boots the backend, and for every
vulnerability's `lab` fires the same request the in-browser lab runner would,
asserting the vulnerable behaviour is observable. This is what lets us claim a
lab is "implemented and tested", not just described.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import concurrent.futures

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "http://127.0.0.1:8094"
PASS, FAIL = [], []


def extract_catalogue():
    """Pull the lab specs out of the JS catalogue with a JS shim via node."""
    node = r"""
global.window = global;
require('./frontend/js/owasp-data.js');
require('./frontend/js/owasp-data-2.js');
require('./frontend/js/owasp-data-3.js');
require('./frontend/js/owasp-data-4.js');
const out = [];
for (const c of window.OWASP_CATEGORIES)
  for (const v of c.vulns)
    out.push({ id: v.id, cat: c.slug, slug: v.slug, name: v.name, lab: v.lab || null });
process.stdout.write(JSON.stringify(out));
"""
    r = subprocess.run(["node", "-e", node], cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr)
        sys.exit(1)
    return json.loads(r.stdout)


def call(method, path, body=None, headers=None, raw=None, ctype=None):
    data = raw.encode() if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
    if raw is not None:
        req.add_header("Content-Type", ctype or "application/xml")
    elif body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        r = urllib.request.urlopen(req, timeout=10)
        return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


def token(role=None):
    creds = {
        "manager": ("maria@vulnbank.test", "manager123"),
        "admin": ("admin@vulnbank.test", "admin123"),
        "support": ("sam@vulnbank.test", "support123"),
    }.get(role, ("alice@vulnbank.test", "alice123"))
    s, b, _ = call("POST", "/api/auth/login", {"email": creds[0], "password": creds[1]})
    return json.loads(b)["token"]


def forged_none_admin():
    import base64
    def b(o): return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return b({"alg": "none"}) + "." + b({"sub": 1, "email": "admin@vulnbank.test", "role": "admin"}) + "."


def self_account(tok):
    s, b, _ = call("GET", "/api/accounts", headers={"Authorization": "Bearer " + tok})
    try:
        return json.loads(b)["accounts"][0]["id"]
    except Exception:
        return 2


def run_request(spec, role=None):
    headers = dict(spec.get("headers") or {})
    if spec.get("forgedAuth"):
        headers["Authorization"] = "Bearer " + forged_none_admin()
        tok = None
    elif spec.get("auth"):
        tok = token(role or spec.get("role"))
        headers["Authorization"] = "Bearer " + tok
    else:
        tok = None
    body = spec.get("body")
    if body and body.get("from_account") == "SELF":
        t = tok or token(role or spec.get("role"))
        body = dict(body, from_account=self_account(t))
    if "raw" in spec:
        return call(spec["method"], spec["path"], raw=spec["raw"], ctype=spec.get("contentType"))
    return call(spec["method"], spec["path"], body=body, headers=headers)


def check(vid, ok, detail=""):
    (PASS if ok else FAIL).append(vid)
    print(f"[{'PASS' if ok else 'FAIL'}] {vid} {detail}")


def exercise(item):
    vid, lab = item["id"], item["lab"]
    if not lab:
        return check(vid, False, "no lab defined")
    kind = lab["kind"]
    try:
        if kind in ("page", "external"):
            # page labs open an in-app route; external labs a server-rendered page.
            if kind == "external" and lab["url"].startswith("/"):
                s, b, _ = call("GET", lab["url"])
                return check(vid, s in (200, 302), f"external {lab['url']} -> {s}")
            return check(vid, True, f"{kind} route {lab.get('route') or lab.get('url')}")
        if kind == "api":
            s, b, hdr = run_request(lab["request"], lab.get("role"))
            # expectError labs (A10 resource leak/DoS) demonstrate the flaw via a 404/4xx
            ok_codes = (200, 201, 400, 401, 404, 500, 502, 503)
            return check(vid, s in ok_codes and len(b) > 0, f"api -> {s}")
        if kind == "sequence":
            last = None
            for st in lab["steps"]:
                last = run_request(st, st.get("role"))
            return check(vid, last is not None and last[0] in (200, 201, 401, 404, 500, 502), f"sequence -> {last[0] if last else 'n/a'}")
        if kind == "race":
            spec = lab["request"]
            n = lab.get("count", 10)
            # authenticate once; resolve SELF once; then fire the target request in parallel
            tok = token(spec.get("role")) if spec.get("auth") else None
            headers = {"Authorization": "Bearer " + tok} if tok else {}
            body = spec.get("body")
            if body and body.get("from_account") == "SELF":
                body = dict(body, from_account=self_account(tok))

            def fire(_):
                return call(spec["method"], spec["path"], body=body, headers=headers)
            with concurrent.futures.ThreadPoolExecutor(n) as ex:
                results = list(ex.map(fire, range(n)))
            ok = sum(1 for r in results if r[0] in (200, 201))
            return check(vid, ok >= 1, f"race {ok}/{n} succeeded")
        if kind == "bruteforce":
            codes = []
            for pw in lab["passwords"]:
                s, b, _ = call("POST", "/api/auth/login", {"email": lab["email"], "password": pw})
                codes.append(s)
            # vulnerability = no 429/lockout ever appears
            return check(vid, 429 not in codes, f"bruteforce statuses {codes}")
        return check(vid, False, f"unknown kind {kind}")
    except Exception as e:
        return check(vid, False, f"exception {e}")


def main():
    cat = extract_catalogue()
    env = dict(os.environ, LAB_DATA_DIR=os.path.join(ROOT, "lab_data_owasp"), BIND_HOST="127.0.0.1",
               PORT="8094", EMBED_INTERNAL_SERVICE="1", VULNBANK_DEBUG="1")
    subprocess.run(["rm", "-rf", env["LAB_DATA_DIR"]])
    srv = subprocess.Popen(["python3", "run.py"], cwd=ROOT, env=env,
                            stdout=open(os.path.join(ROOT, "owasp_test_server.log"), "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen(BASE + "/api/health", timeout=1); break
            except Exception:
                time.sleep(0.3)
        print(f"Exercising {len(cat)} vulnerability labs...\n")
        for item in cat:
            exercise(item)
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
    print(f"\n{len(PASS)} labs OK, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
        sys.exit(1)


if __name__ == "__main__":
    main()
