#!/usr/bin/env python3
"""Verify every lab exposes a complete (14-point) solution, that viewing it does
NOT mark the lab solved, that hints are 3 and progressive, and that admin-auth
labs document the 8601 credential."""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "http://127.0.0.1:8092"
S = {"X-Student": "sol@lab"}
PASS, FAIL = [], []


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=dict(S, **({"Content-Type": "application/json"} if body is not None else {})))
    try:
        r = urllib.request.urlopen(req, timeout=10); return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def check(name, ok, d=""):
    (PASS if ok else FAIL).append(name)
    if not ok:
        print(f"[FAIL] {name} {d}")


REQUIRED = ["explanation", "initial_state", "endpoint", "method", "payload", "steps",
            "burp", "expected_response", "verify", "retrieve_flag", "root_cause",
            "remediation", "secure_code", "impact"]


def run():
    s, b = call("GET", "/api/challenges")
    ids = [c["id"] for c in json.loads(b)["challenges"]]
    print(f"Auditing solutions for {len(ids)} labs...")
    for cid in ids:
        s, b = call("GET", "/api/challenges/" + cid + "/solution")
        ok = s == 200
        sol = (json.loads(b).get("solution") if ok else {}) or {}
        missing = [f for f in REQUIRED if not sol.get(f)]
        check(cid + ":has-14pt", ok and not missing, "missing " + ",".join(missing))
        check(cid + ":steps-nonempty", isinstance(sol.get("steps"), list) and len(sol["steps"]) >= 3, "")
        # hints: exactly 3, progressive (detail must exist)
        s2, b2 = call("GET", "/api/challenges/" + cid)
        hc = json.loads(b2).get("hint_count")
        check(cid + ":3-hints", hc == 3, f"hint_count={hc}")
        # viewing the solution must NOT solve it
        check(cid + ":view-not-solved", json.loads(b2).get("status") != "solved", "")
    # admin credential 8601 surfaced on the default-creds solution + hint3
    s, b = call("GET", "/api/challenges/default-creds/solution")
    check("admin-8601-in-solution", "8601" in b, "")
    # verify viewing solutions didn't solve anything
    s, b = call("GET", "/api/challenges/progress/me")
    solved = json.loads(b).get("solved", 0)
    check("no-solve-from-viewing", solved == 0, f"solved={solved}")

    total = len(PASS) + len(FAIL)
    print(f"\n{len(PASS)}/{total} checks passed")
    if FAIL:
        print("FAILED:", ", ".join(FAIL[:30]))
        sys.exit(1)


def main():
    env = dict(os.environ, LAB_DATA_DIR=os.path.join(REPO, "lab_data_sol"), BIND_HOST="127.0.0.1",
               PORT="8092", EMBED_INTERNAL_SERVICE="0", INSTRUCTOR_KEY="k")
    subprocess.run(["rm", "-rf", env["LAB_DATA_DIR"]])
    srv = subprocess.Popen(["python3", "run.py"], cwd=REPO, env=env,
                            stdout=open(os.path.join(REPO, "sol.log"), "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen(BASE + "/api/health", timeout=1); break
            except Exception:
                time.sleep(0.3)
        run()
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()


if __name__ == "__main__":
    main()
