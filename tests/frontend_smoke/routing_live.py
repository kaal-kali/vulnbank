#!/usr/bin/env python3
"""Live category-navigation test: boots the backend, then drives the real
frontend (owasp.js + academy.js + app.js) in a fake DOM against the live API,
simulating a student clicking category A05, opening a lab, and navigating back.
"""
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) if False else os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

NODE = r"""
const fs=require('fs'),path=require('path'),vm=require('vm');
const {install}=require('./tests/frontend_smoke/fakedom.js'); install();
const rf=global.fetch; global.fetch=(u,o)=>rf('http://127.0.0.1:8099'+u,o);
global.btoa=s=>Buffer.from(s,'binary').toString('base64');global.atob=s=>Buffer.from(s,'base64').toString('binary');
global.prompt=()=>null; global.window.open=()=>{};
const files=["vendor/mini-react.js","js/api.js","js/vuln-data.js","js/owasp-data.js","js/owasp-data-2.js","js/owasp-data-3.js","js/owasp-data-4.js","js/pages/auth.js","js/pages/dashboard.js","js/pages/accounts.js","js/pages/transfers.js","js/pages/transactions.js","js/pages/beneficiaries.js","js/pages/profile.js","js/pages/documents.js","js/pages/support.js","js/pages/admin.js","js/pages/labtools.js","js/pages/apidocs.js","js/pages/vulnindex.js","js/pages/owasp.js","js/pages/academy.js","js/app.js"];
const ctx=vm.createContext(global);
for(const f of files) vm.runInContext(fs.readFileSync(path.join('frontend',f),'utf8'),ctx,{filename:f});
function txt(n){if(!n)return"";const k=n.childNodes||[];if(k.length===0&&n.nodeValue!==undefined)return String(n.nodeValue);return k.map(txt).join("");}
function fire(ev){(global.__listeners[ev]||[]).forEach(fn=>fn());}
const tick=async()=>{for(let i=0;i<10;i++)await new Promise(r=>setTimeout(r,25));};
let FAIL=0; const ok=(c,m)=>{if(!c){console.error("FAIL:",m);FAIL++;}else console.log("ok:",m);};
(async()=>{
  global.Academy.setStudentName("routing@lab");
  global.location.hash="#/owasp"; fire("hashchange"); await tick();
  ok(txt(global.__root).includes("Academy")||txt(global.__root).includes("Hands-On"),"portal dashboard renders");
  // click category A05 -> should list real injection labs
  global.location.hash="#/owasp/a05"; fire("hashchange"); await tick();
  const a05=txt(global.__root);
  ok(a05.includes("Injection"),"A05 page shows category name");
  ok(a05.includes("SQL Injection")||a05.includes("XSS"),"A05 page lists real injection labs");
  // sidebar still shows all 10 categories
  ok(a05.includes("A01")&&a05.includes("A10"),"category sidebar still visible (all 10)");
  // click a lab -> workspace opens, sidebar stays
  global.location.hash="#/lab/sqli-auth-bypass"; fire("hashchange"); await tick();
  const ws=txt(global.__root);
  ok(ws.includes("Submit flag")&&ws.includes("Objective"),"lab workspace opens from category");
  ok(ws.includes("A01")&&ws.includes("A05"),"category sidebar persists while lab open");
  // back to category (popstate)
  global.location.hash="#/owasp/a05"; fire("popstate"); await tick();
  ok(txt(global.__root).includes("Injection")&&!txt(global.__root).includes("Submit flag"),"back nav returns to category (no stale lab)");
  if(FAIL){console.error("\nROUTING LIVE FAILED");process.exit(1);}
  console.log("\nROUTING LIVE PASSED");
})();
"""


def main():
    env = dict(os.environ, LAB_DATA_DIR=os.path.join(REPO, "lab_data_rl"), BIND_HOST="127.0.0.1",
               PORT="8099", EMBED_INTERNAL_SERVICE="0", INSTRUCTOR_KEY="instructor-demo-key")
    subprocess.run(["rm", "-rf", env["LAB_DATA_DIR"]])
    srv = subprocess.Popen(["python3", "run.py"], cwd=REPO, env=env,
                            stdout=open(os.path.join(REPO, "rl.log"), "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen("http://127.0.0.1:8099/api/health", timeout=1); break
            except Exception:
                time.sleep(0.3)
        r = subprocess.run(["node", "-e", NODE], cwd=REPO, capture_output=True, text=True, timeout=60)
        print(r.stdout); print(r.stderr[-2000:] if r.stderr else "")
        sys.exit(r.returncode)
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()


if __name__ == "__main__":
    main()
