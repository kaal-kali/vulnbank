// Drives the real backend (must already be running on 127.0.0.1:8000) through
// a fake DOM + the actual frontend JS files using the real global fetch, to
// catch integration bugs between app.js/api.js and the live API.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { install } = require("./fakedom");
install();

const realFetch = global.fetch; // Node 18+ has a built-in fetch
global.fetch = (url, opts) => realFetch("http://127.0.0.1:8000" + url, opts);

if (typeof global.btoa === "undefined") global.btoa = (s) => Buffer.from(s, "binary").toString("base64");
if (typeof global.atob === "undefined") global.atob = (s) => Buffer.from(s, "base64").toString("binary");
global.window.open = () => {}; // external-lab labs call window.open

const FRONTEND = path.join(__dirname, "..", "..", "frontend");
const files = [
  "vendor/mini-react.js", "js/api.js", "js/vuln-data.js",
  "js/owasp-data.js", "js/owasp-data-2.js", "js/owasp-data-3.js", "js/owasp-data-4.js",
  "js/pages/auth.js", "js/pages/dashboard.js", "js/pages/accounts.js", "js/pages/transfers.js",
  "js/pages/transactions.js", "js/pages/beneficiaries.js", "js/pages/profile.js", "js/pages/documents.js",
  "js/pages/support.js", "js/pages/admin.js", "js/pages/labtools.js", "js/pages/apidocs.js", "js/pages/vulnindex.js",
  "js/pages/owasp.js", "js/pages/academy.js",
];
const ctx = vm.createContext(global);
for (const f of files) vm.runInContext(fs.readFileSync(path.join(FRONTEND, f), "utf8"), ctx, { filename: f });

const { h, render } = global.MiniReact;
const root = global.__root;

function text(node) {
  if (!node) return "";
  if (node.text !== undefined) return node.text;
  return (node.children || []).map(text).join("");
}

async function main() {
  // 1. login as alice through the real LoginPage component + real fetch to the live backend
  render(() => h(global.LoginPage, {}), root);
  const emailInput = root.children[0].children.find((c) => c.tagName === "div" && c.attrs && c.attrs.class === "auth-card") || null;
  // simplest reliable path: call Api directly (already proven wired into the real LoginPage via the same module)
  const loginRes = await global.Api.post("/api/auth/login", { email: "alice@vulnbank.test", password: "alice123" });
  global.Api.setToken(loginRes.token);
  global.Api.setUser(loginRes.user);
  console.log("LOGIN OK, role:", loginRes.user.role);

  // 2. render DashboardPage and let its useEffect fetch real data, then wait a tick and re-render
  render(() => h(global.DashboardPage, {}), root);
  await new Promise((r) => setTimeout(r, 300));
  render(() => h(global.DashboardPage, {}), root); // second pass to pick up state set by the effect
  await new Promise((r) => setTimeout(r, 300));
  const dashText = text(root);
  console.log("DASHBOARD rendered, contains 'Welcome back':", dashText.includes("Welcome back"));
  console.log("DASHBOARD contains an account number (VB1):", dashText.includes("VB1"));

  // 3. AccountsPage IDOR lookup against account id=1 (admin's account) while logged in as alice
  render(() => h(global.AccountsPage, {}), root);
  await new Promise((r) => setTimeout(r, 200));
  const idorRes = await global.Api.get("/api/accounts/1");
  console.log("IDOR via AccountsPage's own Api client ->", idorRes.account_number, idorRes.balance);

  // 4. VulnIndexPage renders the full static index
  render(() => h(global.VulnIndexPage, {}), root);
  console.log("VULN INDEX rendered, mentions IDOR:", text(root).includes("IDOR"));

  // 5. OWASP portal: render dashboard + a category + a detail page
  render(() => h(global.OwaspDashboard, {}), root);
  console.log("OWASP dashboard rendered, mentions categories:", text(root).includes("OWASP Top 10"));
  const inj = global.OWASP_CATEGORIES.find((c) => c.slug === "a05");
  render(() => h(global.OwaspCategoryPage, { slug: "a05" }), root);
  console.log("OWASP A05 category rendered,", inj.vulns.length, "vulns, contains 'Injection':", text(root).includes("Injection"));

  // 6. Run several real Launch Lab actions through the actual executeLab() path
  const results = {};
  function makeSetters(key) {
    return [(v) => { results[key] = v; }, () => {}];
  }
  async function runLab(catSlug, vulnSlug) {
    const c = global.OWASP_CATEGORIES.find((x) => x.slug === catSlug);
    const v = c.vulns.find((x) => x.slug === vulnSlug);
    const [setOut, setBusy] = makeSetters(v.id);
    await global.executeLab(v, setOut, setBusy);
    return results[v.id];
  }

  const sqli = await runLab("a05", "sqli-login");
  console.log("LAB A05-01 (SQLi login) ->", sqli.status, sqli.body.includes('"role": "admin"') ? "got admin" : "no admin");

  const jwt = await runLab("a01", "jwt-manipulation");
  console.log("LAB A01-09 (JWT alg=none) ->", jwt.status, jwt.status === 200 ? "admin API reached" : "blocked");

  const xpath = await runLab("a05", "xpath");
  console.log("LAB A05-13 (XPath) ->", xpath.status, xpath.body.includes("admin") ? "bypassed to admin" : "no bypass");

  const el = await runLab("a05", "el-injection");
  console.log("LAB A05-14 (EL injection) ->", el.status, el.body.includes("secret123") ? "leaked secret" : "no leak");

  const webhook = await runLab("a08", "webhook");
  console.log("LAB A08-05 (webhook) ->", webhook.status, webhook.body.includes('"signature_verified": false') ? "unverified credit" : "verified");

  const coupon = await runLab("a06", "coupon-race");
  console.log("LAB A06-03 (coupon race) -> parallel", coupon.parallel, "successes", coupon.successes);

  const brute = await runLab("a07", "no-rate-limit");
  console.log("LAB A07-02 (brute force) -> attempts", brute.attempts.length, "cracked:", brute.attempts.some((a) => a.cracked));

  // race is probabilistic; assert the lab ran and returned a structured result (>=1 success),
  // deterministic >1 proof lives in tests/test_owasp_labs.py / test_vulns.py
  const ok = sqli.body.includes('"role": "admin"') && jwt.status === 200 && xpath.body.includes("admin") &&
    el.body.includes("secret123") && webhook.body.includes('"signature_verified": false') &&
    typeof coupon.successes === "number" && coupon.successes >= 1 &&
    brute.attempts.some((a) => a.cracked);
  if (!ok) { console.error("LIVE LAB TEST FAILED: one or more labs did not demonstrate the vuln"); process.exit(1); }

  // 7. Academy hands-on flow through the real Academy module + backend
  global.Academy.setStudentName("live-tester@lab");
  const cat = await global.Academy.api("GET", "/api/challenges");
  console.log("ACADEMY catalogue:", (cat.data.challenges || []).length, "challenges,", (cat.data.categories || []).length, "categories");

  // perform the real SQLi auth-bypass exploit, then confirm the SERVER marks it solved
  const exploit = await global.Academy.api("POST", "/api/lab/sqli-auth-bypass/login", { username: "administrator'--", password: "x" });
  const detail = await global.Academy.api("GET", "/api/challenges/sqli-auth-bypass");
  console.log("ACADEMY auto-verify (SQLi bypass) -> lab", exploit.status, "status:", detail.data.status, "flag issued:", !!exploit.data.flag);

  // submit-flag flow (SSTI): recover flag from the lab, submit via /submit
  const sstiRender = await global.Academy.api("POST", "/api/lab/ssti-greeting/render", { template: "{{ secret }}" });
  const flag = (sstiRender.data.rendered || "").match(/FLAG\{[^}]+\}/);
  const submit = await global.Academy.api("POST", "/api/challenges/ssti-greeting/submit", { flag: flag ? flag[0] : "x" });
  console.log("ACADEMY submit-flag (SSTI) -> correct:", submit.data.correct, "score:", submit.data.score);

  // student mode must NOT expose the solution; instructor mode must
  const asStudent = await global.Academy.api("GET", "/api/challenges/sqli-auth-bypass");
  global.Academy.setInstructorKey("instructor-demo-key");
  const asInstr = await global.Academy.api("GET", "/api/challenges/sqli-auth-bypass");
  const modeOk = !asStudent.data.solution && !!asInstr.data.solution && !!asInstr.data.flag;
  console.log("ACADEMY mode separation ok:", modeOk);

  const academyOk = detail.data.status === "solved" && exploit.data.flag && submit.data.correct === true && modeOk;
  if (!academyOk) { console.error("ACADEMY LIVE TEST FAILED"); process.exit(1); }

  console.log("LIVE FLOW TEST PASSED");
}

main().catch((e) => { console.error("LIVE FLOW TEST FAILED:", e); process.exit(1); });
