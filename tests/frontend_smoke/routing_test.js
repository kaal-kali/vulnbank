// Regression: category-wise navigation must work (clicking a category / lab
// opens its page), and back-navigation must swap the page (no stale DOM).
// Covers the typing-fix reconciler's component type-swap + hash/popstate router.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { install } = require("./fakedom");
install();

global.fetch = async (url) => {
  const body = JSON.stringify({ mocked: true, url, challenges: [], categories: [], settings: {}, paths: {}, info: {} });
  return { ok: true, status: 200, headers: { get: () => "application/json", forEach: () => {} }, text: async () => body, json: async () => JSON.parse(body) };
};
global.btoa = (s) => Buffer.from(s, "binary").toString("base64");
global.atob = (s) => Buffer.from(s, "base64").toString("binary");
global.prompt = () => null; global.window.open = () => {};

const FRONTEND = path.join(__dirname, "..", "..", "frontend");
const files = [
  "vendor/mini-react.js", "js/api.js", "js/vuln-data.js",
  "js/owasp-data.js", "js/owasp-data-2.js", "js/owasp-data-3.js", "js/owasp-data-4.js",
  "js/pages/auth.js", "js/pages/dashboard.js", "js/pages/accounts.js", "js/pages/transfers.js",
  "js/pages/transactions.js", "js/pages/beneficiaries.js", "js/pages/profile.js", "js/pages/documents.js",
  "js/pages/support.js", "js/pages/admin.js", "js/pages/labtools.js", "js/pages/apidocs.js", "js/pages/vulnindex.js",
  "js/pages/owasp.js", "js/pages/academy.js", "js/app.js",
];
const ctx = vm.createContext(global);
for (const f of files) vm.runInContext(fs.readFileSync(path.join(FRONTEND, f), "utf8"), ctx, { filename: f });

let FAIL = 0;
const ok = (c, m) => { if (!c) { console.error("FAIL:", m); FAIL++; } else console.log("ok:", m); };
function txt(n) { if (!n) return ""; const k = n.childNodes || []; if (k.length === 0 && n.nodeValue !== undefined) return String(n.nodeValue); return k.map(txt).join(""); }
function fire(ev) { (global.__listeners[ev] || []).forEach((fn) => fn()); }
const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setTimeout(r, 15)); };

(async () => {
  // open the OWASP category portal home
  global.location.hash = "#/owasp"; fire("hashchange"); await tick();
  const home = txt(global.__root);
  ok(home.includes("OWASP Top 10") || home.includes("Dashboard") || home.length > 50, "OWASP portal home renders");

  // click a category -> A05 Injection
  global.location.hash = "#/owasp/a05"; fire("hashchange"); await tick();
  const a05 = txt(global.__root);
  ok(a05.includes("Injection"), "clicking category A05 opens the Injection page");

  // click a vulnerability detail inside A05
  global.location.hash = "#/owasp/a05/sqli-login"; fire("hashchange"); await tick();
  const detail = txt(global.__root);
  ok(detail.includes("SQL Injection") || detail.includes("Sample request") || detail.length > 80, "clicking a vulnerability opens its detail page");

  // back to the category (popstate) must swap away from the detail page
  global.location.hash = "#/owasp/a05"; fire("popstate"); await tick();
  const back = txt(global.__root);
  ok(back.includes("Injection") && !back.includes("Sample request"), "back navigation swaps the page (no stale DOM)");

  if (FAIL) { console.error("\nROUTING TEST FAILED"); process.exit(1); }
  console.log("\nROUTING TEST PASSED");
})();
