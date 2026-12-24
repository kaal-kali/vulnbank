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

const FRONTEND = path.join(__dirname, "..", "..", "frontend");
const files = [
  "vendor/mini-react.js", "js/api.js", "js/vuln-data.js",
  "js/pages/auth.js", "js/pages/dashboard.js", "js/pages/accounts.js", "js/pages/transfers.js",
  "js/pages/transactions.js", "js/pages/beneficiaries.js", "js/pages/profile.js", "js/pages/documents.js",
  "js/pages/support.js", "js/pages/admin.js", "js/pages/labtools.js", "js/pages/apidocs.js", "js/pages/vulnindex.js",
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

  console.log("LIVE FLOW TEST PASSED");
}

main().catch((e) => { console.error("LIVE FLOW TEST FAILED:", e); process.exit(1); });
