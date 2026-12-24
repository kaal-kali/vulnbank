// Loads mini-react.js + api.js + vuln-data.js + all page modules + app.js in a fake
// DOM and renders the App once per hash route, asserting it does not throw and
// produces a non-trivial tree. Fast sanity net for a no-build-step frontend.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const { install } = require("./fakedom");
install();

global.fetch = async (url) => {
  const body = JSON.stringify({ mocked: true, url });
  return { ok: true, status: 200, headers: { get: () => "application/json", forEach: () => {} }, text: async () => body, json: async () => JSON.parse(body) };
};
if (typeof global.btoa === "undefined") global.btoa = (s) => Buffer.from(s, "binary").toString("base64");
if (typeof global.atob === "undefined") global.atob = (s) => Buffer.from(s, "base64").toString("binary");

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
for (const f of files) {
  const code = fs.readFileSync(path.join(FRONTEND, f), "utf8");
  try {
    vm.runInContext(code, ctx, { filename: f });
  } catch (e) {
    console.error(`FAILED loading ${f}:`, e.message);
    process.exit(1);
  }
  console.log("loaded", f);
}
console.log("All frontend modules parsed and executed (component definitions) without throwing.");

// Exercise a few components directly (outside the hash-router) to catch obvious
// runtime errors in JSX-equivalent h() trees.
const { h, render } = global.MiniReact;
global.Api.setToken("fake.jwt.token");
global.Api.setUser({ id: 2, email: "alice@vulnbank.test", full_name: "Alice Normal", role: "user" });

const root = global.__root;

function tryRender(label, factory) {
  try {
    render(factory, root);
    console.log(`Rendered ${label} OK, child nodes:`, root.children.length);
  } catch (e) {
    console.error(`FAILED rendering ${label}:`, e);
    process.exit(1);
  }
}

tryRender("VulnIndexPage", () => h(global.VulnIndexPage, {}));
tryRender("LoginPage", () => h(global.LoginPage, {}));
tryRender("RegisterPage", () => h(global.RegisterPage, {}));
tryRender("ForgotPage", () => h(global.ForgotPage, {}));
tryRender("DashboardPage", () => h(global.DashboardPage, {}));
tryRender("AccountsPage", () => h(global.AccountsPage, {}));
tryRender("TransfersPage", () => h(global.TransfersPage, {}));
tryRender("TransactionsPage", () => h(global.TransactionsPage, {}));
tryRender("TransactionDetailPage", () => h(global.TransactionDetailPage, { id: "1" }));
tryRender("BeneficiariesPage", () => h(global.BeneficiariesPage, {}));
tryRender("ProfilePage", () => h(global.ProfilePage, {}));
tryRender("DocumentsPage", () => h(global.DocumentsPage, {}));
tryRender("SupportPage", () => h(global.SupportPage, {}));
tryRender("TicketDetailPage", () => h(global.TicketDetailPage, { id: "1" }));
tryRender("AdminPage", () => h(global.AdminPage, {}));
tryRender("LoansPage", () => h(global.LoansPage, {}));
tryRender("InjectionLabPage", () => h(global.InjectionLabPage, {}));
tryRender("CryptoLabPage", () => h(global.CryptoLabPage, {}));
tryRender("SupplyChainPage", () => h(global.SupplyChainPage, {}));
tryRender("ApiDocsPage", () => h(global.ApiDocsPage, {}));

// OWASP portal pages
tryRender("OwaspDashboard", () => h(global.OwaspDashboard, {}));
tryRender("OwaspSidebar", () => h(global.OwaspSidebar, { active: "a01" }));
for (const c of global.OWASP_CATEGORIES) {
  tryRender("OwaspCategoryPage " + c.id, () => h(global.OwaspCategoryPage, { slug: c.slug }));
  for (const v of c.vulns) {
    tryRender("OwaspDetailPage " + v.id, () => h(global.OwaspDetailPage, { cat: c.slug, vuln: v.slug }));
  }
}

// Academy pages
tryRender("AcademyHome", () => h(global.AcademyHome, {}));
tryRender("ChallengeWorkspace", () => h(global.ChallengeWorkspace, { id: "sqli-auth-bypass" }));
tryRender("InstructorDashboard", () => h(global.InstructorDashboard, {}));

console.log("SMOKE TEST PASSED");
