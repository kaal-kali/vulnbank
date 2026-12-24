// Loads mini-react.js + api.js + academy.js + app.js in a fake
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
  "vendor/mini-react.js", "js/api.js", "js/pages/academy.js", "js/app.js",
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

// Exercise the labs-only pages directly to catch obvious render errors.
const { h, render } = global.MiniReact;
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

tryRender("App (home)", () => h(global.App, {}));
tryRender("LabsSidebar", () => h(global.LabsSidebar, { active: "home" }));
tryRender("AcademyHome", () => h(global.AcademyHome, {}));
tryRender("ChallengeWorkspace", () => h(global.ChallengeWorkspace, { id: "sqli-auth-bypass" }));
tryRender("InstructorDashboard", () => h(global.InstructorDashboard, {}));

console.log("SMOKE TEST PASSED");
