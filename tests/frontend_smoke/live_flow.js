// Labs-only live integration: loads the real frontend (mini-react + academy +
// app) in a fake DOM with the real global fetch pointed at a running backend,
// renders the Academy pages, and drives the real Academy module through a
// couple of hands-on exploits end-to-end (auto-verify + submit-flag), asserting
// the SERVER marks the challenges solved and that student/instructor modes
// differ. Requires the backend running on 127.0.0.1:8000.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { install } = require("./fakedom");
install();

const realFetch = global.fetch;
global.fetch = (url, opts) => realFetch("http://127.0.0.1:8000" + url, opts);
if (typeof global.btoa === "undefined") global.btoa = (s) => Buffer.from(s, "binary").toString("base64");
if (typeof global.atob === "undefined") global.atob = (s) => Buffer.from(s, "base64").toString("binary");
global.window.open = () => {};
global.prompt = () => null;

const FRONTEND = path.join(__dirname, "..", "..", "frontend");
const files = ["vendor/mini-react.js", "js/api.js", "js/pages/academy.js", "js/app.js"];
const ctx = vm.createContext(global);
for (const f of files) vm.runInContext(fs.readFileSync(path.join(FRONTEND, f), "utf8"), ctx, { filename: f });

const { h, render } = global.MiniReact;
const root = global.__root;

function text(node) {
  if (!node) return "";
  const kids = node.childNodes || [];
  if (kids.length === 0 && node.nodeValue !== undefined) return String(node.nodeValue);
  return kids.map(text).join("");
}
async function settle(ms) { await new Promise((r) => setTimeout(r, ms || 250)); }

async function main() {
  global.Academy.setStudentName("live-tester@lab");

  // 1. catalogue loads via the real Academy module
  render(() => h(global.AcademyHome, {}), root);
  await settle();
  render(() => h(global.AcademyHome, {}), root);
  const cat = await global.Academy.api("GET", "/api/challenges");
  console.log("ACADEMY catalogue:", (cat.data.challenges || []).length, "challenges,",
    (cat.data.categories || []).length, "categories");

  // 2. auto-verify lab: perform the SQLi auth bypass, server marks it solved
  const exploit = await global.Academy.api("POST", "/api/lab/sqli-auth-bypass/login",
    { username: "administrator'--", password: "x" });
  const detail = await global.Academy.api("GET", "/api/challenges/sqli-auth-bypass");
  console.log("AUTO-VERIFY sqli-auth-bypass -> lab", exploit.status, "status:", detail.data.status,
    "flag issued:", !!exploit.data.flag);

  // 3. submit-flag lab: SSTI - recover the flag, submit it, server validates
  const sstiRender = await global.Academy.api("POST", "/api/lab/ssti-greeting/render", { template: "{{ secret }}" });
  const flag = (sstiRender.data.rendered || "").match(/FLAG\{[^}]+\}/);
  const submit = await global.Academy.api("POST", "/api/challenges/ssti-greeting/submit", { flag: flag ? flag[0] : "x" });
  console.log("SUBMIT-FLAG ssti-greeting -> correct:", submit.data.correct, "score:", submit.data.score);

  // 4. a new-category lab (A08 webhook, auto-verify)
  await global.Academy.api("POST", "/api/lab/integrity-webhook/notify", { event: "payment.succeeded", account: "you", amount: 5000 });
  const wh = await global.Academy.api("GET", "/api/challenges/integrity-webhook");
  console.log("AUTO-VERIFY integrity-webhook -> status:", wh.data.status);

  // 5. render a lab workspace page (the thing that "did nothing" before)
  global.location.hash = "#/lab/sqli-auth-bypass";
  render(() => h(global.App, {}), root);
  for (let i = 0; i < 5; i++) { await settle(200); render(() => h(global.App, {}), root); }
  const wsText = text(root);
  console.log("WORKSPACE renders lab UI:", wsText.includes("Submit flag") && wsText.includes("Objective"));

  // 6. student vs instructor mode separation
  const asStudent = await global.Academy.api("GET", "/api/challenges/sqli-auth-bypass");
  global.Academy.setInstructorKey("instructor-demo-key");
  const asInstr = await global.Academy.api("GET", "/api/challenges/sqli-auth-bypass");
  const modeOk = !asStudent.data.solution && !!asInstr.data.solution && !!asInstr.data.flag;
  console.log("MODE separation ok:", modeOk);

  const ok = (cat.data.challenges || []).length >= 21 &&
    detail.data.status === "solved" && exploit.data.flag &&
    submit.data.correct === true && wh.data.status === "solved" &&
    wsText.includes("Submit flag") && modeOk;
  if (!ok) { console.error("LIVE LABS TEST FAILED"); process.exit(1); }
  console.log("LIVE FLOW TEST PASSED");
}

main().catch((e) => { console.error("LIVE FLOW TEST FAILED:", e); process.exit(1); });
