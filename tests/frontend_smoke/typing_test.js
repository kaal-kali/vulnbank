// Regression test for the "only first character accepted, input loses focus" bug.
//
// The bug was: the reconciler rebuilt the whole DOM subtree on every setState, so
// each keystroke replaced the <input> element and focus/caret were lost. This test
// renders a controlled input + a controlled textarea inside a parent that also holds
// other state, types several characters into each, and asserts:
//   1. the SAME DOM element instance survives across re-renders (focus preserved),
//   2. every typed character is accumulated (continuous typing works),
//   3. the element still has focus after the last keystroke.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { install, activeElement } = require("./fakedom");

install();
let FAILED = 0;
function assert(cond, msg) { if (!cond) { console.error("FAIL:", msg); FAILED++; } else { console.log("ok:", msg); } }

const FRONTEND = path.join(__dirname, "..", "..", "frontend");
const ctx = vm.createContext(global);
vm.runInContext(fs.readFileSync(path.join(FRONTEND, "vendor/mini-react.js"), "utf8"), ctx, { filename: "mini-react.js" });

const { h, useState, render } = global.MiniReact;

// A realistic controlled form: a parent that re-renders on each keystroke (state
// lives in the parent, exactly the pattern used across the app's pages).
function Form() {
  const [name, setName] = useState("");
  const [notes, setNotes] = useState("");
  const [count, setCount] = useState(0); // extra sibling state to force parent re-renders
  return h("div", null,
    h("h2", null, "typed name: " + name + " (" + count + ")"),
    h("input", { id: "name", value: name, onInput: (e) => { setName(e.target.value); setCount((c) => c + 1); } }),
    h("textarea", { id: "notes", value: notes, onInput: (e) => setNotes(e.target.value) }),
    h("button", { onClick: () => setCount((c) => c + 1) }, "inc"),
  );
}

const root = global.__root;
render(() => h(Form, {}), root);

function findById(node, id) {
  if (node.attrs && node.attrs.id === id) return node;
  for (const c of node.childNodes || []) { const r = findById(c, id); if (r) return r; }
  return null;
}

async function tick() { await Promise.resolve(); await Promise.resolve(); }

(async () => {
  const input = findById(root, "name");
  assert(!!input, "input element mounted");
  input.focus();
  const original = input;

  // type "alice" one character at a time, flushing the microtask queue (setState) between each
  for (const ch of "alice") {
    input.type(ch);          // appends to value + fires input event
    await tick();            // let the scheduled re-render run (the moment the old bug struck)
  }
  const after = findById(root, "name");
  assert(after === original, "SAME input element instance reused across re-renders (focus not lost)");
  assert(activeElement() === original, "input still has focus after typing 5 characters");
  assert(after.value === "alice", "all characters accumulated, got: " + JSON.stringify(after.value));

  // textarea continuous typing
  const ta = findById(root, "notes");
  ta.focus();
  for (const ch of "hello world") { ta.type(ch); await tick(); }
  assert(findById(root, "notes") === ta, "SAME textarea element reused");
  assert(activeElement() === ta, "textarea still focused after typing");
  assert(ta.value === "hello world", "textarea accumulated full text, got: " + JSON.stringify(ta.value));

  if (FAILED) { console.error(`\nTYPING REGRESSION TEST FAILED (${FAILED})`); process.exit(1); }
  console.log("\nTYPING REGRESSION TEST PASSED");
})();
