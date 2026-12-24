// Minimal fake DOM sufficient to exercise mini-react.js + app.js logic in Node,
// used only for local smoke-testing since this sandbox has no browser/jsdom access.
class FakeNode {
  constructor() { this.children = []; this.parentNode = null; this.__listeners = {}; }
  appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter((x) => x !== c); }
  addEventListener(ev, fn) { (this.__listeners[ev] = this.__listeners[ev] || []).push(fn); }
  removeEventListener(ev, fn) { if (this.__listeners[ev]) this.__listeners[ev] = this.__listeners[ev].filter((f) => f !== fn); }
  dispatch(ev, payload) { (this.__listeners[ev] || []).forEach((f) => f(payload)); }
  set innerHTML(v) { this._html = v; this.children = []; }
  get innerHTML() { return this._html || ""; }
  textContent_() { return this.children.map((c) => (c instanceof FakeText ? c.text : c.textContent_())).join(""); }
}
class FakeText extends FakeNode { constructor(t) { super(); this.text = t; } }
class FakeElement extends FakeNode {
  constructor(tag) { super(); this.tagName = tag; this.attrs = {}; this.style = {}; this.className = ""; }
  setAttribute(k, v) { this.attrs[k] = v; }
  removeAttribute(k) { delete this.attrs[k]; }
  getAttribute(k) { return this.attrs[k]; }
}

function install() {
  global.document = {
    createElement: (tag) => new FakeElement(tag),
    createTextNode: (t) => new FakeText(t),
    createComment: (t) => new FakeText("<!--" + t + "-->"),
    getElementById: () => global.__root,
  };
  global.window = global;
  global.localStorage = (() => {
    const store = {};
    return {
      getItem: (k) => (k in store ? store[k] : null),
      setItem: (k, v) => (store[k] = String(v)),
      removeItem: (k) => delete store[k],
    };
  })();
  global.location = { hash: "" };
  global.__listeners = {};
  global.addEventListener = (ev, fn) => (global.__listeners[ev] = global.__listeners[ev] || []).push(fn);
  global.__root = new FakeElement("div");
}

module.exports = { FakeElement, FakeText, install };
