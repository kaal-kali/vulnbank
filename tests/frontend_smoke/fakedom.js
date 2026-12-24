// Minimal but faithful fake DOM to exercise mini-react.js + the app in Node
// (this sandbox has no browser/jsdom). It models ordered children,
// insertBefore/nextSibling, text nodeValue, input value/checked, event dispatch,
// and focus tracking so we can regression-test the "typing keeps focus" fix.

let FOCUSED = null;

class FakeNode {
  constructor() { this.childNodes = []; this.parentNode = null; this.__listeners = {}; }
  get children() { return this.childNodes.filter((c) => c instanceof FakeElement); }
  appendChild(c) {
    if (c.parentNode) c.parentNode.removeChild(c);
    c.parentNode = this; this.childNodes.push(c); return c;
  }
  insertBefore(c, ref) {
    if (c.parentNode) c.parentNode.removeChild(c);
    c.parentNode = this;
    if (ref == null) { this.childNodes.push(c); return c; }
    const i = this.childNodes.indexOf(ref);
    if (i < 0) this.childNodes.push(c); else this.childNodes.splice(i, 0, c);
    return c;
  }
  removeChild(c) { const i = this.childNodes.indexOf(c); if (i >= 0) this.childNodes.splice(i, 1); c.parentNode = null; return c; }
  get nextSibling() { if (!this.parentNode) return null; const s = this.parentNode.childNodes; return s[s.indexOf(this) + 1] || null; }
  get firstChild() { return this.childNodes[0] || null; }
  addEventListener(ev, fn) { (this.__listeners[ev] = this.__listeners[ev] || []).push(fn); }
  removeEventListener(ev, fn) { if (this.__listeners[ev]) this.__listeners[ev] = this.__listeners[ev].filter((f) => f !== fn); }
  dispatchEvent(ev, payload) {
    const list = this.__listeners[ev] || [];
    const e = Object.assign({ target: this, currentTarget: this, preventDefault() {}, stopPropagation() {} }, payload);
    list.forEach((f) => f(e));
    return e;
  }
  textContent_() { return this.childNodes.map((c) => (c instanceof FakeText ? String(c.nodeValue) : c.textContent_())).join(""); }
}

class FakeText extends FakeNode { constructor(t) { super(); this.nodeValue = t == null ? "" : String(t); } }
class FakeComment extends FakeNode { constructor(t) { super(); this.nodeValue = t; } }

class FakeElement extends FakeNode {
  constructor(tag) {
    super();
    this.tagName = (tag || "div").toUpperCase();
    this.attrs = {}; this.style = {}; this._className = "";
    this.value = ""; this.checked = false; this.__html = undefined;
  }
  set className(v) { this._className = v; this.attrs.class = v; }
  get className() { return this._className; }
  set innerHTML(v) { this._html = v; this.childNodes = []; }
  get innerHTML() { return this._html || ""; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  getAttribute(k) { return this.attrs[k] != null ? this.attrs[k] : null; }
  focus() { FOCUSED = this; }
  blur() { if (FOCUSED === this) FOCUSED = null; }
  // simulate a user typing one character: append to value, fire input event
  type(ch) {
    FOCUSED = this;
    this.value = (this.value || "") + ch;
    this.dispatchEvent("input", { target: this });
  }
}

function install() {
  FOCUSED = null;
  global.document = {
    createElement: (tag) => new FakeElement(tag),
    createTextNode: (t) => new FakeText(t),
    createComment: (t) => new FakeComment(t),
    getElementById: () => global.__root,
    get activeElement() { return FOCUSED; },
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
  global.prompt = () => null;
  global.__listeners = {};
  global.addEventListener = (ev, fn) => (global.__listeners[ev] = global.__listeners[ev] || []).push(fn);
  global.removeEventListener = (ev, fn) => { if (global.__listeners[ev]) global.__listeners[ev] = global.__listeners[ev].filter((f) => f !== fn); };
  global.__root = new FakeElement("div");
}

function activeElement() { return FOCUSED; }
function setFocus(el) { FOCUSED = el; }

module.exports = { FakeElement, FakeText, FakeComment, install, activeElement, setFocus };
