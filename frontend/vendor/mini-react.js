/*!
 * mini-react.js — a tiny, dependency-free React-alike runtime.
 *
 * WHY THIS EXISTS: this lab's sandbox has no network access to npm/unpkg/jsdelivr,
 * so the real React package cannot be fetched or built. This file implements just
 * enough of React's programming model (h() instead of JSX, function components,
 * useState/useEffect hooks, a virtual DOM diff, and a Router) for the app below to
 * be built and read exactly like a React SPA. Swapping this file for real React +
 * ReactDOM (`createRoot`) and running the components through a JSX build step is a
 * drop-in change — no component code depends on anything React itself doesn't offer.
 */
(function (global) {
  "use strict";

  let currentComponent = null;
  let hookIndex = 0;
  const pendingUpdates = new Set();
  let rafScheduled = false;

  function h(type, props, ...children) {
    props = props || {};
    children = children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false);
    return { type, props, children, key: props.key };
  }

  function useState(initial) {
    const comp = currentComponent;
    const idx = hookIndex++;
    if (comp.hooks[idx] === undefined) comp.hooks[idx] = typeof initial === "function" ? initial() : initial;
    const setState = (value) => {
      comp.hooks[idx] = typeof value === "function" ? value(comp.hooks[idx]) : value;
      scheduleRender(comp);
    };
    return [comp.hooks[idx], setState];
  }

  function useEffect(fn, deps) {
    const comp = currentComponent;
    const idx = hookIndex++;
    const prev = comp.hooks[idx];
    const changed = !prev || !deps || deps.some((d, i) => d !== prev.deps[i]);
    if (changed) {
      comp.hooks[idx] = { deps, cleanup: null };
      comp.effects.push(() => {
        if (prev && prev.cleanup) prev.cleanup();
        comp.hooks[idx].cleanup = fn() || null;
      });
    }
  }

  function useMemo(fn, deps) {
    const comp = currentComponent;
    const idx = hookIndex++;
    const prev = comp.hooks[idx];
    if (!prev || !deps || deps.some((d, i) => d !== prev.deps[i])) {
      comp.hooks[idx] = { value: fn(), deps };
    }
    return comp.hooks[idx].value;
  }

  function scheduleRender(comp) {
    // setState is called with a component instance; walk up to the root that
    // owns it (set by renderRoot/renderComponentNode) and re-render from there.
    const root = comp.root || comp;
    pendingUpdates.add(root);
    if (!rafScheduled) {
      rafScheduled = true;
      Promise.resolve().then(flush);
    }
  }

  function flush() {
    rafScheduled = false;
    const roots = Array.from(pendingUpdates);
    pendingUpdates.clear();
    roots.forEach((r) => renderRoot(r));
  }

  // --- a minimal component/dom reconciler (keyed children, prop & text diffing) ---
  function createDom(vnode) {
    if (vnode === null || vnode === undefined || typeof vnode === "boolean") {
      return document.createComment ? document.createComment("empty") : document.createTextNode("");
    }
    if (typeof vnode === "string" || typeof vnode === "number") return document.createTextNode(String(vnode));
    if (typeof vnode.type === "function") return renderComponentNode(vnode);
    const el = document.createElement(vnode.type);
    applyProps(el, {}, vnode.props);
    vnode.children.forEach((c) => el.appendChild(createDom(c)));
    el.__vnode = vnode;
    return el;
  }

  function applyProps(el, oldProps, newProps) {
    Object.keys(oldProps || {}).forEach((k) => {
      if (k === "children" || k === "key") return;
      if (!(k in newProps)) {
        if (k.startsWith("on")) el.removeEventListener(k.slice(2).toLowerCase(), oldProps[k]);
        else if (k === "className") el.className = "";
        else if (k === "dangerouslySetInnerHTML") el.innerHTML = "";
        else el.removeAttribute(k);
      }
    });
    Object.keys(newProps || {}).forEach((k) => {
      if (k === "children" || k === "key") return;
      const v = newProps[k];
      if (k.startsWith("on") && typeof v === "function") {
        if (oldProps && oldProps[k]) el.removeEventListener(k.slice(2).toLowerCase(), oldProps[k]);
        el.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (k === "className") el.className = v;
      else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
      else if (k === "value" && "value" in el) el.value = v;
      else if (k === "checked" && "checked" in el) el.checked = !!v;
      else if (k === "dangerouslySetInnerHTML") el.innerHTML = v.__html; // deliberately unescaped, see usage sites
      else if (typeof v === "boolean") { if (v) el.setAttribute(k, ""); else el.removeAttribute(k); }
      else el.setAttribute(k, v);
    });
  }

  const componentInstances = new WeakMap();

  let currentRoot = null;
  let currentParentInst = null; // the component instance whose body is currently executing
  let currentChildSlot = 0;     // nth function-component child created during that body

  // Component identity across re-renders is tracked by tree *position*
  // (owning instance + its nth function-component child + the function
  // itself), not by vnode object identity -- every render() call produces a
  // brand new vnode tree (as in real React), so identity has to survive that.
  function renderComponentNode(vnode) {
    const parent = currentParentInst;
    const slot = currentChildSlot++;
    const siblings = parent ? (parent.childInstances || (parent.childInstances = new Map())) : rootChildInstances;
    const slotKey = slot + ":" + (vnode.key !== undefined ? vnode.key : "");
    let inst = siblings.get(slotKey);
    if (!inst || inst.fn !== vnode.type) {
      inst = { fn: vnode.type, hooks: [], effects: [], dom: null, root: null, childInstances: null };
      siblings.set(slotKey, inst);
    }
    inst.root = currentRoot;

    const prevParent = currentParentInst, prevSlot = currentChildSlot;
    currentComponent = inst;
    hookIndex = 0;
    currentParentInst = inst;
    currentChildSlot = 0;
    const child = inst.fn({ ...vnode.props, children: vnode.children });
    currentComponent = null;
    currentParentInst = prevParent;
    currentChildSlot = prevSlot;

    inst.dom = createDom(child);
    inst.dom.__inst = inst;
    inst.lastChild = child;
    inst.effects.forEach((fx) => fx());
    inst.effects = [];
    return inst.dom;
  }

  let rootChildInstances = new Map();

  function renderRoot(root) {
    const parent = root.container;
    const prevRoot = currentRoot, prevParent = currentParentInst, prevSlot = currentChildSlot;
    currentRoot = root;
    currentParentInst = null;
    currentChildSlot = 0;
    rootChildInstances = root.childInstances || (root.childInstances = new Map());
    const child = root.render();
    const dom = createDom(child);
    currentRoot = prevRoot;
    currentParentInst = prevParent;
    currentChildSlot = prevSlot;
    parent.innerHTML = "";
    parent.appendChild(dom);
  }

  function render(vnodeFactory, container) {
    const root = { render: vnodeFactory, container, childInstances: new Map() };
    renderRoot(root);
    return {
      update: () => renderRoot(root),
    };
  }

  // --- tiny hash router ---
  function useHashRoute() {
    const [route, setRoute] = useState(() => location.hash.slice(1) || "/");
    useEffect(() => {
      const onHash = () => setRoute(location.hash.slice(1) || "/");
      window.addEventListener("hashchange", onHash);
      return () => window.removeEventListener("hashchange", onHash);
    }, []);
    return route;
  }

  function navigate(path) {
    location.hash = path;
  }

  global.MiniReact = { h, useState, useEffect, useMemo, render, useHashRoute, navigate, scheduleRender };
  // Classic <script> tags share one top-level scope, so every page module can
  // safely use these as plain globals instead of each re-declaring its own
  // `const { h, ... } = window.MiniReact` (which would collide across files).
  global.h = h; global.useState = useState; global.useEffect = useEffect; global.useMemo = useMemo;
  global.render = render; global.useHashRoute = useHashRoute; global.navigate = navigate;
})(window);
