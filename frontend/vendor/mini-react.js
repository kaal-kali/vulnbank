/*!
 * mini-react.js — a tiny, dependency-free React-alike runtime.
 *
 * WHY THIS EXISTS: this lab's sandbox has no network access to npm/unpkg/jsdelivr,
 * so the real React package cannot be fetched or built. This file implements just
 * enough of React's programming model (h() instead of JSX, function components,
 * useState/useEffect/useMemo/useRef hooks, a virtual-DOM diff, and a Router) for the
 * app to be built and read exactly like a React SPA. Swapping this file for real
 * React + ReactDOM is a drop-in change — no component code depends on anything
 * React itself doesn't offer.
 *
 * RECONCILER: unlike a naive "rebuild innerHTML every render" approach, this diffs
 * the new vnode tree against the previously-rendered one and PATCHES existing DOM
 * nodes in place. That means a focused <input> keeps the same DOM element across
 * re-renders, so focus, selection and cursor position survive state updates (the
 * fix for the "only one character then focus lost" bug). Elements are only created
 * or destroyed when the tree structure actually changes (different tag/component or
 * list length), matching React's behaviour.
 */
(function (global) {
  "use strict";

  let currentComponent = null;
  let hookIndex = 0;
  const pendingUpdates = new Set();
  let scheduled = false;

  // ------------------------------------------------------------------ hyperscript
  function h(type, props, ...children) {
    props = props || {};
    children = children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false);
    return { type, props, children, key: props.key };
  }

  // ------------------------------------------------------------------ hooks
  function useState(initial) {
    const comp = currentComponent;
    const idx = hookIndex++;
    if (comp.hooks.length <= idx) comp.hooks[idx] = { value: typeof initial === "function" ? initial() : initial };
    const slot = comp.hooks[idx];
    const setState = (value) => {
      const next = typeof value === "function" ? value(slot.value) : value;
      if (Object.is(next, slot.value)) return; // no-op, avoids needless re-render
      slot.value = next;
      scheduleRender(comp);
    };
    return [slot.value, setState];
  }

  function useRef(initial) {
    const comp = currentComponent;
    const idx = hookIndex++;
    if (comp.hooks.length <= idx) comp.hooks[idx] = { current: initial };
    return comp.hooks[idx];
  }

  function useEffect(fn, deps) {
    const comp = currentComponent;
    const idx = hookIndex++;
    const prev = comp.hooks[idx];
    const changed = !prev || !deps || !prev.deps || deps.length !== prev.deps.length || deps.some((d, i) => !Object.is(d, prev.deps[i]));
    if (comp.hooks.length <= idx || changed) {
      const slot = comp.hooks[idx] || { cleanup: null };
      slot.deps = deps;
      slot.pendingFn = fn;
      comp.hooks[idx] = slot;
      comp.pendingEffects.push(slot);
    }
  }

  function useMemo(fn, deps) {
    const comp = currentComponent;
    const idx = hookIndex++;
    const prev = comp.hooks[idx];
    const changed = !prev || !deps || !prev.deps || deps.some((d, i) => !Object.is(d, prev.deps[i]));
    if (changed) comp.hooks[idx] = { value: fn(), deps };
    return comp.hooks[idx].value;
  }

  function scheduleRender(comp) {
    pendingUpdates.add(comp.root || comp);
    if (!scheduled) {
      scheduled = true;
      Promise.resolve().then(flush);
    }
  }

  function flush() {
    scheduled = false;
    const roots = Array.from(pendingUpdates);
    pendingUpdates.clear();
    roots.forEach((r) => renderRoot(r));
  }

  // ------------------------------------------------------------------ DOM props
  function setProp(el, k, v, old) {
    if (k === "children" || k === "key" || k === "ref") return;
    if (k.startsWith("on") && typeof v === "function") {
      const ev = k.slice(2).toLowerCase();
      if (old) el.removeEventListener(ev, old);
      el.addEventListener(ev, v);
      el.__handlers = el.__handlers || {};
      el.__handlers[k] = v;
    } else if (k === "className") {
      el.className = v == null ? "" : v;
    } else if (k === "style" && typeof v === "object") {
      el.style.cssText = "";
      Object.assign(el.style, v);
    } else if (k === "dangerouslySetInnerHTML") {
      const html = v && v.__html != null ? v.__html : "";
      if (el.__html !== html) { el.innerHTML = html; el.__html = html; } // deliberately unescaped, see usage sites
    } else if (k === "value" && "value" in el) {
      // only write when different, so we never stomp the caret while typing
      if (el.value !== (v == null ? "" : String(v))) el.value = v == null ? "" : v;
    } else if (k === "checked" && "checked" in el) {
      el.checked = !!v;
    } else if (typeof v === "boolean") {
      if (v) el.setAttribute(k, ""); else el.removeAttribute(k);
    } else if (v == null) {
      el.removeAttribute(k);
    } else {
      el.setAttribute(k, v);
    }
  }

  function removeProp(el, k, old) {
    if (k === "children" || k === "key" || k === "ref") return;
    if (k.startsWith("on") && typeof old === "function") {
      el.removeEventListener(k.slice(2).toLowerCase(), old);
      if (el.__handlers) delete el.__handlers[k];
    } else if (k === "className") el.className = "";
    else if (k === "dangerouslySetInnerHTML") { el.innerHTML = ""; el.__html = ""; }
    else if (k === "value" && "value" in el) el.value = "";
    else el.removeAttribute(k);
  }

  function updateProps(el, oldProps, newProps) {
    oldProps = oldProps || {};
    newProps = newProps || {};
    for (const k in oldProps) if (!(k in newProps)) removeProp(el, k, oldProps[k]);
    for (const k in newProps) {
      const nv = newProps[k], ov = oldProps[k];
      if (k.startsWith("on")) { setProp(el, k, nv, ov); continue; }
      if (!Object.is(nv, ov) || k === "value" || k === "checked") setProp(el, k, nv, ov);
    }
  }

  // ------------------------------------------------------------------ vnode<->instance tree
  // A "fiber" is our per-position instance record. It persists across renders at the
  // same tree position (same parent + index + type), which is what lets us patch the
  // existing DOM node instead of recreating it.
  function makeFiber() {
    return { type: null, key: undefined, props: null, dom: null, children: [],
             isComponent: false, hooks: [], pendingEffects: [], effectSlots: [], root: null, rendered: null };
  }

  function createTextDom(v) { return document.createTextNode(v == null ? "" : String(v)); }

  function mountElementDom(vnode) {
    const el = document.createElement(vnode.type);
    updateProps(el, {}, vnode.props);
    if (vnode.props && vnode.props.ref) vnode.props.ref.current = el;
    return el;
  }

  // Reconcile a fiber at a tree position against a new vnode, mutating the DOM.
  // Returns the fiber (same object reused when compatible).
  function reconcile(parentDom, fiber, vnode, root) {
    // normalise primitive/empty vnodes
    const isEmpty = vnode === null || vnode === undefined || typeof vnode === "boolean";
    const isText = typeof vnode === "string" || typeof vnode === "number";

    if (!fiber) fiber = makeFiber();

    // ---- empty ----
    if (isEmpty) {
      if (fiber.type !== "#empty") {
        teardown(fiber, true);
        fiber.type = "#empty"; fiber.isComponent = false; fiber.children = [];
        fiber.dom = document.createComment("empty");
      }
      ensureInDom(parentDom, fiber);
      return fiber;
    }
    // ---- text ----
    if (isText) {
      if (fiber.type !== "#text") {
        teardown(fiber, true);
        fiber.type = "#text"; fiber.isComponent = false; fiber.children = [];
        fiber.dom = createTextDom(vnode);
      } else if (fiber.dom.nodeValue !== String(vnode)) {
        fiber.dom.nodeValue = String(vnode);
      }
      ensureInDom(parentDom, fiber);
      return fiber;
    }
    // ---- component ----
    if (typeof vnode.type === "function") {
      if (fiber.type !== vnode.type || !fiber.isComponent) {
        teardown(fiber, true);  // detach old DOM too: this is a type swap, not an update
        fiber.type = vnode.type; fiber.isComponent = true; fiber.hooks = [];
        fiber.childFiber = null; fiber.dom = null; fiber.children = [];
      }
      fiber.key = vnode.key;
      fiber.root = root;
      const prevComp = currentComponent, prevIdx = hookIndex;
      currentComponent = fiber; hookIndex = 0; fiber.pendingEffects = [];
      const out = vnode.type({ ...vnode.props, children: vnode.children });
      currentComponent = prevComp; hookIndex = prevIdx;

      fiber.childFiber = reconcile(parentDom, fiber.childFiber, out, root);
      fiber.dom = fiber.childFiber.dom; // component's DOM is its rendered child's DOM
      // run effects after the DOM is in place
      for (const slot of fiber.pendingEffects) {
        if (slot.cleanup) { try { slot.cleanup(); } catch (e) {} }
        slot.cleanup = (typeof slot.pendingFn === "function" ? slot.pendingFn() : null) || null;
      }
      fiber.pendingEffects = [];
      return fiber;
    }
    // ---- host element ----
    if (fiber.type !== vnode.type) {
      teardown(fiber, true);  // detach old DOM too: tag changed
      fiber.type = vnode.type; fiber.isComponent = false;
      fiber.dom = mountElementDom(vnode); fiber.props = vnode.props; fiber.children = [];
      ensureInDom(parentDom, fiber);
      reconcileChildren(fiber.dom, fiber, vnode.children, root);
      return fiber;
    }
    // same element type: patch props + children in place (DOM node reused)
    updateProps(fiber.dom, fiber.props, vnode.props);
    if (vnode.props && vnode.props.ref) vnode.props.ref.current = fiber.dom;
    fiber.props = vnode.props;
    ensureInDom(parentDom, fiber);
    if (!(vnode.props && "dangerouslySetInnerHTML" in vnode.props)) {
      reconcileChildren(fiber.dom, fiber, vnode.children, root);
    }
    return fiber;
  }

  // keyed-ish children reconciliation (keeps element identity per index/key)
  function reconcileChildren(parentDom, parentFiber, vchildren, root) {
    const old = parentFiber.children || [];
    const next = [];
    // build index of old fibers by key for simple keyed reuse
    const oldByKey = new Map();
    old.forEach((f, i) => { const k = f && f.key != null ? "k:" + f.key : "i:" + i; oldByKey.set(k, f); });

    for (let i = 0; i < vchildren.length; i++) {
      const vc = vchildren[i];
      const vkey = vc && typeof vc === "object" && vc.key != null ? "k:" + vc.key : "i:" + i;
      let reuse = oldByKey.get(vkey);
      if (reuse) oldByKey.delete(vkey);
      const fiber = reconcile(parentDom, reuse || null, vc, root);
      next.push(fiber);
    }
    // remove leftover old fibers
    oldByKey.forEach((f) => teardown(f, true));
    // ensure correct order in the DOM
    parentFiber.children = next;
    let refNode = null;
    for (let i = next.length - 1; i >= 0; i--) {
      const node = next[i].dom;
      if (node && node.parentNode === parentDom) {
        if (node.nextSibling !== refNode) parentDom.insertBefore(node, refNode);
      } else if (node) {
        parentDom.insertBefore(node, refNode);
      }
      refNode = node || refNode;
    }
  }

  function ensureInDom(parentDom, fiber) {
    if (fiber.dom && fiber.dom.parentNode !== parentDom) parentDom.appendChild(fiber.dom);
  }

  function replaceWith(parentDom, fiber, _n) {
    if (fiber.dom && fiber.type && fiber.type !== "#empty") teardown(fiber);
  }

  function teardown(fiber, removeDom) {
    if (!fiber) return;
    // run effect cleanups for component fibers
    if (fiber.isComponent) {
      (fiber.hooks || []).forEach((hslot) => { if (hslot && typeof hslot.cleanup === "function") { try { hslot.cleanup(); } catch (e) {} } });
      if (fiber.childFiber) teardown(fiber.childFiber, removeDom);
    }
    (fiber.children || []).forEach((c) => teardown(c, false));
    if (removeDom && fiber.dom && fiber.dom.parentNode) fiber.dom.parentNode.removeChild(fiber.dom);
    fiber.children = [];
  }

  // ------------------------------------------------------------------ roots
  function renderRoot(root) {
    root.rootFiber = reconcile(root.container, root.rootFiber, root.vnode(), root);
    // make sure the root fiber's DOM is actually attached
    if (root.rootFiber.dom && root.rootFiber.dom.parentNode !== root.container) {
      root.container.appendChild(root.rootFiber.dom);
    }
  }

  function render(vnodeFactory, container) {
    const root = { vnode: vnodeFactory, container, rootFiber: null };
    root.root = root;
    renderRoot(root);
    return { update: () => renderRoot(root) };
  }

  // ------------------------------------------------------------------ hash router
  function useHashRoute() {
    const [route, setRoute] = useState(() => location.hash.slice(1) || "/");
    useEffect(() => {
      const onHash = () => setRoute(location.hash.slice(1) || "/");
      // listen to both hashchange and popstate; some browsers/navigations only
      // fire one. Re-sync once on mount in case the hash changed before the
      // listener attached (deep links / fast clicks).
      window.addEventListener("hashchange", onHash);
      window.addEventListener("popstate", onHash);
      onHash();
      return () => {
        window.removeEventListener("hashchange", onHash);
        window.removeEventListener("popstate", onHash);
      };
    }, []);
    return route;
  }

  function navigate(path) { location.hash = path; }

  global.MiniReact = { h, useState, useEffect, useMemo, useRef, render, useHashRoute, navigate, scheduleRender };
  // classic <script> tags share one top-level scope; expose the API as globals so
  // page modules can use them without each re-declaring `const { h } = ...`.
  global.h = h; global.useState = useState; global.useEffect = useEffect; global.useMemo = useMemo;
  global.useRef = useRef; global.render = render; global.useHashRoute = useHashRoute; global.navigate = navigate;
})(window);
