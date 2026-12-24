/* OWASP Top 10:2025 interactive portal: category pages, vulnerability detail
 * pages (13-section template + Launch Lab runner), dashboard and search. */

function owaspCats() { return window.OWASP_CATEGORIES || []; }
function findCat(slug) { return owaspCats().find((c) => c.slug === slug); }
function findVuln(catSlug, vulnSlug) {
  const c = findCat(catSlug);
  return c && c.vulns.find((v) => v.slug === vulnSlug);
}

// ---- lab progress tracking (localStorage) ---------------------------------
const LabProgress = {
  key: "vb_completed_labs",
  all() { try { return JSON.parse(localStorage.getItem(this.key) || "[]"); } catch (e) { return []; } },
  has(id) { return this.all().includes(id); },
  mark(id) { const s = new Set(this.all()); s.add(id); localStorage.setItem(this.key, JSON.stringify([...s])); },
  count() { return this.all().length; },
};

// ---- lab runner (executes the prebuilt request for a vuln's `lab`) --------
async function forgeNoneAdminToken() {
  const b64url = (o) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return b64url({ alg: "none", typ: "JWT" }) + "." + b64url({ sub: 1, email: "admin@vulnbank.test", role: "admin" }) + ".";
}

async function ensureToken(role) {
  // the lab runner needs a session; log in as a demo account matching the role
  const creds = {
    manager: { email: "maria@vulnbank.test", password: "manager123" },
    admin: { email: "admin@vulnbank.test", password: "admin123" },
    support: { email: "sam@vulnbank.test", password: "support123" },
  }[role] || { email: "alice@vulnbank.test", password: "alice123" };
  const res = await Api.post("/api/auth/login", creds);
  return res.token;
}

async function runLabRequest(reqSpec, opts) {
  opts = opts || {};
  const headers = Object.assign({}, reqSpec.headers || {});
  let token = null;
  if (reqSpec.forgedAuth) { headers["Authorization"] = "Bearer " + (await forgeNoneAdminToken()); }
  else if (reqSpec.auth) { token = await ensureToken(opts.role); headers["Authorization"] = "Bearer " + token; }

  let body = reqSpec.body;
  if (body && body.from_account === "SELF") {
    // resolve the caller's first account id for transfer-style labs
    const accts = await Api.get("/api/accounts", { headers });
    body = Object.assign({}, body, { from_account: (accts.accounts && accts.accounts[0] && accts.accounts[0].id) || 2 });
  }

  const fetchHeaders = Object.assign({}, headers);
  let fetchBody;
  if (reqSpec.raw !== undefined) { fetchHeaders["Content-Type"] = reqSpec.contentType || "application/xml"; fetchBody = reqSpec.raw; }
  else if (body !== undefined) { fetchHeaders["Content-Type"] = "application/json"; fetchBody = JSON.stringify(body); }

  const res = await fetch(reqSpec.path, { method: reqSpec.method, headers: fetchHeaders, credentials: "include", body: fetchBody });
  const text = await res.text();
  const out = { status: res.status, body: text };
  if (reqSpec.showHeaders) {
    out.headers = {};
    res.headers.forEach((v, k) => { out.headers[k] = v; });
  }
  if (reqSpec.decodeJwt) {
    try { const t = JSON.parse(text).token; out.jwt = JSON.parse(atob(t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))); } catch (e) {}
  }
  return out;
}

async function executeLab(vuln, setOutput, setBusy) {
  const lab = vuln.lab;
  setBusy(true);
  try {
    if (lab.kind === "page") { navigate(lab.route); return; }
    if (lab.kind === "external") { window.open(lab.url, "_blank"); LabProgress.mark(vuln.id); return; }

    let result;
    if (lab.kind === "api") {
      result = await runLabRequest(lab.request, { role: lab.role || lab.request.role });
    } else if (lab.kind === "sequence") {
      const steps = [];
      for (const s of lab.steps) {
        steps.push(await runLabRequest(s, { role: s.role }));
      }
      if (lab.reconcile) {
        // extract transaction_id from the first step and reconcile it
        try {
          const tid = JSON.parse(steps[0].body).transaction_id;
          steps.push(await runLabRequest({ method: "GET", path: `/api/exceptions/payment/${tid}/reconcile`, auth: true }, {}));
        } catch (e) {}
      }
      result = { steps };
    } else if (lab.kind === "race") {
      const n = lab.count || 10;
      // Authenticate ONCE up front and resolve any SELF account, so the parallel
      // burst only fires the target request (avoids self-inflicted lock contention
      // from 10 concurrent logins and makes the race window clean).
      const spec = Object.assign({}, lab.request);
      let sharedHeaders = {};
      if (spec.auth) { const t = await ensureToken(spec.role); sharedHeaders = { Authorization: "Bearer " + t }; }
      let body = spec.body;
      if (body && body.from_account === "SELF") {
        const accts = await Api.get("/api/accounts", { headers: sharedHeaders });
        body = Object.assign({}, body, { from_account: (accts.accounts && accts.accounts[0] && accts.accounts[0].id) || 2 });
      }
      const fire = () => {
        const hdrs = Object.assign({ "Content-Type": "application/json" }, sharedHeaders);
        return fetch(spec.path, { method: spec.method, headers: hdrs, credentials: "include", body: body ? JSON.stringify(body) : undefined })
          .then((r) => r.status);
      };
      const reqs = [];
      for (let i = 0; i < n; i++) reqs.push(fire());
      const statuses = await Promise.all(reqs);
      const ok = statuses.filter((s) => s >= 200 && s < 300).length;
      result = { parallel: n, successes: ok, statuses: statuses,
                 note: ok > 1 ? `${ok}/${n} succeeded - race condition confirmed` : "only 1 succeeded this run; re-run to retry the race" };
    } else if (lab.kind === "bruteforce") {
      const attempts = [];
      for (const pw of lab.passwords) {
        const r = await runLabRequest({ method: "POST", path: "/api/auth/login", body: { email: lab.email, password: pw } }, {});
        attempts.push({ password: pw, status: r.status, cracked: r.status === 200 });
        if (r.status === 200) break;
      }
      result = { attempts, note: "no lockout observed across attempts (A07-02)" };
    } else if (lab.kind === "resetPoolAfter") {
      result = await runLabRequest(lab.request, {});
    }

    if (lab.resetPool) {
      try { await fetch("/api/exceptions/report/reset", { method: "POST", credentials: "include" }); } catch (e) {}
    }
    LabProgress.mark(vuln.id);
    setOutput(result);
  } catch (e) {
    setOutput({ error: String(e && e.message || e) });
  } finally {
    setBusy(false);
  }
}

// All 10 category names, always available (not dependent on the static data file).
window.OWASP_CAT_NAMES = {
  A01: "Broken Access Control", A02: "Security Misconfiguration", A03: "Software Supply Chain Failures",
  A04: "Cryptographic Failures", A05: "Injection", A06: "Insecure Design", A07: "Authentication Failures",
  A08: "Software or Data Integrity Failures", A09: "Security Logging and Alerting Failures",
  A10: "Mishandling of Exceptional Conditions",
};
const OWASP_ORDER = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"];

// ---- OWASP sidebar (persistent, all 10 categories, live lab counts) --------
function OwaspSidebar(props) {
  const [counts, setCounts] = useState(null);
  useEffect(() => {
    Academy.api("GET", "/api/challenges").then((r) => {
      const by = {};
      ((r.data && r.data.challenges) || []).forEach((c) => { by[c.owasp] = (by[c.owasp] || 0) + 1; });
      setCounts(by);
    });
  }, []);
  return h("nav", { className: "owasp-sidebar" },
    h("a", { href: "#/owasp", className: "brand", style: { textDecoration: "none" } },
      h("span", { className: "brand-mark" }, "VB"), h("span", null, "OWASP 2025 Academy")),
    h("a", { href: "#/owasp", className: "owasp-nav-link" + (props.active === "home" ? " active" : "") },
      h("span", { className: "nav-icon" }, "\u2302"), "Dashboard"),
    h("a", { href: "#/academy", className: "owasp-nav-link" + (props.active === "academy" ? " active" : "") },
      h("span", { className: "nav-icon" }, "\u2691"), "All Labs"),
    h("a", { href: "#/academy/instructor", className: "owasp-nav-link" + (props.active === "instructor" ? " active" : "") },
      h("span", { className: "nav-icon" }, "\u2699"), "Instructor Dashboard"),
    h("div", { className: "owasp-nav-section" }, "Top 10 Categories"),
    OWASP_ORDER.map((code) => h("a", {
      key: code, href: "#/owasp/" + code.toLowerCase(),
      className: "owasp-nav-link" + (props.active === code.toLowerCase() ? " active" : ""),
    }, h("span", { className: "owasp-code" }, code),
       h("span", { className: "owasp-nav-name" }, window.OWASP_CAT_NAMES[code]),
       counts && h("span", { className: "owasp-count" }, counts[code] || 0))),
    h("div", { className: "sidebar-footer" }, h("div", { className: "lab-badge" }, "INTENTIONALLY VULNERABLE LAB")),
  );
}

// ---- dashboard (live, lab-driven) ------------------------------------------
function OwaspDashboard() {
  const [q, setQ] = useState("");
  const [data, setData] = useState(null);
  useEffect(() => { Academy.api("GET", "/api/challenges").then((r) => setData(r.data)); }, []);
  if (!data) return h("div", { className: "owasp-content" }, h("h1", { className: "page-title" }, "OWASP Top 10:2025 Academy"), h("p", { className: "muted" }, "Loading..."));

  const labs = data.challenges || [];
  const solved = labs.filter((l) => l.status === "solved").length;
  const byCat = {};
  labs.forEach((l) => { (byCat[l.owasp] = byCat[l.owasp] || []).push(l); });
  const matches = q.trim() ? labs.filter((l) => (l.title + " " + l.id + " " + l.owasp + " " + (window.OWASP_CAT_NAMES[l.owasp] || "")).toLowerCase().includes(q.toLowerCase())) : [];

  return h("div", { className: "owasp-content" },
    h("h1", { className: "page-title" }, "OWASP Top 10:2025 Hands-On Academy"),
    h("p", { className: "muted" }, "Pick a category on the left to see its labs. Open a lab, exploit it yourself with the browser / Burp / curl, and submit the flag - completion is validated by the server."),
    h("div", { className: "stat-grid" },
      h(StatCard, { label: "OWASP categories", value: OWASP_ORDER.length }),
      h(StatCard, { label: "Hands-on labs", value: labs.length }),
      h(StatCard, { label: "Solved", value: solved, sub: (labs.length - solved) + " remaining" }),
      h(StatCard, { label: "Mode", value: data.instructor_mode ? "Instructor" : "Student" }),
    ),
    h("div", { className: "panel" },
      h("h3", null, "Global search"),
      h("input", { placeholder: "Search labs by name, id, category...", value: q, onInput: (e) => setQ(e.target.value), style: { width: "100%" } }),
      q.trim() && h("div", { className: "search-results" },
        matches.length === 0 ? h("p", { className: "muted" }, "No matches.") :
          matches.slice(0, 25).map((l) => h("a", { key: l.id, className: "search-hit", href: "#/lab/" + l.id },
            h("span", { className: "badge" }, l.owasp), " ", l.title, h("span", { className: "muted" }, "  " + (window.OWASP_CAT_NAMES[l.owasp] || "")))))),
    h("div", { className: "panel" },
      h("h3", null, "Category-wise progress"),
      OWASP_ORDER.map((code) => {
        const cl = byCat[code] || [];
        const done = cl.filter((l) => l.status === "solved").length;
        const pct = cl.length ? Math.round((done / cl.length) * 100) : 0;
        return h("a", { key: code, className: "progress-row", href: "#/owasp/" + code.toLowerCase() },
          h("span", { className: "progress-code" }, code),
          h("span", { className: "progress-name" }, window.OWASP_CAT_NAMES[code]),
          h("span", { className: "progress-bar-wrap" }, h("span", { className: "progress-bar", style: { width: pct + "%" } })),
          h("span", { className: "progress-pct" }, `${done}/${cl.length}`));
      })),
  );
}

// ---- category page ---------------------------------------------------------
// Data-driven from the live backend: clicking a category shows every HANDS-ON
// lab for that OWASP category as a card that opens the real lab workspace.
const CODE = (slug) => (slug || "").toUpperCase();  // "a01" -> "A01"

function OwaspCategoryPage(props) {
  const code = CODE(props.slug);
  const [labs, setLabs] = useState(null);
  useEffect(() => {
    Academy.api("GET", "/api/challenges").then((r) => {
      const all = (r.data && r.data.challenges) || [];
      setLabs(all.filter((x) => x.owasp === code));
    });
  }, [props.slug]);

  const name = (window.OWASP_CAT_NAMES && window.OWASP_CAT_NAMES[code]) || code;
  if (!labs) return h("div", { className: "owasp-content" }, h("h1", { className: "page-title" }, code + " - " + name), h("p", { className: "muted" }, "Loading labs..."));

  return h("div", { className: "owasp-content" },
    h("div", { className: "cat-header" },
      h("span", { className: "cat-badge" }, code + ":2025"),
      h("h1", { className: "page-title", style: { margin: "6px 0" } }, name)),
    h("p", { className: "cat-summary" }, labs.length + " hands-on lab(s) in this category. Open one, exploit it yourself, and submit the flag - the server validates your work."),
    labs.length === 0
      ? h("p", { className: "muted" }, "No labs in this category yet.")
      : h("div", { className: "vuln-grid" }, labs.map((v) => h("a", { key: v.id, className: "vuln-card", href: "#/lab/" + v.id },
          h("div", { className: "vuln-card-top" },
            diffBadge(v.difficulty),
            statusChip(v.status)),
          h("div", { className: "vuln-card-name" }, v.title),
          h("div", { className: "vuln-card-desc" }, v.objective),
          h("div", { className: "vuln-card-meta" }, h("span", { className: "btn small primary" }, "Open lab \u2192"))))),
  );
}

// ---- detail page (13-section template + Launch Lab) ------------------------
function Section(props) {
  return h("div", { className: "detail-section" },
    h("h3", { className: "detail-h" }, props.title),
    props.code
      ? h("pre", { className: "code-block" }, props.children)
      : h("div", { className: "detail-body" }, props.children));
}

function OwaspDetailPage(props) {
  const c = findCat(props.cat);
  const v = findVuln(props.cat, props.vuln);
  const [output, setOutput] = useState(null);
  const [busy, setBusy] = useState(false);
  if (!c || !v) return h("div", { className: "owasp-content" }, h("h1", null, "Unknown vulnerability"));

  const labLabel = v.lab && v.lab.kind === "page" ? "Open in app"
    : v.lab && v.lab.kind === "external" ? "Open demo page" : "Launch Lab";

  return h("div", { className: "owasp-content" },
    h("div", { className: "detail-breadcrumb" },
      h("a", { href: "#/owasp" }, "Portal"), " / ",
      h("a", { href: "#/owasp/" + c.slug }, c.id + " " + c.name), " / ",
      h("span", null, v.name)),
    h("div", { className: "cat-header" },
      h("span", { className: "cat-badge" }, v.id),
      h("h1", { className: "page-title", style: { margin: "6px 0" } }, v.name)),

    v.lab && h("div", { className: "lab-launcher" },
      h("button", { className: "btn primary", disabled: busy, onClick: () => executeLab(v, setOutput, setBusy) },
        busy ? "Running..." : "\u25B6 " + labLabel),
      v.lab.hint && h("span", { className: "lab-hint" }, v.lab.hint),
      LabProgress.has(v.id) && h("span", { className: "lab-chip done" }, "\u2713 completed")),
    output && h("div", { className: "panel lab-output" },
      h("div", { className: "panel-header" }, h("h3", null, "Lab result"),
        h("button", { className: "btn small secondary", onClick: () => setOutput(null) }, "clear")),
      h("pre", { className: "code-block" }, JSON.stringify(output, null, 2))),

    h(Section, { title: "1. Description" }, v.description),
    h(Section, { title: "2. Root cause" }, v.rootCause),
    h(Section, { title: "3. Affected functionality" }, v.affected),
    h(Section, { title: "4. Vulnerable endpoint" }, h("code", null, v.endpoint)),
    h(Section, { title: "5. HTTP method" }, h("code", null, v.method)),
    h(Section, { title: "6. Sample request", code: true }, v.sampleRequest),
    h(Section, { title: "7. Sample response", code: true }, v.sampleResponse),
    h(Section, { title: "8. Practical testing instructions" }, v.testing),
    h(Section, { title: "9. Burp Suite testing steps" }, v.burp),
    h(Section, { title: "10. Expected result" }, v.expected),
    h(Section, { title: "11. Security impact" }, v.impact),
    h(Section, { title: "12. Remediation" }, v.remediation),
    h("div", { className: "detail-section" },
      h("h3", { className: "detail-h" }, "13. Secure vs. vulnerable code"),
      h("div", { className: "code-compare" },
        h("div", { className: "code-col vuln" }, h("div", { className: "code-col-label" }, "Vulnerable"), h("pre", { className: "code-block" }, v.vulnerableCode)),
        h("div", { className: "code-col secure" }, h("div", { className: "code-col-label" }, "Secure"), h("pre", { className: "code-block" }, v.secureCode)))),
  );
}
