/* VulnBank Academy: hands-on challenge portal.
 *
 * Routes (hash):
 *   #/                 challenge catalogue (grouped by OWASP category)
 *   #/lab/<id>         a single challenge workspace (3-pane lab UI)
 *   #/instructor       instructor dashboard (key-gated)
 *
 * A challenge is completed ONLY by the backend: the student performs the exploit
 * (auto-verified labs) or submits a recovered flag (/submit validates server-side).
 * Reading the page or clicking a button never marks anything solved.
 */

window.Academy = (() => {
  const KEY_STUDENT = "vb_student_name";
  const KEY_INSTRUCTOR = "vb_instructor_key";

  function studentName() { return localStorage.getItem(KEY_STUDENT) || ""; }
  function setStudentName(v) { localStorage.setItem(KEY_STUDENT, v || ""); }
  function instructorKey() { return localStorage.getItem(KEY_INSTRUCTOR) || ""; }
  function setInstructorKey(v) { if (v) localStorage.setItem(KEY_INSTRUCTOR, v); else localStorage.removeItem(KEY_INSTRUCTOR); }

  function headers(extra) {
    const h = Object.assign({}, extra || {});
    if (studentName()) h["X-Student"] = studentName();
    if (instructorKey()) h["X-Instructor-Key"] = instructorKey();
    return h;
  }

  async function api(method, path, body) {
    const res = await fetch(path, {
      method, credentials: "include",
      headers: Object.assign(headers(), body !== undefined ? { "Content-Type": "application/json" } : {}),
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data; try { data = JSON.parse(text); } catch (e) { data = text; }
    return { status: res.status, data, text };
  }
  return { studentName, setStudentName, instructorKey, setInstructorKey, headers, api };
})();

const OWASP_NAMES = {
  A01: "Broken Access Control", A02: "Security Misconfiguration", A03: "Software Supply Chain Failures",
  A04: "Cryptographic Failures", A05: "Injection", A06: "Insecure Design", A07: "Authentication Failures",
  A08: "Software or Data Integrity Failures", A09: "Security Logging and Alerting Failures",
  A10: "Mishandling of Exceptional Conditions",
};

// small stat card (previously in the removed dashboard.js)
function StatCard(props) {
  return h("div", { className: "stat-card" },
    h("div", { className: "stat-label" }, props.label),
    h("div", { className: "stat-value" }, props.value),
    props.sub && h("div", { className: "stat-sub" }, props.sub));
}

// persistent left sidebar for the labs-only app: a per-category index of labs.
function LabsSidebar(props) {
  const [data, setData] = useState(null);
  useEffect(() => { Academy.api("GET", "/api/challenges").then((r) => setData(r.data)); }, []);
  const cats = {};
  if (data) (data.challenges || []).forEach((c) => { (cats[c.owasp] = cats[c.owasp] || []).push(c); });
  const activeLab = (location.hash.match(/#\/lab\/([^/]+)/) || [])[1];
  return h("nav", { className: "owasp-sidebar" },
    h("a", { href: "#/", className: "brand", style: { textDecoration: "none" } },
      h("span", { className: "brand-mark" }, "VB"), h("span", null, "VulnBank Academy")),
    h("a", { href: "#/", className: "owasp-nav-link" + (props.active === "home" && !activeLab ? " active" : "") },
      h("span", { className: "nav-icon" }, "\u2302"), "All labs"),
    h("a", { href: "#/instructor", className: "owasp-nav-link" + (props.active === "instructor" ? " active" : "") },
      h("span", { className: "nav-icon" }, "\u2699"), "Instructor dashboard"),
    data && Object.keys(cats).sort().map((cat) => h("div", { key: cat },
      h("div", { className: "owasp-nav-section" }, cat + " \u00b7 " + (OWASP_NAMES[cat] || "")),
      cats[cat].map((c) => h("a", {
        key: c.id, href: "#/lab/" + c.id,
        className: "owasp-nav-link" + (activeLab === c.id ? " active" : ""),
        title: c.title,
      }, h("span", { className: "owasp-code", style: c.status === "solved" ? { background: "#1d6b3f" } : null },
          c.status === "solved" ? "\u2713" : c.owasp.slice(1)),
         h("span", { className: "owasp-nav-name" }, c.title))))),
    h("div", { className: "sidebar-footer" }, h("div", { className: "lab-badge" }, "INTENTIONALLY VULNERABLE LAB")),
  );
}

function diffBadge(d) {
  const color = { apprentice: "#2e9e5b", practitioner: "#e0a800", expert: "#d64545" }[d] || "#64748b";
  return h("span", { className: "diff-badge", style: { background: color } }, d || "medium");
}

function statusChip(st) {
  const map = { solved: ["Solved", "#1d6b3f", "#e9f8ef"], in_progress: ["In progress", "#946200", "#fff6e0"],
                not_started: ["Not started", "#5b6880", "#eef1f5"] };
  const [label, fg, bg] = map[st] || map.not_started;
  return h("span", { className: "status-chip", style: { color: fg, background: bg } }, label);
}

// ----------------------------------------------------------- catalogue
function AcademyHome() {
  const [data, setData] = useState(null);
  const [q, setQ] = useState("");
  const [name, setName] = useState(Academy.studentName());
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    Academy.api("GET", "/api/challenges").then((r) => setData(r.data));
  }, [reloadKey]);

  function saveName() { Academy.setStudentName(name.trim()); setReloadKey((k) => k + 1); }

  if (!data) return h("div", { className: "owasp-content" }, "Loading challenges...");
  const list = (data.challenges || []).filter((c) =>
    !q.trim() || (c.title + " " + c.id + " " + c.owasp + " " + (OWASP_NAMES[c.owasp] || "")).toLowerCase().includes(q.toLowerCase()));
  const byCat = {};
  list.forEach((c) => { (byCat[c.owasp] = byCat[c.owasp] || []).push(c); });
  const solved = (data.challenges || []).filter((c) => c.status === "solved").length;

  return h("div", { className: "owasp-content" },
    h("h1", { className: "page-title" }, "VulnBank Academy - Hands-On Labs"),
    h("p", { className: "muted" }, "Pick a challenge, open its workspace, and actually exploit it. Completion is validated by the server (submit a recovered flag or trigger the exploit) - not by clicking a button."),
    h("div", { className: "stat-grid" },
      h(StatCard, { label: "Challenges", value: (data.challenges || []).length }),
      h(StatCard, { label: "Solved", value: solved, sub: ((data.challenges || []).length - solved) + " remaining" }),
      h(StatCard, { label: "Categories", value: (data.categories || []).length }),
      h(StatCard, { label: "Mode", value: data.instructor_mode ? "Instructor" : "Student" }),
    ),
    h("div", { className: "panel" },
      h("div", { className: "inline-form" },
        h("label", { style: { minWidth: "90px" } }, "Student name"),
        h("input", { value: name, onInput: (e) => setName(e.target.value), placeholder: "your name / email (tracks your progress)" }),
        h("button", { className: "btn small primary", onClick: saveName }, "Save")),
      h("p", { className: "hint" }, "Your progress and the instructor dashboard are keyed on this name. If you are logged into the bank app, your email is used automatically.")),
    h("div", { className: "panel" },
      h("input", { placeholder: "Search challenges...", value: q, onInput: (e) => setQ(e.target.value), style: { width: "100%" } })),
    Object.keys(byCat).sort().map((cat) => h("div", { key: cat, className: "cat-group" },
      h("h3", { className: "cat-group-title" }, cat + " - " + (OWASP_NAMES[cat] || "")),
      h("div", { className: "vuln-grid" }, byCat[cat].map((c) => h("a", {
        key: c.id, className: "vuln-card", href: "#/lab/" + c.id,
      },
        h("div", { className: "vuln-card-top" }, diffBadge(c.difficulty), statusChip(c.status)),
        h("div", { className: "vuln-card-name" }, c.title),
        h("div", { className: "vuln-card-desc" }, c.objective),
        h("div", { className: "vuln-card-meta" }, h("span", { className: "badge" }, c.id))))))),
  );
}

// ----------------------------------------------------------- single challenge workspace
function ChallengeWorkspace(props) {
  const [c, setC] = useState(null);
  const [mode, setMode] = useState(Academy.instructorKey() ? "instructor" : "student");
  const [flag, setFlag] = useState("");
  const [result, setResult] = useState(null);
  const [hints, setHints] = useState([]);
  const [busy, setBusy] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);

  function load() {
    const qp = mode === "instructor" && Academy.instructorKey() ? "?instructor_key=" + encodeURIComponent(Academy.instructorKey()) : "";
    Academy.api("GET", "/api/challenges/" + props.id + qp).then((r) => {
      setC(r.data);
      setHints((r.data && r.data.unlocked_hints) || (r.data && r.data.hints) || []);
    });
  }
  useEffect(() => { load(); }, [props.id, mode, reloadKey]);

  async function submitFlag(e) {
    e.preventDefault(); setBusy(true); setResult(null);
    const r = await Academy.api("POST", "/api/challenges/" + props.id + "/submit", { flag });
    setResult(r.data);
    setBusy(false);
    if (r.data && r.data.correct) setReloadKey((k) => k + 1);
  }
  async function getHint() {
    const r = await Academy.api("POST", "/api/challenges/" + props.id + "/hint");
    if (r.data && r.data.unlocked_hints) setHints(r.data.unlocked_hints);
    setReloadKey((k) => k + 1);
  }
  async function resetChallenge() {
    await Academy.api("POST", "/api/challenges/" + props.id + "/reset");
    setResult(null); setFlag(""); setReloadKey((k) => k + 1);
  }

  if (!c) return h("div", { className: "owasp-content" }, "Loading challenge...");
  const instr = c.solution; // present only in instructor mode

  return h("div", { className: "owasp-content lab-workspace" },
    h("div", { className: "detail-breadcrumb" },
      h("a", { href: "#/" }, "All labs"), " / ",
      h("span", null, c.owasp + " - " + (OWASP_NAMES[c.owasp] || "")), " / ", h("span", null, c.title)),
    h("div", { className: "lab-mode-switch" },
      h("button", { className: "btn small " + (mode === "student" ? "primary" : "secondary"), onClick: () => setMode("student") }, "Student mode"),
      h("button", { className: "btn small " + (mode === "instructor" ? "primary" : "secondary"), onClick: () => ensureInstructor(setMode) }, "Instructor mode"),
      h("span", { style: { flex: 1 } }),
      diffBadge(c.difficulty), statusChip(c.status)),

    h("div", { className: "lab-grid" },
      // LEFT: instructions / objective (+ instructor solution)
      h("div", { className: "lab-pane lab-left" },
        h("h2", { className: "lab-title" }, c.title),
        h("div", { className: "lab-field" }, h("b", null, "Objective"), h("p", null, c.objective)),
        h("div", { className: "lab-field" }, h("b", null, "Scenario"), h("p", null, c.scenario)),
        c.starting && h("div", { className: "lab-field" }, h("b", null, "Starting conditions"), h("p", null, c.starting)),
        h("div", { className: "lab-field" }, h("b", null, "Your task"), h("p", null, c.task)),
        instr && h("div", { className: "instructor-block" },
          h("h3", null, "Instructor walkthrough"),
          h("div", { className: "lab-field" }, h("b", null, "Root cause"), h("p", null, instr.root_cause)),
          h("div", { className: "lab-field" }, h("b", null, "Vulnerable code"), h("pre", { className: "code-block" }, instr.vuln_code)),
          h("div", { className: "lab-field" }, h("b", null, "Attack methodology"), h("p", null, instr.methodology)),
          h("div", { className: "lab-field" }, h("b", null, "Burp Suite"), h("p", null, instr.burp)),
          h("div", { className: "lab-field" }, h("b", null, "Example payload"), h("pre", { className: "code-block" }, instr.payload)),
          h("div", { className: "lab-field" }, h("b", null, "Remediation"), h("p", null, instr.remediation)),
          h("div", { className: "lab-field" }, h("b", null, "Secure code"), h("pre", { className: "code-block" }, instr.secure_code)),
          h("div", { className: "lab-field" }, h("b", null, "Walkthrough"), h("p", null, instr.walkthrough)),
          c.flag && h("div", { className: "lab-field" }, h("b", null, "Flag (answer key)"), h("code", null, c.flag)))),

      // CENTER: the target + Burp guide
      h("div", { className: "lab-pane lab-center" },
        h("h3", null, "Target"),
        h("div", { className: "target-box" }, h("code", null, c.target)),
        c.creds && h("p", { className: "hint" }, "Credentials: " + c.creds),
        h("p", { className: "hint" }, "Work against the target with the built-in browser, curl/Postman, or Burp Suite. The base URL is this host (", h("code", null, "http://127.0.0.1:8000"), ")."),
        h("div", { className: "burp-guide" },
          h("h4", null, "Burp Suite testing guide"),
          h("ol", null,
            h("li", null, "Proxy -> set your browser to 127.0.0.1:8080 (Burp's default)."),
            h("li", null, "Browse the target endpoint above so it appears in Proxy history."),
            h("li", null, "Send the request to Repeater (Ctrl+R)."),
            h("li", null, "Modify parameters / headers / cookies / body to probe the vulnerability."),
            h("li", null, "Observe responses; when you meet the objective, recover the FLAG."),
            h("li", null, "Submit the flag on the right. The server validates it."))),
        h("div", { className: "quick-runner" },
          h("h4", null, "Quick request runner (optional)"),
          h(LabRunner, { challenge: c }))),

      // RIGHT: hints + flag submission + progress
      h("div", { className: "lab-pane lab-right" },
        h("h3", null, "Submit flag"),
        h("form", { onSubmit: submitFlag },
          h("input", { value: flag, onInput: (e) => setFlag(e.target.value), placeholder: "FLAG{...}" }),
          h("button", { className: "btn primary full", disabled: busy }, busy ? "Checking..." : "Submit")),
        result && h("div", { className: "alert " + (result.correct ? "success" : "error") },
          result.correct ? ("Correct! +" + result.score + " points. Challenge solved.") : (result.message || "Incorrect.")),
        h("h3", { style: { marginTop: "18px" } }, "Hints"),
        h("p", { className: "hint" }, "Each hint reduces your score. Unlocked: " + hints.length + " / " + c.hint_count),
        hints.map((ht, i) => h("div", { key: i, className: "hint-box" }, h("b", null, "Hint " + (i + 1) + ": "), ht)),
        hints.length < c.hint_count && h("button", { className: "btn small secondary", onClick: getHint }, "Unlock next hint"),
        h("h3", { style: { marginTop: "18px" } }, "Progress"),
        h("p", null, "Status: ", statusChip(c.status)),
        h("p", { className: "hint" }, "Attempts: " + (c.attempts || 0) + " | Hints used: " + (c.hints_used || 0) + " | Score: " + (c.score || 0)),
        h("button", { className: "btn small danger", onClick: resetChallenge }, "Reset this challenge")),
    ),
  );
}

function ensureInstructor(setMode) {
  if (Academy.instructorKey()) { setMode("instructor"); return; }
  const key = window.prompt("Enter the instructor key to view solutions:");
  if (key) { Academy.setInstructorKey(key.trim()); setMode("instructor"); }
}

// A tiny request runner so students can poke the target from the page (they can
// still use Burp/Postman). It does NOT auto-solve; it just shows the response.
function LabRunner(props) {
  const c = props.challenge;
  const [method, setMethod] = useState("GET");
  const [path, setPath] = useState(guessPath(c));
  const [body, setBody] = useState("");
  const [resp, setResp] = useState(null);
  const [busy, setBusy] = useState(false);

  async function send(e) {
    e.preventDefault(); setBusy(true); setResp(null);
    try {
      const opts = { method, credentials: "include", headers: Academy.headers() };
      if (method !== "GET" && body.trim()) { opts.headers["Content-Type"] = "application/json"; opts.body = body; }
      const r = await fetch(path, opts);
      const t = await r.text();
      setResp({ status: r.status, body: t.slice(0, 4000) });
    } catch (err) { setResp({ error: String(err) }); }
    setBusy(false);
  }
  return h("form", { className: "runner-form", onSubmit: send },
    h("div", { className: "runner-row" },
      h("select", { value: method, onChange: (e) => setMethod(e.target.value) },
        ["GET", "POST", "PUT", "DELETE"].map((m) => h("option", { key: m, value: m }, m))),
      h("input", { value: path, onInput: (e) => setPath(e.target.value), style: { flex: 1 } }),
      h("button", { className: "btn small primary", disabled: busy }, busy ? "..." : "Send")),
    method !== "GET" && h("textarea", { value: body, onInput: (e) => setBody(e.target.value), placeholder: '{"json":"body"}', rows: 3 }),
    resp && h("pre", { className: "code-block runner-out" }, typeof resp === "object" ? JSON.stringify(resp, null, 2) : resp));
}

function guessPath(c) {
  // derive a sensible default request path from the challenge's target string
  const m = (c.target || "").match(/\/api\/lab\/[^\s()]+/);
  return m ? m[0].replace(/\{id\}/, "1") : "/api/lab/" + c.id + "/";
}

// ----------------------------------------------------------- instructor dashboard
function InstructorDashboard() {
  const [data, setData] = useState(null);
  const [key, setKey] = useState(Academy.instructorKey());
  const [err, setErr] = useState("");

  function load() {
    Academy.setInstructorKey(key.trim());
    Academy.api("GET", "/api/instructor/overview").then((r) => {
      if (r.status === 200) { setData(r.data); setErr(""); } else { setErr((r.data && r.data.error) || "Access denied"); setData(null); }
    });
  }
  useEffect(() => { if (Academy.instructorKey()) load(); }, []);

  return h("div", { className: "owasp-content" },
    h("h1", { className: "page-title" }, "Instructor Dashboard"),
    h("div", { className: "panel" },
      h("div", { className: "inline-form" },
        h("input", { type: "password", value: key, onInput: (e) => setKey(e.target.value), placeholder: "Instructor key" }),
        h("button", { className: "btn primary", onClick: load }, "Load")),
      err && h("div", { className: "alert error" }, err)),
    data && h("div", null,
      h("div", { className: "stat-grid" },
        h(StatCard, { label: "Students", value: data.totals.students }),
        h(StatCard, { label: "Challenges", value: data.totals.total_challenges })),
      h("div", { className: "panel" },
        h("h3", null, "Student progress"),
        h("table", { className: "table" },
          h("thead", null, h("tr", null, h("th", null, "Student"), h("th", null, "Solved"), h("th", null, "Score"), h("th", null, "Detail"))),
          h("tbody", null, data.students.map((s) => h("tr", { key: s.student },
            h("td", null, s.student),
            h("td", null, s.solved + " / " + data.totals.total_challenges),
            h("td", null, s.score),
            h("td", null, s.challenges.filter((x) => x.status === "solved").map((x) => x.challenge_id).join(", ") || "-")))))),
      h("div", { className: "panel" },
        h("h3", null, "Answer key"),
        h("pre", { className: "code-block" }, JSON.stringify(data.totals.answer_key, null, 2)))),
  );
}
