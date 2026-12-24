
function AdminPage() {
  const [stats, setStats] = useState(null);
  const [users, setUsers] = useState([]);
  const [audit, setAudit] = useState([]);
  const [config, setConfig] = useState({});
  const [error, setError] = useState("");

  async function load() {
    try { setStats(await Api.get("/api/admin/stats")); } catch (e) {}
    try { setUsers((await Api.get("/api/admin/users")).users || []); } catch (e) { setError(e.message); }
    try { setAudit((await Api.get("/api/admin/audit")).logs || []); } catch (e) {}
    try { setConfig((await Api.get("/api/system/config")).settings || {}); } catch (e) {}
  }
  useEffect(() => { load(); }, []);

  async function deleteUser(id) { try { await Api.del("/api/admin/users/" + id); load(); } catch (e) { setError(e.message); } }
  async function promote(id) { try { await Api.put("/api/users/" + id, { role: "admin" }); load(); } catch (e) { setError(e.message); } }

  const userRows = users.map((u) => h("tr", { key: u.id },
    h("td", null, u.id), h("td", null, u.email), h("td", null, u.role), h("td", null, u.failed_logins),
    h("td", null,
      h("button", { className: "btn small secondary", onClick: () => promote(u.id) }, "Make admin"),
      " ",
      h("button", { className: "btn small danger", onClick: () => deleteUser(u.id) }, "Delete"))));

  const auditRows = audit.map((a) => h("tr", { key: a.id },
    h("td", null, a.ts), h("td", null, a.actor), h("td", null, a.action), h("td", null, a.detail)));

  return h("div", null,
    h("h1", { className: "page-title" }, "Admin Dashboard"),
    h("p", { className: "hint" }, "This page only checks that you are logged in, not that you are an admin (vertical privilege escalation)."),
    error && h("div", { className: "alert error" }, error),
    stats && h("div", { className: "stat-grid" },
      h("div", { className: "stat-card" }, h("div", { className: "stat-label" }, "Users"), h("div", { className: "stat-value" }, stats.users)),
      h("div", { className: "stat-card" }, h("div", { className: "stat-label" }, "Accounts"), h("div", { className: "stat-value" }, stats.accounts)),
      h("div", { className: "stat-card" }, h("div", { className: "stat-label" }, "Transactions"), h("div", { className: "stat-value" }, stats.transactions)),
      h("div", { className: "stat-card" }, h("div", { className: "stat-label" }, "Total balance"), h("div", { className: "stat-value" }, "$" + stats.total_balance))),
    h("div", { className: "panel" },
      h("h3", null, "All users"),
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "Email"), h("th", null, "Role"), h("th", null, "Failed logins"), h("th", null, ""))),
        h("tbody", null, userRows))),
    h("div", { className: "panel" },
      h("h3", null, "System configuration (exposed endpoint)"),
      h("pre", { className: "code-block" }, JSON.stringify(config, null, 2))),
    h("div", { className: "panel" },
      h("h3", null, "Audit log"),
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "Time"), h("th", null, "Actor"), h("th", null, "Action"), h("th", null, "Detail"))),
        h("tbody", null, auditRows))),
  );
}
