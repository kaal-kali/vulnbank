
function money(n) {
  const v = Number(n || 0);
  return v.toLocaleString(undefined, { style: "currency", currency: "USD" });
}

function StatCard(props) {
  return h("div", { className: "stat-card" },
    h("div", { className: "stat-label" }, props.label),
    h("div", { className: "stat-value" }, props.value),
    props.sub && h("div", { className: "stat-sub" }, props.sub));
}

function DashboardPage() {
  const [accounts, setAccounts] = useState([]);
  const [txs, setTxs] = useState([]);
  const [error, setError] = useState("");
  const user = Api.user();

  useEffect(() => {
    (async () => {
      try {
        const a = await Api.get("/api/accounts");
        setAccounts(a.accounts || []);
        const t = await Api.get("/api/transactions");
        setTxs((t.transactions || []).slice(0, 8));
      } catch (err) { setError(err.message); }
    })();
  }, []);

  const total = accounts.reduce((s, a) => s + Number(a.balance), 0);

  return h("div", null,
    h("h1", { className: "page-title" }, `Welcome back, ${user ? user.full_name : ""}`),
    error && h("div", { className: "alert error" }, error),
    h("div", { className: "stat-grid" },
      h(StatCard, { label: "Total balance", value: money(total), sub: accounts.length + " accounts" }),
      h(StatCard, { label: "Role", value: (user && user.role) || "-" }),
      h(StatCard, { label: "MFA", value: user && user.mfa_enabled ? "Enabled" : "Disabled" }),
      h(StatCard, { label: "Account status", value: "Active" }),
    ),
    h("div", { className: "panel" },
      h("div", { className: "panel-header" }, h("h3", null, "My accounts"), h("a", { className: "btn small", href: "#/accounts" }, "Manage")),
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "Account #"), h("th", null, "Type"), h("th", null, "Status"), h("th", null, "Balance"))),
        h("tbody", null, accounts.map((a) => h("tr", { key: a.id },
          h("td", null, a.account_number), h("td", null, a.type), h("td", null, a.status), h("td", null, money(a.balance))))))),
    h("div", { className: "panel" },
      h("div", { className: "panel-header" }, h("h3", null, "Recent transactions"), h("a", { className: "btn small", href: "#/transactions" }, "View all")),
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "From"), h("th", null, "To"), h("th", null, "Amount"), h("th", null, "Description"))),
        h("tbody", null, txs.map((t) => h("tr", { key: t.id },
          h("td", null, h("a", { href: "#/transactions/" + t.id }, "#" + t.id)),
          h("td", null, t.from_account), h("td", null, t.to_account), h("td", null, money(t.amount)), h("td", null, t.description)))))),
  );
}
