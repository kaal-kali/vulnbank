
function AccountsPage() {
  const [accounts, setAccounts] = useState([]);
  const [lookupId, setLookupId] = useState("1");
  const [lookupResult, setLookupResult] = useState(null);
  const [error, setError] = useState("");

  async function load() {
    try { setAccounts((await Api.get("/api/accounts")).accounts || []); } catch (e) { setError(e.message); }
  }
  useEffect(() => { load(); }, []);

  async function lookup(e) {
    e.preventDefault(); setError(""); setLookupResult(null);
    try { setLookupResult(await Api.get("/api/accounts/" + lookupId)); } catch (e) { setError(e.message); }
  }

  return h("div", null,
    h("h1", { className: "page-title" }, "Account Management"),
    error && h("div", { className: "alert error" }, error),
    h("div", { className: "panel" },
      h("h3", null, "My accounts"),
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "Account #"), h("th", null, "Type"), h("th", null, "Status"), h("th", null, "Balance"))),
        h("tbody", null, accounts.map((a) => h("tr", { key: a.id },
          h("td", null, a.id), h("td", null, a.account_number), h("td", null, a.type), h("td", null, a.status), h("td", null, "$" + a.balance)))))),
    h("div", { className: "panel" },
      h("h3", null, "Look up an account by ID"),
      h("p", { className: "hint" }, "Try IDs that are not in the table above (e.g. other customers' accounts)."),
      h("form", { className: "inline-form", onSubmit: lookup },
        h("input", { value: lookupId, onInput: (e) => setLookupId(e.target.value), style: { width: "120px" } }),
        h("button", { className: "btn secondary" }, "Look up")),
      lookupResult && h("pre", { className: "code-block" }, JSON.stringify(lookupResult, null, 2))),
  );
}
