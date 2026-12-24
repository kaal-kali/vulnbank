
function TransactionsPage() {
  const [txs, setTxs] = useState([]);
  const [search, setSearch] = useState("");
  const [results, setResults] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => { Api.get("/api/transactions").then((r) => setTxs(r.transactions || [])).catch((e) => setError(e.message)); }, []);

  async function runSearch(e) {
    e.preventDefault(); setError("");
    try { setResults((await Api.get("/api/transactions/search?q=" + encodeURIComponent(search))).results); }
    catch (err) { setError((err.data && err.data.error) || err.message); }
  }

  return h("div", null,
    h("h1", { className: "page-title" }, "Transaction History"),
    error && h("div", { className: "alert error" }, error),
    h("div", { className: "panel" },
      h("h3", null, "Search my transactions"),
      h("form", { className: "inline-form", onSubmit: runSearch },
        h("input", { value: search, onInput: (e) => setSearch(e.target.value), placeholder: "description contains...", style: { width: "260px" } }),
        h("button", { className: "btn secondary" }, "Search")),
      results && h("pre", { className: "code-block" }, JSON.stringify(results, null, 2))),
    h("div", { className: "panel" },
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "From"), h("th", null, "To"), h("th", null, "Amount"), h("th", null, "Fee"), h("th", null, "Description"), h("th", null, "Status"), h("th", null, ""))),
        h("tbody", null, txs.map((t) => h("tr", { key: t.id },
          h("td", null, "#" + t.id), h("td", null, t.from_account), h("td", null, t.to_account), h("td", null, "$" + t.amount),
          h("td", null, "$" + t.fee), h("td", null, t.description), h("td", null, t.status),
          h("td", null, h("a", { href: "#/transactions/" + t.id }, "details"))))))),
  );
}

function TransactionDetailPage(props) {
  const [tx, setTx] = useState(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  async function load() {
    try { const t = await Api.get("/api/transactions/" + props.id); setTx(t); setNote(t.description || ""); }
    catch (e) { setError((e.data && e.data.error) || e.message); }
  }
  useEffect(() => { load(); }, [props.id]);

  async function save(e) {
    e.preventDefault();
    try { setTx(await Api.put("/api/transactions/" + props.id, { description: note })); }
    catch (e) { setError(e.message); }
  }
  async function remove() {
    try { await Api.del("/api/transactions/" + props.id); navigate("/transactions"); }
    catch (e) { setError(e.message); }
  }

  return h("div", null,
    h("h1", { className: "page-title" }, "Transaction #" + props.id),
    h("p", { className: "hint" }, "Enter any transaction ID in the URL (#/transactions/ID) to view it, even if it is not yours."),
    error && h("div", { className: "alert error" }, error),
    tx && h("div", { className: "panel narrow" },
      h("pre", { className: "code-block" }, JSON.stringify(tx, null, 2)),
      h("form", { onSubmit: save },
        h("label", null, "Edit description"),
        h("input", { value: note, onInput: (e) => setNote(e.target.value) }),
        h("button", { className: "btn secondary" }, "Save (PUT)")),
      h("button", { className: "btn danger", onClick: remove, style: { marginTop: "10px" } }, "Delete transaction (DELETE)")),
  );
}
