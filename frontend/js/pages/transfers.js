
function TransfersPage() {
  const [accounts, setAccounts] = useState([]);
  const [form, setForm] = useState({ from_account: "", to_account_number: "", amount: "", description: "" });
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => { Api.get("/api/accounts").then((r) => {
    setAccounts(r.accounts || []);
    if (r.accounts && r.accounts[0]) setForm((f) => ({ ...f, from_account: r.accounts[0].id }));
  }); }, []);

  async function submit(e) {
    e.preventDefault(); setError(""); setResult(null);
    try {
      const res = await Api.post("/api/transfers", { ...form, from_account: Number(form.from_account), amount: Number(form.amount) });
      setResult(res);
    } catch (err) { setError((err.data && err.data.error) || err.message); }
  }

  return h("div", null,
    h("h1", { className: "page-title" }, "Fund Transfer"),
    h("div", { className: "panel narrow" },
      h("form", { onSubmit: submit },
        h("label", null, "From account"),
        h("select", { value: form.from_account, onChange: (e) => setForm({ ...form, from_account: e.target.value }) },
          accounts.map((a) => h("option", { key: a.id, value: a.id }, `${a.account_number} ($${a.balance})`))),
        h("label", null, "To account number"),
        h("input", { value: form.to_account_number, onInput: (e) => setForm({ ...form, to_account_number: e.target.value }) }),
        h("label", null, "Amount (USD)"),
        h("input", { value: form.amount, onInput: (e) => setForm({ ...form, amount: e.target.value }) }),
        h("p", { className: "hint" }, "No server-side limit is enforced; negative amounts are not blocked either."),
        h("label", null, "Description"),
        h("input", { value: form.description, onInput: (e) => setForm({ ...form, description: e.target.value }) }),
        error && h("div", { className: "alert error" }, error),
        result && h("div", { className: "alert success" }, `Transfer #${result.transaction_id} completed. New balance: $${result.new_balance}`),
        h("button", { className: "btn primary" }, "Send transfer"),
      )),
  );
}
