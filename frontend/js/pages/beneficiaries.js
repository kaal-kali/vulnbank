
function BeneficiariesPage() {
  const [list, setList] = useState([]);
  const [form, setForm] = useState({ name: "", account_number: "", bank: "VulnBank" });
  const [error, setError] = useState("");

  async function load() { setList((await Api.get("/api/beneficiaries")).beneficiaries || []); }
  useEffect(() => { load(); }, []);

  async function add(e) {
    e.preventDefault(); setError("");
    try { await Api.post("/api/beneficiaries", form); setForm({ name: "", account_number: "", bank: "VulnBank" }); load(); }
    catch (err) { setError(err.message); }
  }
  async function remove(id) { await Api.del("/api/beneficiaries/" + id); load(); }

  return h("div", null,
    h("h1", { className: "page-title" }, "Beneficiary Management"),
    h("p", { className: "hint" }, "Beneficiary names are rendered as raw HTML below -- try a name like <img src=x onerror=alert(document.cookie)>."),
    error && h("div", { className: "alert error" }, error),
    h("div", { className: "panel narrow" },
      h("form", { onSubmit: add },
        h("label", null, "Name"),
        h("input", { value: form.name, onInput: (e) => setForm({ ...form, name: e.target.value }) }),
        h("label", null, "Account number"),
        h("input", { value: form.account_number, onInput: (e) => setForm({ ...form, account_number: e.target.value }) }),
        h("label", null, "Bank"),
        h("input", { value: form.bank, onInput: (e) => setForm({ ...form, bank: e.target.value }) }),
        h("button", { className: "btn primary" }, "Add beneficiary"))),
    h("div", { className: "panel" },
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "Name"), h("th", null, "Account #"), h("th", null, "Bank"), h("th", null, ""))),
        h("tbody", null, list.map((b) => h("tr", { key: b.id },
          h("td", null, b.id),
          // VULN[A05-09]: dangerouslySetInnerHTML with unsanitised data straight from the API (stored XSS sink)
          h("td", { dangerouslySetInnerHTML: { __html: b.name } }),
          h("td", null, b.account_number), h("td", null, b.bank),
          h("td", null, h("button", { className: "btn small danger", onClick: () => remove(b.id) }, "Delete"))))))),
  );
}
