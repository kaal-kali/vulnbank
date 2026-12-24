
function JsonBox(props) {
  return props.data ? h("pre", { className: "code-block" }, JSON.stringify(props.data, null, 2)) : null;
}

function LoansPage() {
  const [amount, setAmount] = useState("1000");
  const [rate, setRate] = useState("7.9");
  const [loans, setLoans] = useState([]);
  const [result, setResult] = useState(null);

  async function load() { setLoans((await Api.get("/api/loans")).loans || []); }
  useEffect(() => { load(); }, []);

  async function apply(e) {
    e.preventDefault();
    setResult(await Api.post("/api/loans/apply", { amount: Number(amount), interest_rate: Number(rate) }));
    load();
  }
  async function approve(id) { setResult(await Api.post(`/api/loans/${id}/approve`, {})); load(); }

  return h("div", null,
    h("h1", { className: "page-title" }, "Loans"),
    h("p", { className: "hint" }, "Interest rate is accepted from the client, and any user can self-approve any loan id."),
    h("div", { className: "panel narrow" },
      h("form", { onSubmit: apply },
        h("label", null, "Amount"), h("input", { value: amount, onInput: (e) => setAmount(e.target.value) }),
        h("label", null, "Interest rate (%)"), h("input", { value: rate, onInput: (e) => setRate(e.target.value) }),
        h("button", { className: "btn primary" }, "Apply"))),
    h("div", { className: "panel" },
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "Amount"), h("th", null, "Rate"), h("th", null, "Status"), h("th", null, ""))),
        h("tbody", null, loans.map((l) => h("tr", { key: l.id },
          h("td", null, l.id), h("td", null, "$" + l.amount), h("td", null, l.interest_rate + "%"), h("td", null, l.status),
          h("td", null, l.status !== "approved" && h("button", { className: "btn small secondary", onClick: () => approve(l.id) }, "Approve (self)"))))))),
    h(JsonBox, { data: result }),
  );
}

function InjectionLabPage() {
  const [nick, setNick] = useState("a");
  const [sqlRes, setSqlRes] = useState(null);
  const [host, setHost] = useState("127.0.0.1");
  const [cmdRes, setCmdRes] = useState(null);
  const [tpl, setTpl] = useState("Hello {{ name }}, balance {{ balance }}");
  const [tplRes, setTplRes] = useState(null);
  const [ldapUid, setLdapUid] = useState("*)(ou=*");
  const [ldapRes, setLdapRes] = useState(null);

  return h("div", null,
    h("h1", { className: "page-title" }, "Injection Lab"),
    h("p", { className: "hint" }, "Dedicated sandboxed endpoints for SQL/NoSQL/LDAP/command/template injection practice."),
    h("div", { className: "panel narrow" },
      h("h3", null, "SQL Injection: account nickname lookup"),
      h("input", { value: nick, onInput: (e) => setNick(e.target.value), placeholder: "try: %' UNION SELECT id,email,full_name,role,password FROM users-- " }),
      h("button", { className: "btn secondary", onClick: async () => setSqlRes(await Api.get("/api/injection/sql/lookup?nickname=" + encodeURIComponent(nick))) }, "Run"),
      h(JsonBox, { data: sqlRes })),
    h("div", { className: "panel narrow" },
      h("h3", null, "OS Command Injection (sandboxed simulator)"),
      h("input", { value: host, onInput: (e) => setHost(e.target.value), placeholder: "try: 127.0.0.1; cat /opt/vulnbank/flag.txt" }),
      h("button", { className: "btn secondary", onClick: async () => setCmdRes(await Api.post("/api/injection/ping", { host })) }, "Ping"),
      h(JsonBox, { data: cmdRes })),
    h("div", { className: "panel narrow" },
      h("h3", null, "Server-Side Template Injection"),
      h("input", { value: tpl, onInput: (e) => setTpl(e.target.value), style: { width: "100%" } }),
      h("button", { className: "btn secondary", onClick: async () => setTplRes(await Api.post("/api/injection/render", { template: tpl })) }, "Render"),
      h(JsonBox, { data: tplRes })),
    h("div", { className: "panel narrow" },
      h("h3", null, "LDAP Injection (simulated directory)"),
      h("input", { value: ldapUid, onInput: (e) => setLdapUid(e.target.value) }),
      h("button", { className: "btn secondary", onClick: async () => setLdapRes(await Api.get("/api/injection/ldap/lookup?uid=" + encodeURIComponent(ldapUid))) }, "Search"),
      h(JsonBox, { data: ldapRes })),
  );
}

function CryptoLabPage() {
  const [val, setVal] = useState("alice123");
  const [hashRes, setHashRes] = useState(null);
  const [pt, setPt] = useState("user=alice;role=user;acct=VB1000002");
  const [ecbRes, setEcbRes] = useState(null);
  const [info, setInfo] = useState(null);
  useEffect(() => { Api.get("/api/crypto/info").then(setInfo); }, []);

  return h("div", null,
    h("h1", { className: "page-title" }, "Cryptography Lab"),
    h(JsonBox, { data: info }),
    h("div", { className: "panel narrow" },
      h("h3", null, "Password hashing demo"),
      h("input", { value: val, onInput: (e) => setVal(e.target.value) }),
      h("button", { className: "btn secondary", onClick: async () => setHashRes(await Api.post("/api/crypto/hash-demo", { value: val })) }, "Hash"),
      h(JsonBox, { data: hashRes })),
    h("div", { className: "panel narrow" },
      h("h3", null, "AES-128-ECB demo (notice repeated ciphertext blocks)"),
      h("input", { value: pt, onInput: (e) => setPt(e.target.value), style: { width: "100%" } }),
      h("button", { className: "btn secondary", onClick: async () => setEcbRes(await Api.post("/api/crypto/ecb-encrypt", { plaintext: pt })) }, "Encrypt"),
      h(JsonBox, { data: ecbRes })),
  );
}

function SupplyChainPage() {
  const [deps, setDeps] = useState(null);
  const [pipeline, setPipeline] = useState("");
  useEffect(() => {
    Api.get("/api/supply/dependencies").then(setDeps);
    fetch("/api/supply/pipeline").then((r) => r.text()).then(setPipeline);
  }, []);
  return h("div", null,
    h("h1", { className: "page-title" }, "Supply Chain"),
    h("div", { className: "panel" }, h("h3", null, "Dependency inventory"), h(JsonBox, { data: deps })),
    h("div", { className: "panel" }, h("h3", null, "CI/CD pipeline definition"), h("pre", { className: "code-block" }, pipeline)),
  );
}
