
function SupportPage() {
  const [tickets, setTickets] = useState([]);
  const [form, setForm] = useState({ subject: "", message: "" });
  const [error, setError] = useState("");
  const user = Api.user();
  const isStaff = user && ["support", "manager", "admin"].includes(user.role);

  async function load() { setTickets((await Api.get("/api/support/tickets")).tickets || []); }
  useEffect(() => { load(); }, []);

  async function open(e) {
    e.preventDefault(); setError("");
    try { await Api.post("/api/support/tickets", form); setForm({ subject: "", message: "" }); load(); }
    catch (err) { setError(err.message); }
  }
  async function reply(id, text) {
    try { await Api.post(`/api/support/tickets/${id}/reply`, { reply: text, status: "answered" }); load(); }
    catch (err) { setError(err.message); }
  }

  return h("div", null,
    h("h1", { className: "page-title" }, "Customer Support"),
    error && h("div", { className: "alert error" }, error),
    h("div", { className: "panel narrow" },
      h("h3", null, "Open a ticket"),
      h("form", { onSubmit: open },
        h("input", { value: form.subject, onInput: (e) => setForm({ ...form, subject: e.target.value }), placeholder: "Subject" }),
        h("textarea", { value: form.message, onInput: (e) => setForm({ ...form, message: e.target.value }), placeholder: "Message" }),
        h("button", { className: "btn primary" }, "Submit"))),
    h("div", { className: "panel" },
      h("h3", null, isStaff ? "All tickets" : "My tickets"),
      h("p", { className: "hint" }, "Any authenticated user can open /api/support/tickets/{id} directly for another customer's ticket."),
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "Subject"), h("th", null, "Status"), h("th", null, "Reply"), isStaff && h("th", null, ""))),
        h("tbody", null, tickets.map((t) => h("tr", { key: t.id },
          h("td", null, h("a", { href: "#/support/" + t.id }, "#" + t.id)), h("td", null, t.subject), h("td", null, t.status),
          h("td", null, t.reply || "-"),
          isStaff && h("td", null, h("button", { className: "btn small secondary", onClick: () => reply(t.id, "Thanks, resolved.") }, "Quick reply"))))))),
  );
}

function TicketDetailPage(props) {
  const [ticket, setTicket] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => { Api.get("/api/support/tickets/" + props.id).then(setTicket).catch((e) => setError(e.message)); }, [props.id]);
  return h("div", null,
    h("h1", { className: "page-title" }, "Ticket #" + props.id),
    h("p", { className: "hint" }, "No ownership check: change the ID in the URL to view any customer's ticket."),
    error && h("div", { className: "alert error" }, error),
    ticket && h("pre", { className: "code-block" }, JSON.stringify(ticket, null, 2)),
  );
}
