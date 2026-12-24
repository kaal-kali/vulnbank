
function VulnIndexPage() {
  const [filter, setFilter] = useState("");
  const [cat, setCat] = useState("all");
  const cats = ["all", ...Array.from(new Set(VULN_INDEX.map((v) => v.cat)))];
  const rows = VULN_INDEX.filter((v) =>
    (cat === "all" || v.cat === cat) &&
    (v.name.toLowerCase().includes(filter.toLowerCase()) || v.module.toLowerCase().includes(filter.toLowerCase()) || v.id.toLowerCase().includes(filter.toLowerCase())));

  return h("div", null,
    h("h1", { className: "page-title" }, "Vulnerability Index"),
    h("div", { className: "alert info" },
      "This lab implements every OWASP Top 10:2025 category with multiple working demonstrations. ",
      "Full reproduction steps, example requests, impact and remediation live in ",
      h("code", null, "docs/VULNERABILITY_MAPPING.md"), " and the instructor-only walkthrough (not shown in this UI)."),
    h("div", { className: "panel" },
      h("div", { className: "inline-form" },
        h("input", { placeholder: "Filter by name, module or ID...", value: filter, onInput: (e) => setFilter(e.target.value), style: { width: "280px" } }),
        h("select", { value: cat, onChange: (e) => setCat(e.target.value) }, cats.map((c) => h("option", { key: c, value: c }, c))),
      ),
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "Category"), h("th", null, "Vulnerability"), h("th", null, "Module"), h("th", null, "Endpoint"))),
        h("tbody", null, rows.map((v) => h("tr", { key: v.id },
          h("td", null, h("span", { className: "badge" }, v.id)), h("td", null, v.cat), h("td", null, v.name), h("td", null, v.module),
          h("td", null, h("code", null, v.path))))))),
    h("p", { className: "hint" }, `Showing ${rows.length} of ${VULN_INDEX.length} documented findings.`),
  );
}
