
function DocumentsPage() {
  const [docs, setDocs] = useState([]);
  const [file, setFile] = useState("");
  const [downloadName, setDownloadName] = useState("seed_statement_alice.txt");
  const [content, setContent] = useState(null);
  const [error, setError] = useState("");
  const [importUrl, setImportUrl] = useState("http://internal-service:9100/");
  const [importResult, setImportResult] = useState(null);

  async function load() { setDocs((await Api.get("/api/documents")).documents || []); }
  useEffect(() => { load(); }, []);

  async function upload(e) {
    e.preventDefault(); setError("");
    try { await Api.post("/api/documents/upload", { filename: file || "note.txt", content: "Hello from VulnBank lab" }); setFile(""); load(); }
    catch (err) { setError(err.message); }
  }
  async function download(e) {
    e.preventDefault(); setError(""); setContent(null);
    try {
      const res = await fetch("/api/documents/download?file=" + encodeURIComponent(downloadName), {
        headers: { Authorization: "Bearer " + Api.token() }, credentials: "include" });
      setContent(await res.text());
    } catch (err) { setError(err.message); }
  }
  async function importFromUrl(e) {
    e.preventDefault(); setError(""); setImportResult(null);
    try { setImportResult(await Api.post("/api/documents/import-url", { url: importUrl })); }
    catch (err) { setError(err.message); }
  }

  return h("div", null,
    h("h1", { className: "page-title" }, "Document Upload & Download"),
    error && h("div", { className: "alert error" }, error),
    h("div", { className: "panel narrow" },
      h("h3", null, "Upload"),
      h("form", { onSubmit: upload },
        h("input", { value: file, onInput: (e) => setFile(e.target.value), placeholder: "filename.txt (try ../../x.txt)" }),
        h("button", { className: "btn secondary" }, "Upload"))),
    h("div", { className: "panel narrow" },
      h("h3", null, "Download by file name"),
      h("form", { onSubmit: download },
        h("input", { value: downloadName, onInput: (e) => setDownloadName(e.target.value) }),
        h("p", { className: "hint" }, "Try: ../secrets/fake_secrets.txt"),
        h("button", { className: "btn secondary" }, "Download")),
      content && h("pre", { className: "code-block" }, content)),
    h("div", { className: "panel" },
      h("h3", null, "My documents"),
      h("table", { className: "table" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "File"), h("th", null, ""))),
        h("tbody", null, docs.map((d) => h("tr", { key: d.id },
          h("td", null, d.id), h("td", null, d.filename),
          h("td", null, h("a", { href: "/api/documents/" + d.id, target: "_blank" }, "open (by id)"))))))),
    h("div", { className: "panel narrow" },
      h("h3", null, "Import statement from URL (SSRF demo)"),
      h("form", { onSubmit: importFromUrl },
        h("input", { value: importUrl, onInput: (e) => setImportUrl(e.target.value), style: { width: "320px" } }),
        h("p", { className: "hint" }, "Try http://internal-service:9100/internal/admin"),
        h("button", { className: "btn secondary" }, "Import")),
      importResult && h("pre", { className: "code-block" }, JSON.stringify(importResult, null, 2))),
  );
}
