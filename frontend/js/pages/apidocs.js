
function ApiDocsPage() {
  const [spec, setSpec] = useState(null);
  useEffect(() => { Api.get("/api/openapi.json").then(setSpec).catch(() => setSpec({ paths: {}, info: {} })); }, []);
  if (!spec || !spec.paths) return h("div", null, "Loading OpenAPI document...");
  const paths = Object.entries(spec.paths);
  return h("div", null,
    h("h1", { className: "page-title" }, "API Documentation"),
    h("p", { className: "hint" }, `${spec.info.title} v${spec.info.version} -- ${spec.info.description}`),
    h("p", null, h("a", { href: "/api/openapi.json", target: "_blank" }, "Raw OpenAPI 3.0 JSON"), " -- import into Postman or Swagger UI."),
    h("div", { className: "panel" },
      paths.map(([path, methods]) => h("div", { key: path, className: "api-row" },
        h("div", { className: "api-path" }, h("code", null, path)),
        Object.entries(methods).map(([m, op]) => h("div", { key: m, className: "api-method" },
          h("span", { className: `method-badge ${m}` }, m.toUpperCase()), " ", op.summary))))),
  );
}
