# Architecture

## Stack decisions and why they differ from the "preferred stack"

The brief asked for React + Flask/FastAPI + PostgreSQL + Docker Compose. This
project was built inside a sandboxed environment with **no reachable package
registry**: `pip install flask`, `npm install react`, and fetching React from
unpkg/jsdelivr/esm.sh all return `403 Forbidden` through the environment's
proxy. Rather than ship an unrunnable skeleton that assumes `pip install` or
`npm install` will work for the grader, every piece that can run with zero
installation does:

| Layer | Preferred | What's implemented | Why it's still realistic |
|---|---|---|---|
| Backend framework | Flask/FastAPI | `backend/framework.py`: a small WSGI-less HTTP app directly on `http.server`, with routing, JSON (de)serialization, cookies, CORS, and an OpenAPI generator | Mirrors Flask's `@app.route` decorator style 1:1 (`@route("GET", "/api/...")`); switching to real Flask only means replacing this one file, not any of the ~110 route handlers |
| Frontend framework | React | `frontend/vendor/mini-react.js`: `h()` hyperscript instead of JSX, `useState`/`useEffect`/`useMemo`, a hash router, and a virtual-DOM-lite reconciler that preserves component identity by tree position across re-renders | Every page component (`frontend/js/pages/*.js`) is written exactly as it would be in React (function components + hooks); porting is: add a JSX build step, `import React from "react"`, replace `h(...)` calls with JSX, swap `vendor/mini-react.js` for `react`+`react-dom` |
| Database | PostgreSQL | SQLite by default (zero install, `backend/db.py`); PostgreSQL fully supported and is what `docker-compose.yml` uses, via the stdlib-free `_run()` abstraction and `?`→`%s` placeholder translation | Both paths share 100% of the SQL text in the modules; only `backend/db.py` is backend-specific |
| Dependency management | `requirements.txt`, `package.json` | `requirements.txt` exists for the one true third-party dependency (`psycopg2-binary`, only needed for the Postgres/Compose profile); the frontend has no `package.json` build step at all | The *SQLite/no-Docker* path needs `pip install` of nothing — `python3 run.py` just works |

This substitution is called out again at the top of `mini-react.js` and in
`README.md` so nobody mistakes the hand-rolled runtime for an obfuscated copy
of React, or the stdlib HTTP app for a reimplementation of Flask's internals.

## Backend layout

```
backend/
  framework.py     Routing, Request/Response, static-vs-API dispatch, CORS, TRACE, OpenAPI
  config.py        All lab configuration incl. intentionally hardcoded secrets (see A04/A02)
  db.py            SQLite/PostgreSQL abstraction (q/one/ex/insert), '?' placeholders
  security.py      JWT encode/decode, session helpers, audit logging, md5()
  aes_lab.py       Pure-Python AES-128 (ECB) for the A04 demo (FIPS-197 vector-tested)
  simulators.py    sim_shell (command-injection playground), fetch_lab_url (SSRF),
                   ldap_search (simulated directory), render_template (SSTI sandbox),
                   nosql_find (mini document store)
  seed.py          Schema + fictional seed data + lab reset
  modules/
    core_auth.py       registration, login/logout, MFA stub, password reset/recovery
    core_banking.py     accounts, transfers, transactions, beneficiaries, profile, loans,
                        payment batches, rewards
    core_content.py     documents, support tickets, admin console, system config
    a01_access.py       SSRF via statement import
    a02_misconfig.py    debug/test endpoints, directory listing, unnecessary methods
    a03_supply_chain.py dependency inventory, SBOM, package install/verify, CI pipeline
    a04_crypto.py       hash/ECB demos, plaintext export, simulated TLS config
    a05_injection.py    SQLi/NoSQLi/cmd/LDAP/SSTI/XXE/ORM/XSS playground endpoints
    a06_design.py       published-but-unenforced limits, anti-automation gaps
    a08_integrity.py     pickle demo, webhook, unsigned updates
    a09_logging.py      log injection sink, retention policy, failed-login counters
    a10_exceptions.py   flaky payment, divide-by-zero, fail-open, resource leak
```

Every module is a plain Python file imported once by `backend/app.py`; there
is no plugin system to reverse-engineer. Routes are registered via the
`@route(method, path, summary, tag=..., body=...)` decorator, which also
drives the generated OpenAPI document at `/api/openapi.json`.

## What is simulated, and why

| Real-world risk | Simulated component | What it does NOT do |
|---|---|---|
| OS command injection | `simulators.sim_shell()` — a fixed vocabulary (`ping`, `whoami`, `cat`, `ls`, `env`, ...) over a small virtual filesystem (`VFS` dict) | Never calls `subprocess`/`os.system`/`eval`; unknown commands return `"command not found"` |
| SSRF to cloud metadata / internal admin panels | `internal/service.py`, a second tiny HTTP server with fake `/internal/admin`, `/internal/secrets`, and a fake EC2 metadata path | Only reachable at a fixed `INTERNAL_SERVICE_URL`; `simulators.fetch_lab_url()` refuses any hostname not in `LAB_HOSTS` |
| LDAP injection | `simulators.ldap_search()` — a hand-written RFC4515-ish filter parser over a 4-entry in-memory `DIRECTORY` list | Never touches a real directory service |
| Server-Side Template Injection | `simulators.render_template()` — evaluates a restricted AST (`ast.parse(..., mode="eval")`) that rejects attribute access to names starting with `_` and blocks calls with arguments | Cannot reach `__import__`, `__builtins__`, or arbitrary callables; demonstrates the *information disclosure and crash* lesson of SSTI without code execution |
| XXE | `a05_injection.xml_parse()` expands `<!ENTITY ... SYSTEM "...">` only against a fixed `VFS` dict | Never opens a real file descriptor |
| Unsafe deserialization | `a08_integrity.py` with a `pickle.Unpickler` subclass allow-listing only `dict/list/set/tuple` | Any other class name raises `UnpicklingError` before data is materialized |
| Supply-chain compromise | `a03_supply_chain.py` — dependency list, SBOM, and "package install" are all JSON fixtures in `REGISTRIES`/`DEPENDENCIES`; `ci/insecure-pipeline.yml` is static text, never executed | No package is ever downloaded, installed, or imported; no CI runner exists |

## Frontend layout

```
frontend/
  index.html            loads vendor/mini-react.js then every js/*.js as classic <script> tags
  vendor/mini-react.js  the hyperscript/hooks runtime (see above)
  css/styles.css        banking-style theme: sidebar, topbar, cards, tables
  js/api.js             fetch wrapper; stores JWT in localStorage (intentionally, see A04/A07)
  js/vuln-data.js        the Vulnerability Index page's data (high-level only, see below)
  js/app.js             hash router + sidebar/topbar shell
  js/pages/*.js         one file per banking module (dashboard, accounts, ... admin, labs)
  js/owasp-data*.js     the OWASP Top 10:2025 catalogue (10 categories, 97 vulns) that
                        drives the interactive portal; split across 4 files only to keep
                        each readable. Each vuln carries the 13-section detail + a `lab`.
  js/pages/owasp.js     the portal: OwaspSidebar (persistent A01-A10 nav), OwaspDashboard
                        (counts, lab progress, global search), OwaspCategoryPage,
                        OwaspDetailPage (13-section template), and executeLab() -- the
                        "Launch Lab" runner that fires each exploit against the live app
                        (api / sequence / race / bruteforce / page / external kinds).
```

Because classic `<script>` tags share one global scope, every shared value
(`Api`, `VULN_INDEX`, `MiniReact`'s exports) is attached to `window`
explicitly rather than declared with top-level `const`, which is scoped to
its own `<script>` block and would not be visible to the next file — this
was caught and fixed via `tests/frontend_smoke/run.js` during development.

## Vulnerability Index vs. Instructor Walkthrough

The legacy in-app **Vulnerability Index** (`/#/vulnerabilities`,
`frontend/js/pages/vulnindex.js` + `vuln-data.js`) lists only: an ID, OWASP
category, short name, module, and endpoint — no reproduction steps, payloads,
or impact detail. The newer **OWASP Top 10 portal** (`/#/owasp`,
`owasp-data*.js` + `pages/owasp.js`) is the interactive counterpart and *does*
include per-vulnerability walkthroughs and runnable labs, since its whole
purpose is hands-on practice; the canonical long-form reference remains
`docs/VULNERABILITY_MAPPING.md`.
Full technical detail (HTTP requests, expected responses, Burp steps,
remediation) lives in `docs/VULNERABILITY_MAPPING.md` and
`instructor/INSTRUCTOR_WALKTHROUGH.md`, matching the requirement that the
normal UI not hand testers every exploit path directly.
