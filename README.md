# VulnBank — OWASP Top 10:2025 Security Testing Lab

> **INTENTIONALLY VULNERABLE APPLICATION.** Every account, balance, SSN, card
> number and secret in this project is fictional. Do not reuse any password,
> key or pattern from this codebase anywhere else. Run it only on `localhost`
> or inside an isolated, authorized test network. See [SAFETY.md](SAFETY.md).

VulnBank is a fictional online banking application built to let penetration
testers practice against a realistic, full-stack target that deliberately
implements every category of the **OWASP Top 10:2025**, each with several
independent, working vulnerabilities (not just a static description page).

It ships with two complementary surfaces:

- **VulnBank Academy** (`#/academy`) — PortSwigger-/HTB-style **hands-on labs**.
  Students actually exploit each vulnerability; the **server** validates the
  exploit (auto-detected, or by submitting a recovered flag) before a challenge
  is marked solved. Student vs. Instructor modes, progressive hints, per-student
  progress, an instructor dashboard, a three-pane lab workspace, and per-lab
  Burp Suite guides. See [`docs/ACADEMY.md`](docs/ACADEMY.md).
- **OWASP Top 10 reference portal** (`#/owasp`) — a persistent sidebar of all 10
  categories with a 13-section walkthrough per finding; **97 documented
  scenarios** (A05 Injection alone has 17: SQL classic/blind/error/union/
  second-order, NoSQL, OS command, LDAP, XPath, XXE, SSTI, EL, reflected/stored/
  DOM XSS, HTML, ORM, header/CRLF).

- **Backend:** Python 3, standard library only (no Flask/Django — see
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for why and how), SQLite by
  default or PostgreSQL via Docker Compose.
- **Frontend:** a React-style single-page app (function components, hooks,
  hash router) built on a small dependency-free runtime because this
  environment has no registry access to fetch React itself — see
  [`frontend/vendor/mini-react.js`](frontend/vendor/mini-react.js) for the
  one-paragraph explanation and the drop-in path back to real React.
- **API:** REST, documented at `/api-docs` in the app and via
  `/api/openapi.json` (OpenAPI 3.0, importable into Postman/Swagger UI).

## Quick start

### Option A — zero dependencies (SQLite, runs directly on the host)

```bash
cd vulnbank
python3 run.py
```

This seeds a fresh SQLite database on first run and starts the app on
`http://127.0.0.1:8000`. No `pip install` is required for this mode.

### Option B — Docker Compose (PostgreSQL + isolated internal service)

```bash
cd vulnbank
docker compose up --build
```

This starts three containers on an internal Docker network:

| Service            | Purpose                                             | Host exposure        |
|---------------------|------------------------------------------------------|-----------------------|
| `app`               | VulnBank itself                                       | `127.0.0.1:8000` only |
| `db`                | PostgreSQL                                            | not published         |
| `internal-service`  | Simulated internal admin panel (SSRF target)          | not published         |

Open `http://127.0.0.1:8000`.

### Demo accounts (all fictional)

| Role           | Email                     | Password     |
|----------------|---------------------------|--------------|
| Administrator  | admin@vulnbank.test        | admin123     |
| Manager        | maria@vulnbank.test        | manager123   |
| Support Agent  | sam@vulnbank.test          | support123   |
| Premium User   | priya@vulnbank.test        | premium123   |
| Normal User    | alice@vulnbank.test        | alice123     |
| Normal User    | bob@vulnbank.test          | bob123       |
| Default/test    | test@vulnbank.test         | test         |

### Resetting the lab

The database and uploaded/public/log files can be restored to the seeded
state at any time, from the UI or the API:

```bash
curl -X POST http://127.0.0.1:8000/api/lab/reset      # if curl is usable in your network
# or, from Python:
python3 -c "import urllib.request; urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/api/lab/reset', method='POST'))"
# or standalone (without the server running):
python3 -m backend.seed
```

## What's in the box

```
vulnbank/
├── backend/            Python stdlib HTTP app: framework, security helpers, DB layer,
│                       AES/SQL/XSS/SSRF/etc. simulators, and one module per OWASP module area
│   └── modules/        core_auth, core_banking, core_content, a01_access .. a10_exceptions
├── internal/           Simulated internal-only service (the SSRF target) + its Dockerfile
├── frontend/           Single-page app: index.html, css/, js/pages/*, vendor/mini-react.js
├── tests/              Automated backend + frontend smoke/integration tests (see below)
├── docs/               Architecture, vulnerability mapping, pentest checklist, Burp guide,
│                       remediation guide, API docs notes
├── instructor/         Instructor-only full exploitation walkthrough (not linked from the UI)
├── supply_chain_fixtures/, ci/   Fixture files for SCA/SBOM scanners and an insecure pipeline sample
├── docker-compose.yml, Dockerfile, internal/Dockerfile
├── run.py              Entry point (`python3 run.py`)
└── requirements.txt    Only needed for the Docker/PostgreSQL profile
```

## Testing this lab

- **Browser:** the SPA at `/` covers every module (dashboard, transfers,
  accounts, beneficiaries, documents, support, admin, crypto/injection/
  supply-chain labs, API docs, vulnerability index).
- **Burp Suite / OWASP ZAP:** point the proxy at `127.0.0.1:8000`; see
  [`docs/BURP_TESTING_GUIDE.md`](docs/BURP_TESTING_GUIDE.md).
- **Postman / curl / httpie:** import `/api/openapi.json`.
- **SQLMap:** `sqlmap -u "http://127.0.0.1:8000/api/injection/sql/lookup?nickname=a"`
  or target the login body (`POST /api/auth/login`, `--data '{"email":"a","password":"b"}'
  --headers "Content-Type: application/json"`).
- **Nmap:** `nmap -p 8000,9100 127.0.0.1` (the internal service is reachable
  directly only when running outside Docker; inside Compose it is isolated,
  matching the SSRF scenario's intent).
- Full findings list: [`docs/VULNERABILITY_MAPPING.md`](docs/VULNERABILITY_MAPPING.md).
- **PDF version of all walkthroughs** (mapping, checklist, Burp guide,
  remediation, instructor notes in one 83-page file):
  [`docs/pdf/VulnBank_Vulnerability_Walkthrough.pdf`](docs/pdf/VulnBank_Vulnerability_Walkthrough.pdf).
  Regenerate after editing any doc with `python3 tools/md_to_pdf.py`.
- Step-by-step exploitation for every finding (instructor-only):
  [`instructor/INSTRUCTOR_WALKTHROUGH.md`](instructor/INSTRUCTOR_WALKTHROUGH.md).

## Automated tests included in this repo

```bash
# Backend: imports every module, seeds the DB, boots the server, and exercises
# representative exploits for each OWASP category end-to-end over real HTTP.
python3 tests/test_vulns.py

# Frontend: parses/executes every page component in a minimal DOM shim and
# renders them (catches JS syntax errors and component-render crashes).
node tests/frontend_smoke/run.js

# Frontend <-> live backend integration (requires the backend to be running
# separately, e.g. `python3 run.py &`):
node tests/frontend_smoke/live_flow.js
```

## Why no npm/React build and no Flask?

This project was built in a network-restricted sandbox with no reachable
package registry (npm, PyPI, unpkg/jsdelivr CDNs all return 403). Rather than
leave placeholders, the backend is written directly against the Python
standard library (`http.server`, no third-party dependency to install) and
the frontend uses a small, documented hyperscript/hooks runtime that mirrors
React's programming model closely enough that porting to real React + a JSX
build step is a drop-in change with no component rewrites. Details in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Safety

Read [`SAFETY.md`](SAFETY.md) before deploying this anywhere other than your
own machine or an authorized, isolated lab network.
