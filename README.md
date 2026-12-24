# VulnBank Academy — Hands-On OWASP Top 10 Labs

> **INTENTIONALLY VULNERABLE TRAINING APP.** Everything is fictional. Run it
> only on `localhost` or an isolated, authorized training network. See
> [`SAFETY.md`](SAFETY.md).

VulnBank Academy is a hands-on penetration-testing lab, in the style of the
PortSwigger Web Security Academy / HTB. It is **labs only** — there is no
banking website and no read-only "vulnerability description" portal. You open a
challenge, actually exploit it (in the browser, or with Burp Suite / Postman /
curl), and the **server** decides whether you solved it.

- **21 hands-on challenges across all 10 OWASP Top 10:2025 categories.**
- **Server-side validation.** A lab is marked solved only when the backend
  observes the exploit (auto-detected) or you submit a flag you recovered.
  Reading the page or clicking a button never completes a lab.
- **Student vs Instructor mode.** Students see the objective, scenario, task and
  progressive hints — never the solution. Instructors (with the instructor key)
  see the full walkthrough, vulnerable/secure code, payload and answer key.
- **Three-pane workspace** per lab (instructions | target + Burp guide + request
  runner | hints + flag submission + progress) and an **instructor dashboard**.

## Quick start

```bash
cd vulnbank
python3 run.py
```

No `pip install` is needed for the default SQLite mode. Open
`http://127.0.0.1:8000` — it lands directly on the challenge catalogue.

First run auto-seeds the database. If you are upgrading from an older build,
reset the DB once so the new tables are created:

```bash
rm -rf lab_data && python3 run.py      # or: python3 -m backend.seed
```

### Instructor mode

Solutions and the student-progress dashboard are gated by a key (default
`instructor-demo-key`; override with the `INSTRUCTOR_KEY` env var):

```bash
INSTRUCTOR_KEY="your-key" python3 run.py
```

In the app, click **Instructor mode** on any lab (or open **Instructor
dashboard**) and enter the key.

## How a lab works

- Each challenge has its own **isolated vulnerable endpoints** under
  `/api/lab/<id>/...` — exploiting a lab never corrupts another.
- Progress is tracked per **student name** (set it on the catalogue page; if you
  also pass an `X-Student` header from Burp/Postman it is used instead).
- Submit a recovered flag at the lab, or trigger the auto-verified condition;
  the backend validates it via `POST /api/challenges/<id>/submit`.
- Reset a lab anytime with the **Reset** button (or `POST
  /api/challenges/<id>/reset`); reset the whole DB with `POST /api/lab/reset`.

Full details, the challenge catalogue and worked examples are in
[`docs/ACADEMY.md`](docs/ACADEMY.md). Architecture notes (the stdlib backend and
the dependency-free React-style frontend) are in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Testing

```bash
python3 tests/test_challenges.py          # exploit every lab over HTTP, server-validated (24 checks)
node    tests/frontend_smoke/typing_test.js  # input focus/typing regression
node    tests/frontend_smoke/run.js          # frontend render smoke test
python3 run.py &                             # then:
node    tests/frontend_smoke/live_flow.js    # real frontend <-> live backend integration
```

## Safety

Read [`SAFETY.md`](SAFETY.md). The command-injection and XXE labs use safe
simulators (no real process/file access); all challenge state is isolated and
restored by the lab reset; everything binds to `127.0.0.1` by default.
