# VulnBank Academy — Hands-On Penetration Testing Labs

The Academy turns VulnBank into a PortSwigger-/HTB-style training platform:
students **discover and exploit** vulnerabilities themselves, and the **server**
decides whether a lab is solved. There is no front-end-only "click Launch Lab =
done" completion anywhere.

Open it at `http://127.0.0.1:8000/#/academy`.

## How a lab works

Each challenge has:
- a **challenge id** and its own **isolated vulnerable endpoints** under
  `/api/lab/<id>/...` (exploiting a lab never corrupts the main banking data);
- **two modes** — Student (objective, scenario, task, progressive hints, flag
  submission; no solution shown) and Instructor (adds root cause, vulnerable
  code, methodology, Burp steps, payload, remediation, secure code, walkthrough,
  and the answer-key flag);
- **server-side validation**: a lab is marked solved only when the backend
  observes the exploit — either auto-detected (e.g. an admin bot renders a
  stored XSS payload and the beacon fires; a forged `alg:none` admin token is
  accepted; a balance is pushed over the threshold by a coupon race) or by the
  student submitting a flag they recovered, which `/api/challenges/<id>/submit`
  checks against the server-held secret;
- **per-student progress**: status, attempts, hints used, score, timestamps;
- **reset**: `POST /api/challenges/<id>/reset` clears your progress and isolated
  state for that lab.

### Completion is never client-side

`mark_solved()` lives in the backend and is called only by the validated lab
endpoints or by a correct `/submit`. The UI reflects the server's status; it
cannot set it.

## The three-pane lab workspace

- **Left** — instructions: objective, scenario, starting conditions, your task
  (and, in instructor mode, the full walkthrough + answer key).
- **Center** — the target endpoint, credentials (where relevant), a Burp Suite
  testing guide, and an optional in-page request runner (you can equally use
  Burp, Postman or curl).
- **Right** — progressive hints (each costs score), the flag submission box, and
  your live progress.

## Challenge catalogue

| ID | OWASP | Title | Verify |
|----|-------|-------|--------|
| sqli-auth-bypass | A05 | SQL Injection - Authentication Bypass | auto |
| sqli-hidden-records | A05 | SQL Injection - Retrieve Hidden Records | flag |
| sqli-blind | A05 | Blind SQL Injection - Boolean-Based | flag |
| nosql-auth-bypass | A05 | NoSQL Injection - Authentication Bypass | auto |
| stored-xss-support | A05 | Stored XSS - Support Ticket to Admin | auto (admin bot) |
| reflected-xss-search | A05 | Reflected XSS - Search | auto (beacon) |
| dom-xss-fragment | A05 | DOM-Based XSS - URL Fragment | auto (beacon) |
| cmd-injection | A05 | OS Command Injection (sandboxed) | flag |
| ssti-greeting | A05 | Server-Side Template Injection | flag |
| xxe-invoice | A05 | XML External Entity (XXE) | flag |
| idor-statement | A01 | IDOR - Read Another User's Statement | flag |
| jwt-none | A01 | JWT Manipulation - alg:none | auto |
| idor-mass-assign | A01 | Vertical Privilege Escalation (Mass Assignment) | auto |
| auth-enum-reset | A07 | Username Enumeration + Weak Reset | auto |
| race-coupon | A06 | Race Condition - Coupon Double-Spend | auto |
| misconfig-debug | A02 | Security Misconfiguration - Exposed Debug Endpoint | flag |
| supply-depconfusion | A03 | Software Supply Chain - Dependency Confusion | flag |
| crypto-md5 | A04 | Cryptographic Failures - Crack a Weak Hash | flag |
| integrity-webhook | A08 | Data Integrity - Forge an Unverified Webhook | auto |
| logging-bypass | A09 | Logging Failures - Attack Without a Trace | auto |
| exception-failopen | A10 | Exceptional Conditions - Fail-Open Auth | auto |

All 10 OWASP Top 10:2025 categories are covered (21 challenges total).

More can be added by appending to `backend/challenges.py` (metadata + solution)
and `backend/modules/challenge_labs.py` (the vulnerable endpoint + the
`mark_solved` condition). The OWASP Top 10 reference portal at `#/owasp` (97
documented scenarios across all 10 categories) complements these graded labs.

## Instructor mode

- In the Academy, click **Instructor mode** and enter the instructor key
  (default `instructor-demo-key`, override with the `INSTRUCTOR_KEY` env var).
- The **Instructor Dashboard** (`#/academy/instructor`) shows every student's
  solved count, score and per-challenge status, plus the full answer key.
- API: `GET /api/instructor/overview` and `GET /api/instructor/events` (both
  require header `X-Instructor-Key`).

## Worked example — Stored XSS (A05)

1. Student opens `stored-xss-support`, reads the objective (get a script to run
   in the admin's browser).
2. Student submits a support ticket whose message is e.g.
   `<img src=x onerror="fetch('/api/lab/stored-xss-support/beacon?id='+window.__tid)">`.
3. The admin review path (`/admin-view/{id}`) renders the message as raw HTML.
   The simulated **admin bot** (`/admin-bot/{id}`) opens the ticket; if the
   stored HTML contains an executing script that hits the lab beacon, the
   server records execution and marks the challenge solved, returning the flag.
4. A ticket with a plain (non-scripting) message does **not** solve it — the
   student must craft a working payload.

## Worked example — SQL Injection auth bypass (A05)

1. Student opens `sqli-auth-bypass`; the only known fact is the admin username.
2. `POST /api/lab/sqli-auth-bypass/login` builds its query by string
   concatenation. Sending `username = administrator'--` comments out the
   password check.
3. The server sees an admin row returned via injection (admin role, wrong
   password) and marks the lab solved, returning the flag.

## Safety

All lab endpoints are localhost/lab-only and sandboxed exactly like the rest of
VulnBank (see `SAFETY.md`): the command-injection and XXE labs use the
simulators (no real process/file access), and challenge state is isolated in
dedicated tables that the lab reset restores.
