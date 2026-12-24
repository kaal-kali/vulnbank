# Burp Suite Testing Guide — VulnBank

## 1. Proxy setup
1. Burp → Proxy → Options: confirm a listener on `127.0.0.1:8080` (default).
2. Configure your browser (or use Burp's embedded Chromium) to use `127.0.0.1:8080` as its HTTP/HTTPS proxy.
3. Install the Burp CA certificate (not required here since VulnBank serves plain HTTP by default — only needed if you front it with TLS yourself).
4. Browse to `http://127.0.0.1:8000` and log in as `alice@vulnbank.test` / `alice123` to seed Proxy history with a baseline authenticated session.

## 2. Target scope
Target → Scope: add `http://127.0.0.1:8000` (and `http://127.0.0.1:9100` only
if you intentionally want the internal-service SSRF target in scope for a
direct-access comparison — in Docker Compose it won't be reachable at all,
matching the real-world scenario).

## 3. Mapping the application
- **Site map:** click through every sidebar item while authenticated as each
  of the five seeded roles (log out/in between) to populate Proxy history
  with role-differentiated traffic.
- **OpenAPI import:** Burp's built-in OpenAPI/Swagger importer (or Postman →
  export → import into Burp) against `GET /api/openapi.json` adds every
  *documented* route to the site map in one step — note that several
  intentionally-hidden routes (tagged `doc=False` in the backend, e.g.
  `/debug/info`, `/api/test/*`) are missing from that document on purpose;
  find those via content discovery (§4) instead.
- **Logger++ / HTTP history:** filter by `/api/` to separate API traffic from
  static asset requests.

## 4. Content discovery (forced browsing)
Use Burp Intruder (or the "Content Discovery" tool in Burp Pro) against:
```
/api/test/§FUZZ§
/debug/§FUZZ§
/api/admin/§FUZZ§
/api/§FUZZ§
```
with a wordlist containing: `users`, `echo`, `error`, `info`, `routes`,
`config`, `logs`, `audit`, `alerts`, `monitoring`. Grep-match responses for
`200` status codes returned to a **non-admin** session.

## 5. Authentication testing
- **Login SQLi:** Repeater, `POST /api/auth/login`, set `email` to
  `x' OR 1=1--` — confirm a `200` with an admin-role token.
- **Enumeration:** Intruder, Sniper attack on the `email` field of
  `POST /api/auth/forgot` with a small list of real vs. fake addresses; use
  Burp's response-diff (Grep - Match) to separate `200` from `404`.
- **Brute force:** Intruder, Cluster Bomb on `email`×`password` against
  `POST /api/auth/login`; confirm no `429`/lockout appears after hundreds of
  attempts (see A07-02).
- **JWT manipulation:** install the "JWT Editor" BApp Store extension. Capture
  a real token from the `Authorization` header, use its "Tampering" tab to
  switch `alg` to `none`, edit the `role` claim to `admin`, and resend a
  protected request (e.g. `GET /api/admin/users`).
- **Session fixation:** Repeater, add `Cookie: sid=my-fixed-value` to a login
  request; after a successful login, reuse `sid=my-fixed-value` in a fresh
  request to `GET /api/auth/me` and confirm it's authenticated.

## 6. IDOR / access control testing
1. Log in as two different seeded users in two separate Burp Repeater tabs
   (keep both `Authorization`/`Cookie` headers handy).
2. Capture `GET /api/accounts/{id}`, `GET /api/transactions/{id}`,
   `GET /api/support/tickets/{id}`, `GET /api/documents/{id}` from user A.
3. Send each to Intruder, mark `{id}` as the payload position, use a numeric
   range (1-15), and run with **user A's own token** — any `200` for an ID not
   belonging to user A (cross-check against `GET /api/accounts` first) is a
   confirmed IDOR.
4. Repeat step 3 for `PUT`/`DELETE` methods on `/api/transactions/{id}` and
   `/api/beneficiaries/{id}` to confirm missing authorization on mutations.

## 7. Injection testing
- **SQLi:** right-click any request with a parameter (`nickname`, `q`,
  `email`) → "Scan" (Burp Pro active scan), or export to SQLMap:
  ```
  sqlmap -r request.txt -p nickname --batch --dbms=sqlite
  ```
  (use `--dbms=postgresql` when testing the Docker Compose profile).
- **XSS:** Intruder with a payload list (`<script>alert(1)</script>`,
  `"><img src=x onerror=alert(1)>`) against `q` (`/search`), beneficiary
  `name`, and the guestbook `comment` field; use Burp's embedded browser to
  render the response and confirm execution rather than just grepping for
  reflection.
- **SSTI:** Repeater, `POST /api/injection/render`, try `{{ 7*7 }}` (expect
  `49`), then `{{ config.jwt_secret }}`.
- **XXE:** Repeater, set `Content-Type: application/xml`, body per
  `VULNERABILITY_MAPPING.md`'s A05-10 example.
- **NoSQLi:** Repeater, change the JSON `password` field from a string to
  `{"$ne": "x"}` on `POST /api/injection/nosql/login`.

## 8. Business logic / race conditions
Use **Turbo Intruder** (BApp Store) for timing-sensitive tests:
1. Load the "race-condition" example script from Turbo Intruder's template
   gallery, point it at `POST /api/rewards/redeem` with a fixed `WELCOME10`
   body and your session's `Authorization` header.
2. Set `concurrentConnections = 10` and `requestsPerConnection = 1`, run, and
   count how many of the 10 requests returned `200` (expected: more than 1
   despite `max_uses_per_user: 1`).
3. Repeat against `POST /api/transfers` with 20+ identical $100 transfers
   from an account with a $500 balance; compare the final
   `GET /api/accounts/{id}` balance to the expected single-debit result.

## 9. SSRF testing
1. Repeater, `POST /api/documents/import-url` with
   `{"url": "http://internal-service:9100/internal/admin"}` (or
   `http://127.0.0.1:9100/internal/admin` when running outside Docker).
2. Try `{"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/vulnbank-role"}`
   to confirm the simulated cloud-metadata path is also reachable through the
   same SSRF.
3. Try an out-of-scope host (e.g. `http://example.com`) and confirm the lab's
   allow-list correctly returns `403` — this boundary check also demonstrates
   to a client/grader that the SSRF only reaches the intended simulated
   target, never the real internet.

## 10. Reporting
For each confirmed finding, save the Repeater request/response pair (right
panel → "Save item") and cross-reference the finding ID from
`docs/VULNERABILITY_MAPPING.md` (e.g. `A01-01`) in your notes so the final
report can cite OWASP Top 10:2025 category, endpoint, and remediation
directly from that document.
