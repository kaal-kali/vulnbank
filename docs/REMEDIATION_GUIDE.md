# Remediation Guide

Per-finding fixes with exact code are in `VULNERABILITY_MAPPING.md` (point
10/11 of every entry). This document groups them by theme so a development
team can plan remediation work, and gives a suggested priority order.

## Priority 1 — Authentication & session integrity
These findings chain into nearly everything else (once an attacker is admin,
every other control is moot).

- Parameterize **every** SQL query; eliminate f-string/`%`-built SQL entirely
  (A05-01, A05-02, A05-03, A05-11).
- Replace unsalted MD5 password hashing with bcrypt/Argon2id (A04-01).
- Generate the JWT signing secret randomly per deployment from a secrets
  manager; reject `alg: none`; stop returning the secret from any API
  (A01-09, A04-04).
- Issue cryptographically random session IDs (`secrets.token_urlsafe`), never
  derived from predictable inputs (A04-05).
- Always rotate the session ID at login, regardless of any client-supplied
  cookie (A07-05).
- Shorten JWT/session lifetime and implement real logout-time invalidation
  (A07-06, A07-09).

## Priority 2 — Authorization (access control)
- Add an ownership check (`resource.user_id == current_user.id`) to every
  object-returning/mutating endpoint currently missing one: accounts,
  transactions, beneficiaries, documents, support tickets (A01-01, A01-02,
  A01-03, A01-11).
- Add role checks (`auth(req, "admin")` etc.) to every admin/staff endpoint
  that currently only checks authentication (A01-06, A01-10).
- Replace the profile-update mass-assignment with an explicit allow-list of
  client-editable fields; move role changes to a separate, role-gated
  endpoint (A01-05).
- Resolve `from_account` from the authenticated user's own accounts, never
  from a client-supplied ID (A01-04).

## Priority 3 — Input validation and injection
- Sanitize filenames with `os.path.basename()` before any filesystem join;
  prefer ID-based lookups with server-stored paths over client-supplied
  names entirely (A01-07).
- Allow-list destination hosts for any server-side outbound request; never
  let user input choose the SSRF target directly (A01-08).
- HTML-encode all output; remove `dangerouslySetInnerHTML`/`innerHTML` usage
  with untrusted data in the frontend (A05-08, A05-09).
- Validate request body types strictly (reject objects where a string is
  expected) to close NoSQL operator injection (A05-04).
- Disable DTD/external-entity processing in any real XML parser (A05-10).
- Never build shell commands from string concatenation; use argument lists
  with `shell=False` and validate input against a strict pattern first
  (A05-05).

## Priority 4 — Business logic & design
- Enforce transaction/transfer limits server-side in the same code path that
  moves money, not only in a separate advisory pre-check (A06-01).
- Reject non-positive transfer amounts (A06-02).
- Make the balance debit an atomic, conditional `UPDATE ... WHERE balance >=
  ?` (or use row locking) to close the transfer race condition (A06-04); use
  a DB uniqueness constraint checked by the write itself (not a prior
  `SELECT`) to close the coupon-redemption race (A06-03).
- Require identity verification before an account can transact (A06-05).
- Add maker/checker separation (`approved_by != created_by`) to loan
  approval and payment-batch release (A06-07, A06-08).
- Add rate limiting/CAPTCHA to registration, password reset, and login
  (A06-06, A06-09, A07-01, A07-02).

## Priority 5 — Cryptography
- Replace AES-ECB with AES-GCM (authenticated encryption, unique nonce per
  message) (A04-07).
- Never store CVV; encrypt SSN/PAN at rest via a managed KMS key; tokenize
  PAN for display (A04-03).
- Load all keys/secrets from environment/vault at startup; remove every
  endpoint that returns secret material (A04-04, A04-06, A02-04, A02-10).

## Priority 6 — Integrity & supply chain
- Sign serialized state handed to clients with an HMAC verified before any
  deserialization; prefer server-side state with an opaque reference ID
  instead of round-tripping serialized data through the client at all
  (A08-01).
- Verify real cryptographic signatures (not `bool(signature)`) before
  accepting any package install or application update (A03-03, A08-02,
  A08-03).
- Verify webhook signatures via HMAC over the raw body before processing any
  event (A08-05).
- Compute business-critical fields (fees, interest rates) server-side from
  product configuration; never accept them as client-supplied request
  parameters (A08-04, A08-06).
- Patch/replace outdated dependencies on a defined SLA driven by automated
  SCA scanning; sign SBOMs and release artifacts; scope CI permissions to
  the minimum needed per job and pin third-party Actions to a commit SHA
  (A03-01, A03-02, A03-06, A03-07).
- Never trust the highest-version-wins resolution across multiple package
  registries; pin internal package names to a private registry only
  (A03-04, A03-05).

## Priority 7 — Logging, alerting, and error handling
- Log every authentication failure, administrative action, privilege change,
  and financial-record mutation with actor/target/outcome (A09-01 through
  A09-04).
- Never log credentials, tokens, or session identifiers; sanitize
  user-controlled text before writing it into any log line (A09-07, A09-08).
- Ship logs to durable, centralized, append-only storage with a
  policy-driven retention period, not an in-app row/line cap (A09-06).
- Build correlation rules (brute-force patterns, high-value transfers near a
  password reset) that generate real alerts routed to a SIEM/on-call channel
  (A09-05, A09-09).
- Return generic error messages to clients; log full detail server-side only
  (A02-03, A10-01).
- Default every security check to **deny** on exception, never allow
  (A10-03).
- Wrap multi-step financial operations in a single atomic transaction or an
  explicit saga with automated compensation; add scheduled reconciliation
  that alerts on any lingering inconsistent state (A10-04, A10-05).
- Guarantee resource release with `try/finally` on every code path,
  including error branches; add per-user quotas on shared resource pools
  (A10-06, A10-07).

## Priority 8 — Platform hardening
- Add the standard security header set to every response: `CSP`,
  `X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security`,
  `Referrer-Policy` (A02-01).
- Allow-list specific trusted origins for CORS; never pair a
  reflected/wildcard origin with `Allow-Credentials: true` (A02-02).
- Set `HttpOnly`, `Secure`, and `SameSite` on every session/remember-me
  cookie (A02-08); replace the remember-me cookie's reversible encoding with
  an opaque, server-tracked, revocable token (A07-08).
- Disable `TRACE`, and restrict `PUT`/`DELETE` to routes that explicitly need
  them with proper authorization (A02-09).
- Remove all debug/test endpoints and default accounts from any build that
  isn't a developer's own machine (A02-04, A02-05, A02-06, A02-07).
- Replace security-question account recovery with verified
  email/SMS/authenticator-based recovery (A07-10); make MFA an actual gate
  on session issuance rather than a cosmetic flag, using TOTP/WebAuthn
  instead of a static shared code (A07-07).

## Suggested remediation workflow
1. Patch Priority 1-2 items first; they're prerequisites for every other
   control to matter.
2. Track each fix against its finding ID from `VULNERABILITY_MAPPING.md` in
   your issue tracker.
3. Re-run `tests/test_vulns.py` and the Burp checklist after each fix batch
   to confirm the exploit no longer works and nothing else regressed.
4. Re-seed the lab (`POST /api/lab/reset`) between verification passes.
