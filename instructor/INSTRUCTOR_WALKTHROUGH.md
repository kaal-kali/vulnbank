# Instructor-Only Walkthrough — VulnBank

> **Do not distribute this file to students/participants.** It is not linked
> from the application UI or from the public `README.md`/`docs/` tree's
> navigation. The in-app Vulnerability Index (`/#/vulnerabilities`)
> deliberately shows only a name, category, module, and endpoint — no
> payloads, no impact, no fix — so participants can practice discovery
> before consulting this guide.

## How to run a session

1. Reset the lab before every cohort/session: `POST /api/lab/reset`.
2. Give participants only: the app URL, the five role emails (without
   passwords if you want them to also practice credential discovery via
   A02-07/A07-03), and `docs/PENTEST_CHECKLIST.md` as their worksheet.
3. Do **not** hand out `docs/VULNERABILITY_MAPPING.md` or this file until
   after the exercise, or hand out mapping entries one category at a time as
   hints if participants get stuck.
4. Use `tests/test_vulns.py` yourself beforehand to confirm the environment
   is healthy — if it reports failures, something in the environment (not
   the exercise) is broken.

## Suggested time-boxed structure (half-day workshop)

| Time | Activity |
|---|---|
| 0:00-0:15 | Intro, safety briefing (`SAFETY.md`), demo-account handout |
| 0:15-0:45 | Recon: route discovery, role mapping, Burp site map (no hints) |
| 0:45-2:00 | Open exploitation time, checklist-driven (`PENTEST_CHECKLIST.md`) |
| 2:00-2:15 | Break |
| 2:15-3:15 | Guided walkthrough of categories nobody found (use this file) |
| 3:15-3:45 | Remediation discussion (`docs/REMEDIATION_GUIDE.md`) |
| 3:45-4:00 | Reset lab, wrap-up, Q&A |

## Where the "hard to find" findings are, by category

These are the ones that typically stump participants, with a nudge (not the
full payload — see `VULNERABILITY_MAPPING.md` for that) to use as a hint
before revealing the answer:

- **A01 — SSRF (A01-08):** hint: "the Documents module has a feature that
  fetches something from a URL you provide — what if that URL points
  somewhere other than a real bank statement provider?"
- **A01 — JWT alg=none (A01-09):** hint: "look at what algorithm field a JWT
  actually carries, and ask what happens if you simply say there isn't one."
- **A03 — dependency confusion (A03-04):** hint: "there's an endpoint that
  resolves a package name across more than one place it could come from —
  which one does it trust, and why?"
- **A05 — LDAP injection (A05-06):** this one is often skipped entirely
  because testers don't expect LDAP in a banking app; point them at the
  Injection Lab page explicitly.
- **A06 — race conditions (A06-03, A06-04):** most single-request testing
  misses these; the hint is always "try sending the same request many times
  at once, not one at a time" (Burp Turbo Intruder or a simple async script).
- **A06 — maker/checker (A06-08):** hint: "as a manager, can you be both the
  person who requests a payment and the person who approves it?"
- **A08 — unsigned deserialization (A08-01):** hint: "there's a token that
  round-trips through the client — what's actually inside it, and is
  anything stopping you from editing it?"
- **A09 — everything in this category:** these are *absence* findings (no
  log entry appears). Tell participants explicitly: "for every exploit you
  found above, go check whether it shows up in the audit log or triggers any
  alert." Most testers only think to check this when prompted.
- **A10 — fail-open (A10-03):** hint: "what happens to this check if you
  send a request that's missing something it expects?"

## Cross-reference table

Every finding ID in this walkthrough and in `PENTEST_CHECKLIST.md` matches
the ID used as a section heading in `docs/VULNERABILITY_MAPPING.md` (e.g.
`A01-01`), which is the canonical source for the full 12-point writeup
(payload, expected response, impact, fix, Burp steps). This file intentionally
does not duplicate that content — use it for session pacing and hints only.

## Grading / verification

`tests/test_vulns.py` is a scripted exploit of one representative finding
per category (28 checks total). If you want participants to self-verify
without seeing the hints above, you can share a *redacted* copy of that file
with the `check(...)` assertions' expected values blanked out, or simply ask
them to reproduce each category's exploit manually and compare against
`VULNERABILITY_MAPPING.md` afterward.

## Common participant misconceptions to correct

- "The vulnerable XML/command/LDAP endpoints mean this app has a sandbox
  escape." No — `backend/simulators.py` is a closed-vocabulary simulator by
  design (see `SAFETY.md` §4-6); the lesson is the *pattern* (unsafe
  interpolation, unchecked entity resolution), not a real RCE/file-read
  primitive. Make sure participants understand this distinction before they
  assume the technique transfers unmodified to every real target.
- "MFA being bypassable means MFA is pointless." The deeper lesson (A07-07)
  is that MFA must gate *session issuance itself* — if the pre-MFA
  credential already grants full API access, the MFA step is theater
  regardless of how strong the second factor is.
- "A09 findings aren't really vulnerabilities, nothing got exploited."
  Reframe: detective controls are also security controls. An attack that
  succeeds *and leaves no trace* is strictly worse for the defender than one
  that succeeds and is immediately detected.
