# Architecture

VulnBank Academy is a **labs-only** hands-on training app. Earlier builds also
shipped a full fake banking website and a read-only OWASP reference portal;
those were removed in the labs-only refactor (their code remains in git history
and on earlier branches). This document describes the current app.

## Stack

This project was built in a network-restricted environment with no reachable
package registry (npm/PyPI/CDNs all return 403), so everything runs with zero
install:

| Layer | What's implemented | Porting note |
|---|---|---|
| Backend | A small HTTP app on the Python **standard library** (`http.server`), with routing, JSON, cookies and an OpenAPI generator in `backend/framework.py`. No Flask/Django, no third-party dependency for the default SQLite mode. | Mirrors Flask's `@app.route` decorator style; swapping in real Flask means replacing one file, not the handlers. |
| Frontend | A dependency-free React-alike runtime in `frontend/vendor/mini-react.js` (`h()` hyperscript, `useState`/`useEffect`/`useMemo`/`useRef`, a hash router, and a **virtual-DOM reconciler that patches the DOM in place**). | Components are written exactly as in React; porting is a JSX build step + `react`/`react-dom`. |
| Database | SQLite by default (zero install); PostgreSQL supported via Docker Compose. Same SQL text for both; only `backend/db.py` is backend-specific. | — |

### Why the reconciler matters

An earlier reconciler rebuilt the whole DOM subtree on every `setState`
(`innerHTML = ""` + recreate). That replaced focused `<input>` elements on each
keystroke, so typing lost focus after one character. The current reconciler
diffs the new vnode tree against the previous one and **patches existing DOM
nodes in place**, reusing the same element when the structure is unchanged — so
focus, caret and selection survive re-renders. Regression test:
`tests/frontend_smoke/typing_test.js`.

## Backend layout

```
backend/
  framework.py        routing, Request/Response, static serving, OpenAPI
  config.py           configuration incl. the instructor key
  db.py               SQLite/PostgreSQL abstraction (q/one/ex/insert)
  security.py         session/JWT/audit helpers used by the engine
  simulators.py       safe simulators (shell, template, nosql, ...) for labs
  aes_lab.py          pure-Python AES (used by a crypto demo)
  challenges.py       the challenge registry: metadata + student-safe view +
                      INSTRUCTOR-ONLY solution block; server-derived flags
  seed.py             schema + isolated per-challenge seed data + lab reset
  modules/
    challenge_api.py  list/detail (student vs instructor), hints, /submit
                      (server-side flag validation), progress, reset,
                      instructor dashboard + event feed
    challenge_labs.py the isolated vulnerable endpoints under /api/lab/<id>/...
                      and the mark_solved() conditions (auto-verify)
```

`app.py` loads only `challenge_api` + `challenge_labs`. A challenge is solved
only via `challenge_api.mark_solved()`, called by a validated lab endpoint or a
correct `/submit`. There is no front-end-only completion.

## Frontend layout

```
frontend/
  index.html          loads mini-react, api.js, academy.js, app.js (classic <script>)
  vendor/mini-react.js  the reconciler + hooks + hash router
  js/api.js           small fetch helper
  js/pages/academy.js LabsSidebar, AcademyHome (catalogue), ChallengeWorkspace
                      (3-pane lab UI), InstructorDashboard, and the lab runner
  js/app.js           the labs-only router: #/, #/lab/<id>, #/instructor
```

Classic `<script>` tags share one top-level scope, so cross-file singletons
(`Academy`, the MiniReact exports) are attached to `window` rather than declared
with top-level `const`.

## Student vs Instructor mode

Instructor mode is gated by `config.INSTRUCTOR_KEY` (sent as `X-Instructor-Key`
or `?instructor_key=`). The backend only includes the `solution` block and the
answer-key flag in the instructor projection (`challenges.public_view(..., instructor=True)`);
student responses never contain the solution, locked hints, or the flag. The
instructor dashboard (`/api/instructor/overview`) is also key-gated.

## Isolation / safety

Each challenge operates on dedicated tables (`challenge_users`,
`challenge_tickets`, `challenge_events`, `challenge_progress`) or in-memory
per-student state, so labs never interfere with each other. The command-
injection and XXE labs use `backend/simulators.py` (no real process spawn or
file read). Everything binds to `127.0.0.1` by default. See `SAFETY.md`.
