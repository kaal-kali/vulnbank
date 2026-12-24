# Safety Requirements — Read Before Running

VulnBank is **intentionally insecure**. It exists only to let authorized
testers practice exploitation and remediation. Follow these rules:

1. **Local/isolated use only.** The default `BIND_HOST` is `127.0.0.1`. The
   Docker Compose file publishes the app only on `127.0.0.1:8000`. Do not
   change either to `0.0.0.0` or a public interface, and do not put this
   behind a public reverse proxy, ngrok, or a cloud load balancer reachable
   from the internet.
2. **No real data.** Every user, balance, SSN, card number, address and
   secret in `backend/seed.py` is fictional. Never enter real personal,
   financial or credential data into this application.
3. **No real external systems.** The app never calls a real bank, a real
   package registry, or a real LDAP/SMTP/SSO server. SSRF, supply-chain and
   LDAP-injection demos are served entirely by local simulators
   (`backend/simulators.py`, `internal/service.py`) — see
   `docs/ARCHITECTURE.md` for exactly what is and is not simulated.
4. **Command execution is sandboxed.** `POST /api/injection/ping` and the
   supply-chain "post-install hook" demo route through
   `backend/simulators.py:sim_shell()`, a fixed-vocabulary interpreter that
   never calls `subprocess`, `os.system`, or `eval`. No payload submitted to
   these endpoints can execute a real OS command.
5. **Deserialization is constrained.** `POST /api/integrity/cart/restore`
   uses a `pickle.Unpickler` subclass whose `find_class` only allows plain
   `dict`/`list`/`set`/`tuple`; everything else raises before unpickling
   completes. It demonstrates the *absence of a signature check* (the real
   A08 lesson), not arbitrary code execution.
6. **Path and file access stay inside the lab.** All file read/write/download
   routes resolve through `core_content.lab_confine()`, which raises instead
   of touching anything outside `backend/../lab_data/` (`LAB_DATA_DIR`), even
   though the application-level code deliberately has no traversal filtering
   of its own above that safety net.
7. **Isolate it in Docker for anything beyond solo practice.** Use
   `docker-compose.yml` so the database and the SSRF target run in their own
   containers with no host-published ports, and the app container runs as a
   non-root user (see `Dockerfile`).
8. **Reset between sessions.** `POST /api/lab/reset` (or `python3 -m
   backend.seed`) restores the database and `lab_data/` files to the seeded
   state. Do this before sharing a lab instance with another tester so
   findings don't leak between sessions.
9. **This is a teaching tool, not a hardened product.** Do not deploy any
   part of this codebase (the weak-crypto helpers, the permissive CORS/JWT
   logic, the HTTP framework) into a real application.

If you are running this as part of a class or CTF, also read
`instructor/INSTRUCTOR_WALKTHROUGH.md` for guidance on scoping what
participants can see.
