"""A10:2025 Mishandling of Exceptional Conditions."""
import threading
import time

from .. import config, db
from ..framework import HTTPError, jr, route
from ..security import auth, now

_POOL = []
_POOL_LOCK = threading.Lock()


@route("POST", "/api/exceptions/payment", "Process a payment that fails halfway (demo)", tag="exceptions",
       body={"from_account": 2, "to_account_number": "VB10000003", "amount": 50, "fail_after_debit": True})
def flaky_payment(req):
    auth(req)
    d = req.data()
    src = db.one("SELECT * FROM accounts WHERE id=?", (d.get("from_account"),))
    dst = db.one("SELECT * FROM accounts WHERE account_number=?", (d.get("to_account_number"),))
    if not src or not dst:
        raise HTTPError(404, "Unknown account")
    amount = float(d.get("amount", 0))
    tid = db.insert("INSERT INTO transactions (from_account,to_account,amount,description,status,reference,created_at) "
                    "VALUES (?,?,?,?,?,?,?)", (src["id"], dst["id"], amount, "flaky payment", "pending", "FLAKY", now()))
    db.ex("UPDATE accounts SET balance = balance - ? WHERE id=?", (amount, src["id"]))  # debit committed...
    if d.get("fail_after_debit", True):
        # VULN[A10-05]/[A10-09]: simulated downstream failure AFTER the debit but BEFORE the credit
        # and before the transaction status is reconciled -> money "disappears", no rollback occurs
        # because each db.ex() auto-commits individually (no real transaction wraps the two updates).
        raise HTTPError(502, "Simulated payment gateway timeout: credit leg not confirmed",
                        transaction_id=tid, state="debited_not_credited")
    db.ex("UPDATE accounts SET balance = balance + ? WHERE id=?", (amount, dst["id"]))
    db.ex("UPDATE transactions SET status='completed' WHERE id=?", (tid,))
    return {"transaction_id": tid, "status": "completed"}


@route("GET", "/api/exceptions/payment/<int:id>/reconcile", "Check ledger consistency for a payment", tag="exceptions")
def reconcile(req, id):
    auth(req)
    tx = db.one("SELECT * FROM transactions WHERE id=?", (id,))
    if not tx:
        raise HTTPError(404, "Transaction not found")
    # VULN[A10-05] exposes the inconsistent state left behind by /api/exceptions/payment, with no
    # automatic compensating transaction and no alert raised (also an A09 gap)
    return {"transaction": tx, "status_is": tx["status"], "funds_state": "debited_not_credited" if tx["status"] == "pending" else "ok"}


@route("GET", "/api/exceptions/divide", "Arithmetic demo endpoint", tag="exceptions")
def divide(req):
    a = req.query.get("a", "10")
    b = req.query.get("b", "0")
    # VULN[A10-01]/[A10-07] unhandled ZeroDivisionError / ValueError bubble up as a raw 500 with a trace
    return {"result": float(a) / float(b)}


@route("GET", "/api/exceptions/lookup", "User lookup by partial email", tag="exceptions")
def lookup(req):
    email = req.query.get("email")
    row = db.one("SELECT full_name, role FROM users WHERE email=?", (email,))
    # VULN[A10-07] missing null handling: a typo'd/omitted query string crashes with AttributeError
    return {"full_name": row["full_name"].upper(), "role": row["role"]}


@route("POST", "/api/exceptions/report", "Generate an account report (resource demo)", tag="exceptions",
       body={"account_id": 2})
def report(req):
    auth(req)
    # VULN[A10-08] "handle" acquired from a small fixed pool is never released on the error path below
    with _POOL_LOCK:
        if len(_POOL) >= config.REPORT_POOL_SIZE:
            raise HTTPError(503, "Report engine resource pool exhausted (leaked handles never freed)",
                            pool_size=config.REPORT_POOL_SIZE, leaked=len(_POOL))
        handle = {"opened_at": time.time()}
        _POOL.append(handle)
    acct = db.one("SELECT * FROM accounts WHERE id=?", (req.data().get("account_id"),))
    if not acct:
        raise HTTPError(404, "Account not found")  # <-- leaks `handle`: no finally/close on this path
    _POOL.remove(handle)
    return {"report": {"account": acct["account_number"], "balance": acct["balance"]}}


@route("POST", "/api/exceptions/report/reset", "Reset the leaked resource pool (lab helper)", tag="exceptions", doc=False)
def report_reset(req):
    with _POOL_LOCK:
        n = len(_POOL)
        _POOL.clear()
    return {"cleared": n}


@route("GET", "/api/exceptions/fail-open", "Protected resource behind an unreliable auth check", tag="exceptions")
def fail_open(req):
    authz = req.headers.get("Authorization", "")
    try:
        # VULN[A10-03] fail-open: if the verifier throws for any reason, the except branch still grants access
        if not authz:
            raise ValueError("no Authorization header")
        ok = authz.startswith("Bearer ")
    except Exception:
        ok = True  # <-- intentionally wrong: exceptional path defaults to "allow"
    if not ok:
        raise HTTPError(401, "Unauthorized")
    return {"access": "granted", "warning": "fail-open demo: errors during the check default to ALLOW"}
