"""Accounts, transactions, transfers, beneficiaries, profile, rewards, loans, payment batches.
Hosts: A01-01..05,10,11  A04-03  A05-02,03,09  A06-01..04,07,08  A08-05,06  A09-02..04"""
import time

from .. import db
from ..framework import HTTPError, jr, route
from ..security import audit, auth, md5, now, cfg, safe_user


def own_account_ids(uid):
    return [r["id"] for r in db.q("SELECT id FROM accounts WHERE user_id=?", (uid,))]


# ------------------------------------------------------------------ accounts
@route("GET", "/api/accounts", "List my accounts", tag="accounts")
def my_accounts(req):
    u = auth(req)
    return {"accounts": db.q("SELECT * FROM accounts WHERE user_id=?", (u["id"],))}


@route("GET", "/api/accounts/<int:id>", "Get an account", tag="accounts")
def get_account(req, id):
    auth(req)
    # VULN[A01-01] IDOR: no check that the account belongs to the caller
    row = db.one("SELECT * FROM accounts WHERE id=?", (id,))
    if not row:
        raise HTTPError(404, "Account not found")
    return row


@route("GET", "/api/accounts/<int:id>/transactions", "Transactions of an account", tag="accounts")
def account_tx(req, id):
    auth(req)  # VULN[A01-01] same missing ownership check
    return {"transactions": db.q("SELECT * FROM transactions WHERE from_account=? OR to_account=? ORDER BY id DESC", (id, id))}


@route("POST", "/api/accounts/<int:id>/freeze", "Freeze or unfreeze an account", tag="accounts", body={"frozen": True})
def freeze(req, id):
    auth(req)  # VULN[A01-10] any authenticated user can freeze any account (missing function-level authz)
    frozen = bool(req.data().get("frozen", True))
    db.ex("UPDATE accounts SET status=? WHERE id=?", ("frozen" if frozen else "active", id))
    return {"id": id, "status": "frozen" if frozen else "active"}


@route("GET", "/api/accounts/exists", "Check whether an account number exists", tag="accounts", doc=False)
def acct_exists(req):
    auth(req)
    num = req.query.get("number", "")
    # VULN[A05-03] boolean-blind SQL injection: only {"exists": true|false} is returned
    try:
        rows = db.q(f"SELECT id FROM accounts WHERE account_number = '{num}'")
    except Exception:
        rows = []
    return {"exists": bool(rows)}


# ------------------------------------------------------------------ transactions
@route("GET", "/api/transactions", "My transactions", tag="transactions")
def my_tx(req):
    u = auth(req)
    ids = own_account_ids(u["id"]) or [0]
    marks = ",".join("?" * len(ids))
    rows = db.q(f"SELECT * FROM transactions WHERE from_account IN ({marks}) OR to_account IN ({marks}) ORDER BY id DESC",
                tuple(ids) * 2)
    return {"transactions": rows}


@route("GET", "/api/transactions/search", "Search my transactions", tag="transactions")
def search_tx(req):
    u = auth(req)
    term = req.query.get("q", "")
    # VULN[A05-02] SQL injection (error-based, UNION-based) via the search term
    sql = ("SELECT id, from_account, to_account, amount, description, created_at FROM transactions "
           f"WHERE description LIKE '%{term}%' AND from_account IN (SELECT id FROM accounts WHERE user_id = {u['id']})")
    try:
        return {"results": db.q(sql)}
    except Exception as e:
        raise HTTPError(500, "Search failed", database_error=str(e), query=sql)


@route("GET", "/api/transactions/<int:id>", "Get a transaction", tag="transactions")
def get_tx(req, id):
    auth(req)
    # VULN[A01-02] IDOR: any authenticated user can read any transaction by id
    row = db.one("SELECT * FROM transactions WHERE id=?", (id,))
    if not row:
        raise HTTPError(404, "Transaction not found")
    return row


@route("PUT", "/api/transactions/<int:id>", "Update a transaction note/status", tag="transactions",
       body={"description": "updated"})
def update_tx(req, id):
    auth(req)
    d = req.data()
    # VULN[A01-03] missing authorization on PUT (any user, any transaction, status included)
    # VULN[A09-04] modification of financial records is not logged
    if "description" in d:
        db.ex("UPDATE transactions SET description=? WHERE id=?", (d["description"], id))
    if "status" in d:
        db.ex("UPDATE transactions SET status=? WHERE id=?", (d["status"], id))
    return db.one("SELECT * FROM transactions WHERE id=?", (id,))


@route("DELETE", "/api/transactions/<int:id>", "Delete a transaction record", tag="transactions")
def delete_tx(req, id):
    auth(req)  # VULN[A01-03] + VULN[A09-04] any user can erase any record, silently
    db.ex("DELETE FROM transactions WHERE id=?", (id,))
    return {"deleted": id}


# ------------------------------------------------------------------ transfers
@route("POST", "/api/transfers", "Create a transfer", tag="transfers",
       body={"from_account": 2, "to_account_number": "VB10000003", "amount": 10, "description": "lunch"})
def transfer(req):
    u = auth(req)
    d = req.data()
    try:
        amount = float(d.get("amount"))
    except (TypeError, ValueError):
        raise HTTPError(400, "amount must be a number")
    # VULN[A01-04] missing ownership validation: from_account is chosen by the client
    src = db.one("SELECT * FROM accounts WHERE id=?", (d.get("from_account"),))
    dst = db.one("SELECT * FROM accounts WHERE account_number=?", (d.get("to_account_number"),))
    if not src or not dst:
        raise HTTPError(404, "Unknown account")
    if src["status"] != "active":
        raise HTTPError(400, "Source account is not active")
    # VULN[A08-05] fee and premium flag are trusted from the client (negative fee = free money)
    fee = float(d.get("fee", 1.0 if not d.get("is_premium") else 0.0))
    # VULN[A06-01] cfg('daily_transfer_limit') is shown in the UI but never enforced
    # VULN[A06-02] negative amounts pass: the "recipient" pays the "sender"
    if amount > 0 and src["balance"] < amount + fee:
        raise HTTPError(400, "Insufficient funds")
    bal = float(src["balance"])          # read ...
    time.sleep(0.05)                      # (simulated latency to core ledger)
    # VULN[A06-04] race: read-check-write without locking or atomic UPDATE (double spend)
    db.ex("UPDATE accounts SET balance=? WHERE id=?", (round(bal - amount - fee, 2), src["id"]))
    db.ex("UPDATE accounts SET balance = balance + ? WHERE id=?", (amount, dst["id"]))
    tid = db.insert("INSERT INTO transactions (from_account,to_account,amount,fee,description,status,reference,created_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (src["id"], dst["id"], amount, fee, d.get("description", ""), "completed", f"REF{int(time.time()*1000)%10**8}", now()))
    audit(u["email"], "transfer", f"id={tid} from={src['id']} to={dst['id']} amount={amount}")
    return {"transaction_id": tid, "status": "completed", "new_balance": round(bal - amount - fee, 2)}, 201


# ------------------------------------------------------------------ beneficiaries
@route("GET", "/api/beneficiaries", "My beneficiaries", tag="beneficiaries")
def list_ben(req):
    u = auth(req)
    return {"beneficiaries": db.q("SELECT * FROM beneficiaries WHERE user_id=?", (u["id"],))}


@route("POST", "/api/beneficiaries", "Add a beneficiary", tag="beneficiaries",
       body={"name": "Carol", "account_number": "VB10000003", "bank": "VulnBank"})
def add_ben(req):
    u = auth(req)
    d = req.data()
    # VULN[A05-09] `name` is stored unsanitised and rendered with innerHTML (stored XSS)
    bid = db.insert("INSERT INTO beneficiaries (user_id,name,account_number,bank,created_at) VALUES (?,?,?,?,?)",
                    (u["id"], d.get("name", ""), d.get("account_number", ""), d.get("bank", ""), now()))
    return {"id": bid}, 201


@route("PUT", "/api/beneficiaries/<int:id>", "Edit a beneficiary", tag="beneficiaries", body={"account_number": "VB10000003"})
def edit_ben(req, id):
    auth(req)
    d = req.data()
    # VULN[A01-03] no ownership check: attacker can redirect a victim's saved payee to their own account
    for f in ("name", "account_number", "bank"):
        if f in d:
            db.ex(f"UPDATE beneficiaries SET {f}=? WHERE id=?", (d[f], id))
    return db.one("SELECT * FROM beneficiaries WHERE id=?", (id,))


@route("DELETE", "/api/beneficiaries/<int:id>", "Delete a beneficiary", tag="beneficiaries")
def del_ben(req, id):
    auth(req)  # VULN[A01-03] missing authorization on DELETE
    db.ex("DELETE FROM beneficiaries WHERE id=?", (id,))
    return {"deleted": id}


# ------------------------------------------------------------------ profile / users
@route("GET", "/api/profile", "My profile", tag="profile")
def profile(req):
    u = auth(req)
    row = db.one("SELECT * FROM users WHERE id=?", (u["id"],))
    if not row:
        raise HTTPError(404, "User not found")
    return safe_user(row)


@route("PUT", "/api/users/<int:id>", "Update a user profile", tag="profile",
       body={"full_name": "Alice N.", "phone": "+1-555-0100"})
def update_user(req, id):
    u = auth(req)
    d = req.data()
    # VULN[A01-04] horizontal escalation: id in the URL is never compared with the caller
    # VULN[A01-05] vertical escalation: mass assignment lets any user set role/verified/mfa
    allowed = ("full_name", "phone", "address", "email", "role", "verified", "mfa_enabled")
    for f in allowed:
        if f in d:
            db.ex(f"UPDATE users SET {f}=? WHERE id=?", (d[f], id))
    # VULN[A09-03] role changes (privilege escalation) are never written to the audit log
    return safe_user(db.one("SELECT * FROM users WHERE id=?", (id,)))


@route("PUT", "/api/profile/password", "Change my password", tag="profile", body={"new_password": "x"})
def change_pw(req):
    u = auth(req)
    # VULN[A07-01] no current-password check, no policy
    db.ex("UPDATE users SET password=? WHERE id=?", (md5(req.data().get("new_password", "")), u["id"]))
    audit(u["email"], "password_change", f"new_password={req.data().get('new_password')}")
    return {"message": "Password changed"}


@route("GET", "/api/profile/sensitive", "My sensitive profile data", tag="profile")
def sensitive(req):
    u = auth(req)
    # VULN[A04-03] plaintext SSN / card / CVV in the database; VULN[A01-01] user_id override = IDOR
    uid = req.query.get("user_id", u["id"])
    return db.one("SELECT * FROM user_sensitive WHERE user_id=?", (uid,)) or {}


# ------------------------------------------------------------------ rewards (A06-03)
@route("POST", "/api/rewards/redeem", "Redeem a reward coupon", tag="rewards", body={"code": "WELCOME10"})
def redeem(req):
    u = auth(req)
    code = str(req.data().get("code", "")).strip()
    c = db.one("SELECT * FROM coupons WHERE code=?", (code,))   # VULN[A06-03] guessable codes, no throttle
    if not c:
        raise HTTPError(404, "Invalid coupon")
    used = db.one("SELECT COUNT(*) AS n FROM coupon_redemptions WHERE code=? AND user_id=?", (code, u["id"]))["n"]
    if used >= c["max_uses_per_user"]:
        raise HTTPError(400, "Coupon already used")
    time.sleep(0.05)  # (fraud check latency) VULN[A06-03] check-then-act race: parallel requests all pass the check
    acct = db.one("SELECT id FROM accounts WHERE user_id=? ORDER BY id LIMIT 1", (u["id"],))
    db.ex("UPDATE accounts SET balance = balance + ? WHERE id=?", (c["reward"], acct["id"]))
    db.ex("INSERT INTO coupon_redemptions (code,user_id,created_at) VALUES (?,?,?)", (code, u["id"], now()))
    return {"credited": c["reward"]}


# ------------------------------------------------------------------ loans (A06-07, A08-06)
@route("POST", "/api/loans/apply", "Apply for a loan", tag="loans", body={"amount": 1000})
def loan_apply(req):
    u = auth(req)
    d = req.data()
    # VULN[A08-06] interest_rate comes from the client and is not validated against product rules
    rate = float(d.get("interest_rate", 7.9))
    lid = db.insert("INSERT INTO loans (user_id,amount,interest_rate,status,created_at) VALUES (?,?,?,?,?)",
                    (u["id"], float(d.get("amount", 0)), rate, "pending_review", now()))
    return {"loan_id": lid, "status": "pending_review"}, 201


@route("GET", "/api/loans", "My loans", tag="loans")
def loans(req):
    u = auth(req)
    return {"loans": db.q("SELECT * FROM loans WHERE user_id=?", (u["id"],))}


@route("POST", "/api/loans/<int:id>/approve", "Approve a loan (staff)", tag="loans")
def loan_approve(req, id):
    u = auth(req)
    # VULN[A06-07] workflow bypass + VULN[A01-10]: no role check, applicant can approve and disburse own loan
    loan = db.one("SELECT * FROM loans WHERE id=?", (id,))
    if not loan:
        raise HTTPError(404, "Loan not found")
    acct = db.one("SELECT id FROM accounts WHERE user_id=? ORDER BY id LIMIT 1", (loan["user_id"],))
    db.ex("UPDATE loans SET status='approved', approved_by=? WHERE id=?", (u["id"], id))
    db.ex("UPDATE accounts SET balance = balance + ? WHERE id=?", (loan["amount"], acct["id"]))
    return {"loan_id": id, "status": "approved", "disbursed": loan["amount"]}


# ------------------------------------------------------------------ payment batches (A06-08)
@route("POST", "/api/payments/batch", "Create a treasury payment (manager)", tag="payments",
       body={"to_account_number": "VB10000002", "amount": 1000})
def batch_create(req):
    u = auth(req, "manager", "admin")
    d = req.data()
    bid = db.insert("INSERT INTO payment_batches (created_by,to_account_number,amount,status,created_at) VALUES (?,?,?,?,?)",
                    (u["id"], d.get("to_account_number"), float(d.get("amount", 0)), "pending_approval", now()))
    return {"batch_id": bid}, 201


@route("POST", "/api/payments/batch/<int:id>/approve", "Approve a treasury payment", tag="payments")
def batch_approve(req, id):
    u = auth(req, "manager", "admin")
    b = db.one("SELECT * FROM payment_batches WHERE id=?", (id,))
    if not b:
        raise HTTPError(404, "Batch not found")
    # VULN[A06-08] no separation of duties: the creator may approve their own payment (maker == checker)
    db.ex("UPDATE payment_batches SET status='released', approved_by=? WHERE id=?", (u["id"], id))
    db.ex("UPDATE accounts SET balance = balance + ? WHERE account_number=?", (b["amount"], b["to_account_number"]))
    db.ex("UPDATE accounts SET balance = balance - ? WHERE account_number='VB10TREASURY'", (b["amount"],))
    return {"batch_id": id, "status": "released"}
