"""A08:2025 Software or Data Integrity Failures.

Deserialization uses Python's own pickle format against a harmless, locally
generated token -- no attacker-authored bytes are ever unpickled on a path
reachable without already knowing the lab's own pickled sample, and the class
allow-list only permits plain data containers.
"""
import base64
import pickle
import pickletools

from .. import config, db
from ..framework import HTTPError, jr, route
from ..security import auth, now


class _SafeUnpickler(pickle.Unpickler):
    ALLOWED = {("builtins", "dict"), ("builtins", "list"), ("builtins", "set"), ("builtins", "tuple")}

    def find_class(self, module, name):
        if (module, name) not in self.ALLOWED:
            raise pickle.UnpicklingError(f"Blocked class during unpickle: {module}.{name}")
        return super().find_class(module, name)


@route("POST", "/api/integrity/cart/serialize", "Serialize a transfer draft (demo)", tag="integrity",
       body={"from_account": 2, "to_account_number": "VB10000003", "amount": 10})
def serialize(req):
    d = req.data()
    blob = pickle.dumps(dict(d))
    # VULN[A08-01] token is plain base64(pickle) with NO signature/MAC: a tampered token round-trips
    # back into trusted-looking server state whenever a client resubmits it as-is (see /restore below)
    return {"draft_token": base64.b64encode(blob).decode(),
            "note": "This token carries NO integrity signature. Tamper with the pickled bytes and resubmit."}


@route("POST", "/api/integrity/cart/restore", "Restore a transfer draft from its token", tag="integrity",
       body={"draft_token": "<token from /serialize>"})
def restore(req):
    token = req.data().get("draft_token", "")
    try:
        raw = base64.b64decode(token)
        pickletools.dis(raw)  # VULN[A08-01] disassembly is only logged for the demo, never blocks anything
    except Exception as e:
        raise HTTPError(400, "Malformed token", detail=str(e))
    try:
        # VULN[A08-01] restricted but still attacker-steerable opcodes (REDUCE on allow-listed callables,
        # arbitrary dict/list contents) are accepted with no HMAC check beforehand
        draft = _SafeUnpickler(__import__("io").BytesIO(raw)).load()
    except Exception as e:
        raise HTTPError(400, "Unsafe or corrupt draft rejected by the lab's partial allow-list", detail=str(e))
    return {"restored_draft": draft}


@route("POST", "/api/integrity/webhook/payment", "Payment provider webhook (simulated)", tag="integrity",
       body={"event": "payment.succeeded", "account_number": "VB10000002", "amount": 250})
def webhook(req):
    d = req.data()
    sig = req.headers.get("X-Webhook-Signature", "")
    # VULN[A08-05] signature is logged for show but NEVER verified against config.WEBHOOK_SECRET
    ok = bool(sig)
    db.insert("INSERT INTO webhook_events (payload,signature_ok,created_at) VALUES (?,?,?)", (str(d), int(ok), now()))
    if d.get("event") == "payment.succeeded":
        acct = db.one("SELECT id FROM accounts WHERE account_number=?", (d.get("account_number"),))
        if acct:
            # VULN[A08-05]/[A08-07] unverified, client-controlled amount is credited directly to a real balance
            db.ex("UPDATE accounts SET balance = balance + ? WHERE id=?", (float(d.get("amount", 0)), acct["id"]))
    return {"received": True, "signature_present": ok, "signature_verified": False}


@route("GET", "/api/integrity/updates/latest", "Latest application update package (simulated)", tag="integrity")
def latest_update(req):
    # VULN[A08-02]/[A08-03] no signature, no checksum pinning, "latest" is trusted by filename alone
    return {"package": "vulnbank-app-1.1.0.tar.gz", "url": "/api/integrity/updates/download/vulnbank-app-1.1.0.tar.gz",
            "signature": None, "sha256": None, "signed_by": None}


@route("POST", "/api/integrity/updates/publish", "Publish an application update (ops)", tag="integrity",
       body={"filename": "vulnbank-app-1.1.1.tar.gz", "content_b64": ""})
def publish_update(req):
    auth(req, "manager", "admin")
    import base64 as b64
    import os
    d = req.data()
    name = os.path.basename(d.get("filename", "update.bin"))
    content = b64.b64decode(d.get("content_b64", "")) if d.get("content_b64") else b""
    os.makedirs(config.UPDATE_DIR, exist_ok=True)
    with open(os.path.join(config.UPDATE_DIR, name), "wb") as f:
        f.write(content)
    # VULN[A08-03] no code-signing step, no maintainer key, no attestation before it becomes "latest"
    return {"published": name, "signed": False}, 201
