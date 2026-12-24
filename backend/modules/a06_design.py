"""A06:2025 Insecure Design: extras not already covered by transfers/loans/rewards in
core_banking.py (limits, negative amounts, races, coupon abuse, approval bypass)."""
from .. import db
from ..framework import HTTPError, jr, route
from ..security import auth, cfg, now


@route("GET", "/api/design/limits", "Published transaction limits", tag="design")
def limits(req):
    # The limit is published here but POST /api/transfers never enforces it (see core_banking.transfer)
    return {"daily_transfer_limit": cfg("daily_transfer_limit", "5000"),
            "note": "VULN[A06-01]: this limit is advisory only; the transfer API does not check it"}


@route("POST", "/api/design/transfer-limit-check", "Pre-flight limit check used by the UI", tag="design", body={"amount": 100})
def precheck(req):
    auth(req)
    amount = float(req.data().get("amount", 0))
    limit = float(cfg("daily_transfer_limit", "5000"))
    # VULN[A06-01] the real transfer endpoint does not call this; a direct API client skips it entirely
    return {"amount": amount, "limit": limit, "allowed": amount <= limit,
            "note": "Client-side-only control: calling /api/transfers directly bypasses this check"}


@route("POST", "/api/design/quote", "Get an FX quote (idempotency demo)", tag="design", body={"amount": 100})
def quote(req):
    auth(req)
    # VULN[A06-10] no anti-automation: unlimited quotes, no CAPTCHA, no per-user throttle -> scraping/abuse
    amount = float(req.data().get("amount", 0))
    return {"amount": amount, "rate": 1.08, "converted": round(amount * 1.08, 2), "quote_id": None}
