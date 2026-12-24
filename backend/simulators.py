"""Safe simulators used by the injection / SSRF modules.

Nothing in here spawns a process, evaluates Python, opens arbitrary files or
contacts a non-lab host. They re-create the *behaviour* testers need to find
while keeping every effect inside the application container.
"""
import ast
import re
import shlex
import urllib.parse
import urllib.request

from . import config
from .framework import HTTPError

# ------------------------------------------------------------------ virtual filesystem
VFS = {
    "/etc/hostname": "vulnbank-sim\n",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nvulnbank:x:1000:1000:VulnBank svc:/opt/vulnbank:/bin/sh\n",
    "/opt/vulnbank/flag.txt": "FLAG{cmd_injection_simulated}\n",
    "/opt/vulnbank/.env": "DB_PASSWORD=vulnbank123\nJWT_SECRET=secret123\nAWS_KEY=FAKEAKIA0000000000\n",
    "/etc/vulnbank/app.conf": "mode=lab\nfake_internal_admin=http://internal-service:9100/internal/admin\n",
    "/opt/vulnbank/flag_xxe.txt": "FLAG{xxe_simulated_file_read}\n",
}
ENVIRON = {"HOME": "/opt/vulnbank", "USER": "vulnbank", "DB_PASSWORD": "vulnbank123", "JWT_SECRET": "secret123",
           "AES_KEY": "VULNBANK_KEY_16!",
           "CI_DEPLOY_TOKEN": "FAKE-ci-token-0000"}


def _ping(argv):
    host = [a for a in argv[1:] if not a.startswith("-") and not a.isdigit()]
    h = host[-1] if host else ""
    if not h:
        return "ping: usage error: Destination address required"
    return f"PING {h} (10.0.0.7): 56 data bytes\n64 bytes from {h}: icmp_seq=0 ttl=64 time=0.042 ms\n--- {h} ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss"


def _run_one(part):
    try:
        argv = shlex.split(part)
    except ValueError as e:
        return f"sh: syntax error: {e}"
    if not argv:
        return ""
    c = argv[0]
    if c == "ping":
        return _ping(argv)
    if c == "whoami":
        return "vulnbank"
    if c == "id":
        return "uid=1000(vulnbank) gid=1000(vulnbank) groups=1000(vulnbank)"
    if c == "uname":
        return "Linux vulnbank-sim 5.15.0-lab x86_64 GNU/Linux (simulated)"
    if c == "hostname":
        return "vulnbank-sim"
    if c == "pwd":
        return "/opt/vulnbank"
    if c == "echo":
        return " ".join(argv[1:])
    if c in ("env", "printenv"):
        return "\n".join(f"{k}={v}" for k, v in ENVIRON.items())
    if c == "cat":
        out = []
        for p in argv[1:]:
            out.append(VFS[p].rstrip("\n") if p in VFS else f"cat: {p}: No such file or directory")
        return "\n".join(out)
    if c == "ls":
        d = (argv[-1] if len(argv) > 1 and not argv[-1].startswith("-") else "/opt/vulnbank").rstrip("/")
        names = sorted({p[len(d) + 1:].split("/")[0] for p in VFS if p.startswith(d + "/")})
        return "\n".join(names) if names else f"ls: {d}: No such file or directory"
    if c in ("curl", "wget", "nc", "bash", "sh", "python", "python3", "rm"):
        return f"sh: {c}: blocked by lab simulator (no real command execution)"
    return f"sh: {c}: command not found"


def sim_shell(line, depth=0):
    """Interprets ; && || | newline, $(...) and backticks over the fixed command set above."""
    if depth < 3:
        line = re.sub(r"\$\(([^()]*)\)|`([^`]*)`",
                      lambda m: sim_shell(m.group(1) or m.group(2), depth + 1).strip().replace("\n", " "), line)
    outs = [_run_one(p.strip()) for p in re.split(r"&&|\|\||;|\||\n", line) if p.strip()]
    return "\n".join(o for o in outs if o != "")


# ------------------------------------------------------------------ SSRF
LAB_HOSTS = {"internal-service", "internal.vulnbank.local", "169.254.169.254", "localhost", "127.0.0.1"}


def fetch_lab_url(url):
    """Server-side fetch. Only lab-internal host names are routable (egress is blocked)."""
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https"):
        raise HTTPError(400, "Only http(s) URLs are supported")
    host = (p.hostname or "").lower()
    if host not in LAB_HOSTS:
        raise HTTPError(403, "Egress blocked by lab safety policy: only lab-internal hosts are reachable")
    target = config.INTERNAL_URL.rstrip("/") + (p.path or "/") + (("?" + p.query) if p.query else "")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(target, timeout=3) as r:
            return r.status, r.read(8192).decode("utf-8", "replace")
    except Exception as e:
        raise HTTPError(502, "Upstream fetch failed", detail=str(e), target=target)


# ------------------------------------------------------------------ LDAP
DIRECTORY = [
    {"uid": "admin", "cn": "Adam Admin", "mail": "admin@vulnbank.test", "userPassword": "LdapAdmin!2025", "ou": "admins"},
    {"uid": "alice", "cn": "Alice Normal", "mail": "alice@vulnbank.test", "userPassword": "ldap-alice", "ou": "customers"},
    {"uid": "bob", "cn": "Bob Normal", "mail": "bob@vulnbank.test", "userPassword": "ldap-bob", "ou": "customers"},
    {"uid": "svc-backup", "cn": "Backup Service", "mail": "backup@vulnbank.test", "userPassword": "FLAG{ldap_injection}",
     "ou": "service"},
]


def _ldap_parse(s, i=0):
    if i >= len(s) or s[i] != "(":
        raise ValueError(f"Bad search filter: expected '(' at position {i}")
    i += 1
    if i < len(s) and s[i] in "&|":
        op, kids, i = s[i], [], i + 1
        while i < len(s) and s[i] == "(":
            k, i = _ldap_parse(s, i)
            kids.append(k)
        if i >= len(s) or s[i] != ")":
            raise ValueError(f"Bad search filter: expected ')' at position {i}")
        return (op, kids), i + 1
    if i < len(s) and s[i] == "!":
        k, i = _ldap_parse(s, i + 1)
        if i >= len(s) or s[i] != ")":
            raise ValueError(f"Bad search filter: expected ')' at position {i}")
        return ("!", [k]), i + 1
    j = s.find(")", i)
    if j < 0:
        raise ValueError("Bad search filter: unterminated item")
    attr, eq, val = s[i:j].partition("=")
    if not eq:
        raise ValueError(f"Bad search filter: missing '=' in '{s[i:j]}'")
    return ("=", attr.strip(), val), j + 1


def _ldap_eval(n, e):
    if n[0] == "&":
        return all(_ldap_eval(k, e) for k in n[1])
    if n[0] == "|":
        return any(_ldap_eval(k, e) for k in n[1])
    if n[0] == "!":
        return not _ldap_eval(n[1][0], e)
    attr = next((k for k in e if k.lower() == n[1].lower()), None)
    if attr is None:
        return False
    rx = "^" + ".*".join(re.escape(x) for x in n[2].split("*")) + "$"
    return re.match(rx, str(e[attr]), re.I) is not None


def ldap_search(filter_str):
    """Lenient parser: like several real client libraries, text after the first
    complete filter is ignored, which is what makes classic payloads work."""
    node, _ = _ldap_parse(filter_str)
    return [e for e in DIRECTORY if _ldap_eval(node, e)]


# ------------------------------------------------------------------ template engine (SSTI simulation)
SAFE_METHODS = {"items", "keys", "values", "upper", "lower", "title"}


def _teval(n, ctx):
    if isinstance(n, ast.Constant):
        return n.value
    if isinstance(n, ast.Name):
        if n.id in ctx:
            return ctx[n.id]
        raise NameError(f"'{n.id}' is undefined")
    if isinstance(n, ast.Attribute):
        if n.attr.startswith("_"):
            raise PermissionError("access to private attributes is blocked by the lab sandbox")
        v = _teval(n.value, ctx)
        if isinstance(v, dict) and n.attr in v:
            return v[n.attr]
        if n.attr in SAFE_METHODS and hasattr(v, n.attr):
            return getattr(v, n.attr)
        raise AttributeError(f"{type(v).__name__} has no attribute '{n.attr}'")
    if isinstance(n, ast.Subscript):
        return _teval(n.value, ctx)[_teval(n.slice, ctx)]
    if isinstance(n, ast.Call):
        f = _teval(n.func, ctx)
        if n.args or n.keywords or not callable(f):
            raise PermissionError("only argument-less safe method calls are allowed")
        r = f()
        return list(r) if not isinstance(r, str) else r
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
        return -_teval(n.operand, ctx)
    if isinstance(n, ast.BinOp):
        a, b = _teval(n.left, ctx), _teval(n.right, ctx)
        op = type(n.op)
        if op is ast.Add:
            return a + b
        if op is ast.Sub:
            return a - b
        if op is ast.Mult:
            if (isinstance(a, str) and isinstance(b, int) and len(a) * max(b, 0) > 5000) or \
               (isinstance(b, str) and isinstance(a, int) and len(b) * max(a, 0) > 5000):
                raise ValueError("result too large")
            return a * b
        if op is ast.Div:
            return a / b
        if op is ast.Mod:
            return a % b
        if op is ast.Pow:
            if abs(b) > 64 or abs(a) > 10 ** 6:
                raise ValueError("exponent too large")
            return a ** b
    raise SyntaxError("unsupported expression: " + type(n).__name__)


def render_template(tpl, ctx):
    def one(m):
        try:
            return str(_teval(ast.parse(m.group(1).strip(), mode="eval").body, ctx))
        except Exception as e:  # VULN[A10-01] engine errors are echoed to the user
            return f"[template error: {type(e).__name__}: {e}]"
    return re.sub(r"\{\{(.*?)\}\}", one, tpl, flags=re.S)


# ------------------------------------------------------------------ NoSQL mini document store
CUSTOMERS = [
    {"username": "admin", "password": "NoSqlAdmin!9", "role": "admin", "notes": "FLAG{nosql_injection}"},
    {"username": "alice", "password": "nosql-alice", "role": "customer", "notes": "regular customer"},
    {"username": "bob", "password": "nosql-bob", "role": "customer", "notes": "regular customer"},
]


def _match_val(v, cond):
    if isinstance(cond, dict):
        for op, arg in cond.items():
            if op == "$ne" and not (v != arg):
                return False
            if op == "$eq" and not (v == arg):
                return False
            if op == "$gt" and not (v is not None and str(v) > str(arg)):
                return False
            if op == "$gte" and not (v is not None and str(v) >= str(arg)):
                return False
            if op == "$lt" and not (v is not None and str(v) < str(arg)):
                return False
            if op == "$in" and v not in arg:
                return False
            if op == "$nin" and v in arg:
                return False
            if op == "$exists" and (v is not None) != bool(arg):
                return False
            if op == "$regex" and not re.search(str(arg), str(v or "")):
                return False
        return True
    return v == cond


def nosql_find(query):
    out = []
    for doc in CUSTOMERS:
        ok = True
        for k, cond in query.items():
            if k == "$or":
                ok = ok and any(all(_match_val(doc.get(a), c) for a, c in sub.items()) for sub in cond)
            else:
                ok = ok and _match_val(doc.get(k), cond)
        if ok:
            out.append(doc)
    return out


# ------------------------------------------------------------------ XPath (simulated employee directory)
# A small XML document plus a deliberately lenient XPath-ish evaluator. Like the
# LDAP simulator, it re-creates classic injection behaviour (the ' or '1'='1
# predicate bypass) over fixed in-memory data without a real XPath engine.
XPATH_EMPLOYEES = [
    {"user": "hr-admin", "pass": "XpathAdmin!7", "role": "admin", "secret": "FLAG{xpath_injection}"},
    {"user": "alice", "pass": "xpath-alice", "role": "staff", "secret": "none"},
    {"user": "bob", "pass": "xpath-bob", "role": "staff", "secret": "none"},
]


def _xpath_pred_true(pred, emp):
    """Evaluate the predicate text from //employee[<pred>]. Supports
    `@a='v'`, `and`, `or`, and the always-true `'1'='1'` style tautology."""
    pred = pred.strip()
    # split on top-level ' or ' / ' and ' (no nesting in the lab payloads)
    for sep, agg in ((" or ", any), (" and ", all)):
        if sep in pred:
            return agg(_xpath_pred_true(part, emp) for part in pred.split(sep))
    m = re.match(r"@?(\w+)\s*=\s*'([^']*)'", pred)
    if m:
        attr, val = m.group(1), m.group(2)
        if attr == val:          # tautology such as '1'='1'
            return True
        return str(emp.get(attr, "")) == val
    if pred in ("'1'='1'", "1=1", "true()"):
        return True
    return False


def xpath_query(user, password):
    """Builds //employee[@user='{user}' and @pass='{password}'] by raw string
    concatenation (the injectable pattern) and evaluates it."""
    expr = f"@user='{user}' and @pass='{password}'"
    return [e for e in XPATH_EMPLOYEES if _xpath_pred_true(expr, e)], expr


# ------------------------------------------------------------------ Expression Language (simulated)
# A tiny, sandboxed EL/OGNL-style evaluator reusing the SSTI AST evaluator so it
# demonstrates the information-disclosure and arithmetic-oracle lesson of EL
# injection (e.g. ${7*7}, ${user.role}) without real code execution.
def el_eval(expr, ctx):
    import ast as _ast
    try:
        return _teval(_ast.parse(expr.strip(), mode="eval").body, ctx)
    except Exception as e:
        raise ValueError(f"{type(e).__name__}: {e}")
