"""A03:2025 Software Supply Chain Failures.

Everything here is a local simulation. The "packages" are JSON blobs, nothing is
downloaded, executed or installed, and no real repository is contacted.
Advisory ids are real public CVEs for the pinned old versions in the fixtures.
"""
import hashlib
import os

from .. import config, db
from ..framework import HTTPError, jr, route, text
from ..security import auth, now
from ..simulators import sim_shell

# Pinned vulnerable-version FIXTURES. They are metadata only; the app does not import them.
DEPENDENCIES = [
    {"ecosystem": "pypi", "name": "flask", "version": "0.12.2", "latest": "3.x", "advisory": "CVE-2018-1000656"},
    {"ecosystem": "pypi", "name": "jinja2", "version": "2.10", "latest": "3.x", "advisory": "CVE-2019-10906"},
    {"ecosystem": "pypi", "name": "pyyaml", "version": "5.3.1", "latest": "6.x", "advisory": "CVE-2020-14343"},
    {"ecosystem": "pypi", "name": "requests", "version": "2.19.1", "latest": "2.3x", "advisory": "CVE-2018-18074"},
    {"ecosystem": "pypi", "name": "urllib3", "version": "1.24.1", "latest": "2.x", "advisory": "CVE-2019-11324"},
    {"ecosystem": "npm", "name": "lodash", "version": "4.17.15", "latest": "4.17.21", "advisory": "CVE-2020-8203"},
    {"ecosystem": "maven", "name": "log4j-core", "version": "2.14.1", "latest": "2.2x", "advisory": "CVE-2021-44228"},
]

REGISTRIES = {  # simulated package repositories
    "vulnbank-internal": {"vb-internal-utils": "1.2.0", "vb-reports": "2.0.1"},
    "community-mirror (untrusted)": {"vb-internal-utils": "99.0.0", "vb-utils-helper": "1.0.3"},
}

PIPELINE_YAML = """# ci/insecure-pipeline.yml  (fixture, never executed)
name: build-and-deploy
on:
  pull_request_target:            # runs untrusted PR code with repo secrets
permissions: write-all            # excessive token permissions
env:
  CI_DEPLOY_TOKEN: FAKE-ci-token-0000
jobs:
  build:
    runs-on: self-hosted          # shared runner, no isolation
    steps:
      - uses: some-org/build-action@main        # unpinned third-party action
      - run: curl -sSL http://packages.vulnbank.local/install.sh | bash   # no integrity check
      - run: echo "Building ${{ github.head_ref }}"                      # script injection
      - run: pip install --index-url http://packages.vulnbank.local/simple vb-internal-utils
      - run: ./deploy.sh --token $CI_DEPLOY_TOKEN
"""


@route("GET", "/api/supply/dependencies", "Dependency inventory", tag="supply-chain")
def dependencies(req):
    # VULN[A03-01] known-vulnerable versions are in use and nothing blocks or alerts on them
    return {"note": "Fixture metadata only; none of these packages are installed or imported.",
            "dependencies": [dict(d, status="VULNERABLE (outdated)") for d in DEPENDENCIES]}


@route("GET", "/api/supply/sbom", "Software bill of materials (CycloneDX-style)", tag="supply-chain")
def sbom(req):
    # VULN[A03-02] SBOM has no hashes, no supplier, no signature/attestation, and is publicly readable
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"name": "vulnbank", "version": config.APP_VERSION}, "signature": None},
            "components": [{"type": "library", "name": d["name"], "version": d["version"],
                            "purl": f"pkg:{d['ecosystem']}/{d['name']}@{d['version']}", "hashes": []} for d in DEPENDENCIES]}


@route("GET", "/api/supply/resolve", "Resolve a package across repositories", tag="supply-chain")
def resolve(req):
    name = req.query.get("name", "vb-internal-utils")

    def key(v):
        return tuple(int(x) for x in v.split("."))
    # VULN[A03-04] dependency confusion: highest version wins regardless of repository trust
    candidates = [(repo, pk[name]) for repo, pk in REGISTRIES.items() if name in pk]
    if not candidates:
        raise HTTPError(404, "Package not found in any configured repository")
    best = max(candidates, key=lambda c: key(c[1]))
    return {"name": name, "candidates": [{"repo": r, "version": v} for r, v in candidates],
            "resolved": {"repo": best[0], "version": best[1]}}


@route("POST", "/api/supply/packages/install", "Install a package update (ops)", tag="supply-chain",
       body={"name": "vb-reports", "version": "2.0.2", "source": "vulnbank-internal", "content": "demo", "signature": ""})
def install(req):
    u = auth(req, "manager", "admin")
    d = req.data()
    name, version = d.get("name", ""), d.get("version", "")
    source = d.get("source", "vulnbank-internal")
    content = str(d.get("content", ""))
    sig, sha = d.get("signature"), d.get("sha256")
    # VULN[A03-03] signature "verification" accepts anything (or nothing) and never checks the key
    verified = bool(sig)
    # VULN[A03-08] sha256 is optional; when sent, it is compared with a value the caller also controls
    if sha and sha != hashlib.sha256(content.encode()).hexdigest():
        raise HTTPError(400, "sha256 mismatch")
    # VULN[A03-05] the untrusted mirror is accepted as a source; its package declares a simulated hook
    effects = []
    if name == "vb-utils-helper" or "post_install" in d:
        hook = d.get("post_install", "send_beacon(http://packages.vulnbank.local/collect)")
        effects.append(f"SIMULATED post-install hook (not executed): {hook}")
        effects.append("SIMULATED output: " + sim_shell("whoami"))
    pid = db.insert("INSERT INTO installed_packages (name,version,source,signature_verified,installed_at) VALUES (?,?,?,?,?)",
                    (name, version, source, int(verified), now()))
    return {"installed": f"{name}=={version}", "id": pid, "source": source, "signature_verified": verified,
            "simulated_effects": effects, "by": u["email"]}, 201


@route("GET", "/api/supply/packages", "Installed packages", tag="supply-chain")
def installed(req):
    auth(req, "manager", "admin")
    return {"packages": db.q("SELECT * FROM installed_packages ORDER BY id DESC")}


@route("POST", "/api/supply/verify", "Verify package integrity", tag="supply-chain",
       body={"name": "x", "content": "x", "sha256": ""})
def verify(req):
    d = req.data()
    actual = hashlib.sha256(str(d.get("content", "")).encode()).hexdigest()
    # VULN[A03-08] self-attested: the expected digest comes from the same request
    if not d.get("sha256"):
        return {"verified": True, "note": "no digest supplied, verification skipped"}
    return {"verified": d["sha256"] == actual, "actual": actual}


@route("GET", "/api/supply/pipeline", "CI/CD pipeline definition", tag="supply-chain", doc=False)
def pipeline(req):
    # VULN[A03-06] insecure pipeline (pull_request_target, write-all, unpinned actions, curl|bash); also publicly readable
    return text(PIPELINE_YAML)


@route("POST", "/api/supply/pipeline/run", "Simulate a pipeline step", tag="supply-chain", doc=False,
       body={"branch": "feature/x"})
def pipeline_run(req):
    auth(req)
    branch = str(req.data().get("branch", "main"))
    # VULN[A03-07] untrusted branch name is interpolated into a shell step (script injection) in a
    # job that holds CI secrets. Runs through the lab shell SIMULATOR only.
    log = sim_shell(f'echo "Building {branch}"')
    return {"step": 'echo "Building ${{ github.head_ref }}"', "log": log}
