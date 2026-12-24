"""Simulated internal-only service (SSRF target). Fake data only.

In docker compose this runs in its own container on an internal network with
no published port. Locally it is embedded on 127.0.0.1:9100.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROUTES = {
    "/": {"service": "VulnBank internal service", "endpoints": ["/internal/admin", "/internal/secrets",
                                                                  "/latest/meta-data/iam/security-credentials/vulnbank-role"]},
    "/internal/admin": {"panel": "Internal admin panel (no authentication!)", "flag": "FLAG{ssrf_internal_admin}",
                        "users": ["admin@vulnbank.test", "maria@vulnbank.test"]},
    "/internal/secrets": {"db_password": "vulnbank123", "signing_key": "FAKE-SIGNING-KEY-0000"},
    "/latest/meta-data/iam/security-credentials/vulnbank-role": {
        "Code": "Success", "Type": "FAKE-SIMULATED-METADATA", "AccessKeyId": "FAKEAKIA0000000000",
        "SecretAccessKey": "fakefakefakefakefakefakefakefakefakefake", "Token": "FAKE-SESSION-TOKEN"},
}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        body = ROUTES.get(path)
        code = 200 if body is not None else 404
        data = json.dumps(body if body is not None else {"error": "not found"}, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def start(host="127.0.0.1", port=9100, background=True):
    srv = ThreadingHTTPServer((host, port), H)
    if background:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    print(f"internal service listening on {host}:9100", flush=True)
    start(host, 9100, background=False).serve_forever()
