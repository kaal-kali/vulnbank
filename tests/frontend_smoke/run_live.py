import subprocess
import sys
import time
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

srv = subprocess.Popen(["python3", "run.py"], cwd=ROOT, stdout=open("/tmp/vulnbank_live.log", "w"), stderr=subprocess.STDOUT)
try:
    time.sleep(2)
    r = subprocess.run(["node", "tests/frontend_smoke/live_flow.js"], cwd=ROOT, capture_output=True, text=True, timeout=30)
    print(r.stdout)
    print("STDERR:", r.stderr[-4000:])
    sys.exit(r.returncode)
finally:
    srv.terminate()
    try:
        srv.wait(timeout=5)
    except subprocess.TimeoutExpired:
        srv.kill()
