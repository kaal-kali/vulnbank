"""VulnBank lab configuration.

!!! INTENTIONALLY VULNERABLE LAB. Every secret below is fake and hardcoded on
purpose (A02 / A04). Never reuse any of these values anywhere real.
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(ROOT, "frontend")
DATA_DIR = os.environ.get("LAB_DATA_DIR", os.path.join(ROOT, "lab_data"))
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
PUBLIC_DIR = os.path.join(DATA_DIR, "public")
SECRET_DIR = os.path.join(DATA_DIR, "secrets")
LOG_DIR = os.path.join(DATA_DIR, "logs")
UPDATE_DIR = os.path.join(DATA_DIR, "updates")
LOG_FILE = os.path.join(LOG_DIR, "app.log")

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///" + os.path.join(DATA_DIR, "vulnbank.db"))
BIND_HOST = os.environ.get("BIND_HOST", "127.0.0.1")   # localhost by default
PORT = int(os.environ.get("PORT", "8000"))
INTERNAL_URL = os.environ.get("INTERNAL_SERVICE_URL", "http://127.0.0.1:9100")
EMBED_INTERNAL = os.environ.get("EMBED_INTERNAL_SERVICE", "1") == "1"

DEBUG = os.environ.get("VULNBANK_DEBUG", "1") == "1"      # A02: debug on by default
JWT_SECRET = "secret123"                                  # A01/A04: weak, hardcoded
AES_KEY = b"VULNBANK_KEY_16!"                             # A04: hardcoded, 16 bytes
WEBHOOK_SECRET = "whsec_vulnbank_test"                    # A08: hardcoded
ADMIN_API_KEY = "vb-admin-key-0000-fake"                  # A02: exposed in debug config
INSTRUCTOR_KEY = os.environ.get("INSTRUCTOR_KEY", "instructor-demo-key")  # gates Academy instructor mode
LOG_RETENTION_LINES = 25                                  # A09: inadequate retention
REPORT_POOL_SIZE = 5                                      # A10: leaky resource pool
APP_VERSION = "1.0.0"

BANNER = "VulnBank - INTENTIONALLY VULNERABLE. Local lab use only."
