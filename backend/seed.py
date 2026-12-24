"""Schema creation, fictional seed data and lab reset. Run: python -m backend.seed"""
import os
import shutil

from . import config, db
from .security import md5, now

TABLES = ["users", "user_sensitive", "accounts", "transactions", "beneficiaries", "documents", "support_tickets",
          "sessions", "reset_tokens", "audit_logs", "coupons", "coupon_redemptions", "loans", "payment_batches",
          "app_config", "webhook_events", "installed_packages", "lab_findings",
          "challenge_progress", "challenge_events", "challenge_tickets", "challenge_users"]

# id order matters: admin is id 1 so classic SQLi ("' OR 1=1--") lands on the admin.
USERS = [
    # email, name, password, role, mfa, question, answer
    ("admin@vulnbank.test", "Adam Admin", "admin123", "admin", 1, "Favourite colour?", "blue"),
    ("alice@vulnbank.test", "Alice Normal", "alice123", "user", 0, "City of birth?", "paris"),
    ("bob@vulnbank.test", "Bob Normal", "bob123", "user", 0, "First pet?", "rex"),
    ("priya@vulnbank.test", "Priya Premium", "premium123", "premium", 0, "Favourite food?", "pizza"),
    ("sam@vulnbank.test", "Sam Support", "support123", "support", 0, "Favourite colour?", "green"),
    ("maria@vulnbank.test", "Maria Manager", "manager123", "manager", 1, "City of birth?", "madrid"),
    ("test@vulnbank.test", "Test Account", "test", "user", 0, "Favourite colour?", "red"),  # A02-07 default creds
]

FAKE_SENSITIVE = {  # all fictional / well-known test numbers
    1: ("000-00-0001", "4111111111111111", "123", "1980-01-01", "Smith"),
    2: ("000-00-0002", "4111111111110002", "234", "1990-02-02", "Jones"),
    3: ("000-00-0003", "4111111111110003", "345", "1991-03-03", "Brown"),
    4: ("000-00-0004", "4111111111110004", "456", "1985-04-04", "Davis"),
    5: ("000-00-0005", "4111111111110005", "567", "1988-05-05", "Wilson"),
    6: ("000-00-0006", "4111111111110006", "678", "1979-06-06", "Moore"),
    7: ("000-00-0007", "4111111111110007", "789", "2000-07-07", "Taylor"),
}

BALANCES = {1: 250000, 2: 5200.50, 3: 3100.00, 4: 48000.00, 5: 1500.00, 6: 90000.00, 7: 100.00}

PUBLIC_FILES = {
    "welcome.txt": "Welcome to VulnBank (fictional). Public documents live here.\n",
    "rates.csv": "product,rate\nsavings,1.5\nloan,7.9\n",
    "backup_2025.sql": "-- fictional dump left in a public folder\nINSERT INTO users VALUES (1,'admin@vulnbank.test','0192023a7bbd73250516f069df18b500');\n",
}
SECRET_FILES = {
    "fake_secrets.txt": "LAB-ONLY SECRET: db_password=vulnbank123\napi_key=FAKE-API-KEY-0000\nFLAG{path_traversal_lab_root}\n",
}
CONFIG_DEFAULTS = {
    "daily_transfer_limit": "5000", "maintenance_mode": "off", "app_version": config.APP_VERSION,
    "support_email": "support@vulnbank.test", "policy_service_state": "up",
}


def reset_files():
    for d in (config.UPLOAD_DIR, config.PUBLIC_DIR, config.SECRET_DIR, config.LOG_DIR, config.UPDATE_DIR):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d, exist_ok=True)
    for n, c in PUBLIC_FILES.items():
        open(os.path.join(config.PUBLIC_DIR, n), "w").write(c)
    for n, c in SECRET_FILES.items():
        open(os.path.join(config.SECRET_DIR, n), "w").write(c)
    open(os.path.join(config.UPLOAD_DIR, "seed_statement_alice.txt"), "w").write(
        "VulnBank statement (fictional)\nOwner: alice@vulnbank.test\nClosing balance: 5200.50\n")
    open(os.path.join(config.UPLOAD_DIR, "seed_statement_bob.txt"), "w").write(
        "VulnBank statement (fictional)\nOwner: bob@vulnbank.test\nClosing balance: 3100.00\n")
    open(config.LOG_FILE, "w").write("")


def reset():
    for t in TABLES:
        try:
            db.ex(f"DROP TABLE IF EXISTS {t}")
        except Exception:
            pass
    ddl = open(os.path.join(os.path.dirname(__file__), "schema.sql")).read()
    if db.IS_PG:
        ddl = ddl.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
    db.script(ddl)
    reset_files()
    t = now()
    for i, (email, name, pw, role, mfa, qn, ans) in enumerate(USERS, start=1):
        db.ex("INSERT INTO users (id,email,full_name,password,role,phone,address,verified,mfa_enabled,security_question,"
              "security_answer,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
              (i, email, name, md5(pw), role, f"+1-555-010{i}", f"{i} Fictional Street, Testville", 1, mfa, qn, ans, t))
        s = FAKE_SENSITIVE[i]
        db.ex("INSERT INTO user_sensitive (user_id,ssn,card_number,card_cvv,dob,mother_maiden_name) VALUES (?,?,?,?,?,?)",
              (i, *s))  # VULN[A04-03] stored in plaintext
        db.ex("INSERT INTO accounts (id,user_id,account_number,type,balance) VALUES (?,?,?,?,?)",
              (i, i, f"VB10000{i:03d}", "checking", BALANCES[i]))
    db.ex("INSERT INTO accounts (id,user_id,account_number,type,balance) VALUES (?,?,?,?,?)", (8, 2, "VB10000102", "savings", 12000))
    db.ex("INSERT INTO accounts (id,user_id,account_number,type,balance) VALUES (?,?,?,?,?)", (9, 3, "VB10000103", "savings", 800))
    # treasury account used by the payment-batch workflow
    db.ex("INSERT INTO accounts (id,user_id,account_number,type,balance) VALUES (?,?,?,?,?)", (10, 1, "VB10TREASURY", "treasury", 1000000))
    tx = [
        (2, 3, 150.00, "Rent share", "completed"), (3, 2, 45.25, "Dinner refund", "completed"),
        (2, 4, 600.00, "Invoice 1042", "completed"), (4, 2, 1200.00, "Consulting payment", "completed"),
        (3, 5, 20.00, "Gift", "completed"), (6, 1, 5000.00, "Quarterly transfer", "completed"),
        (1, 6, 7500.00, "Budget allocation", "completed"), (4, 3, 99.99, "Subscription", "completed"),
        (2, 8, 500.00, "Savings top-up", "completed"), (3, 7, 10.00, "Test transfer", "completed"),
    ]
    for i, (f, to, amt, d, st) in enumerate(tx, start=1):
        db.ex("INSERT INTO transactions (id,from_account,to_account,amount,description,status,reference,created_at) VALUES (?,?,?,?,?,?,?,?)",
              (i, f, to, amt, d, st, f"REF{1000 + i}", t))
    db.ex("INSERT INTO beneficiaries (user_id,name,account_number,bank,created_at) VALUES (2,'Bob Normal','VB10000003','VulnBank',?)", (t,))
    db.ex("INSERT INTO beneficiaries (user_id,name,account_number,bank,created_at) VALUES (3,'Alice Normal','VB10000002','VulnBank',?)", (t,))
    db.ex("INSERT INTO documents (user_id,filename,stored_name,uploaded_at) VALUES (2,'statement_alice.txt','seed_statement_alice.txt',?)", (t,))
    db.ex("INSERT INTO documents (user_id,filename,stored_name,uploaded_at) VALUES (3,'statement_bob.txt','seed_statement_bob.txt',?)", (t,))
    db.ex("INSERT INTO support_tickets (user_id,subject,message,status,created_at) VALUES (2,'Card not working','My fictional card was declined.','open',?)", (t,))
    db.ex("INSERT INTO support_tickets (user_id,subject,message,status,created_at) VALUES (3,'Address change','Please update my address. SSN 000-00-0003.','open',?)", (t,))
    for code, reward in (("WELCOME10", 10), ("SPRING25", 25), ("VIP100", 100)):
        db.ex("INSERT INTO coupons (code,reward,max_uses_per_user) VALUES (?,?,1)", (code, reward))
    for k, v in CONFIG_DEFAULTS.items():
        db.ex("INSERT INTO app_config (name,value) VALUES (?,?)", (k, v))
    db.ex("INSERT INTO audit_logs (ts,actor,action,detail) VALUES (?,?,?,?)", (t, "system", "lab_reset", "Lab database reset"))
    seed_challenge_users(t)
    if db.IS_PG:  # explicit ids were inserted; advance the SERIAL sequences
        for tbl in ("users", "accounts", "transactions"):
            db.q(f"SELECT setval(pg_get_serial_sequence('{tbl}','id'), (SELECT MAX(id) FROM {tbl}))")


# Isolated users that live ONLY inside challenge endpoints, so exploiting a lab
# never touches the main banking data. secret_note holds the per-challenge marker
# the server-side validator looks for when a hidden record is successfully pulled.
CHALLENGE_USERS = [
    # challenge_id, username, password, role, secret_note, balance
    ("sqli-auth-bypass", "administrator", "S3cr3t-Adm1n-pw!", "admin", "admin console access", 0),
    ("sqli-auth-bypass", "wiener", "peter", "user", "regular customer", 0),
    ("sqli-hidden-records", "carlos", "montoya", "user", "FLAG{sqli_hidden_rec_7a1c}", 48211.55),
    ("sqli-hidden-records", "wiener", "peter", "user", "nothing to see", 100.0),
    ("sqli-blind", "administrator", "blind-pw-9931", "admin", "FLAG{blind_sqli_b00lean}", 0),
    ("nosql-auth-bypass", "admin", "n0sql-admin-pw", "admin", "FLAG{nosql_auth_bypass}", 0),
]


def seed_challenge_users(t):
    for cid, u, pw, role, note, bal in CHALLENGE_USERS:
        db.ex("INSERT INTO challenge_users (challenge_id,username,password,role,secret_note,balance) VALUES (?,?,?,?,?,?)",
              (cid, u, pw, role, note, bal))


if __name__ == "__main__":
    os.makedirs(config.DATA_DIR, exist_ok=True)
    reset()
    print("VulnBank lab database reset OK (", config.DATABASE_URL, ")")
