CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  full_name TEXT,
  password TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  phone TEXT,
  address TEXT,
  verified INTEGER NOT NULL DEFAULT 0,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  security_question TEXT,
  security_answer TEXT,
  created_at TEXT
);
CREATE TABLE user_sensitive (
  user_id INTEGER PRIMARY KEY,
  ssn TEXT,
  card_number TEXT,
  card_cvv TEXT,
  dob TEXT,
  mother_maiden_name TEXT
);
CREATE TABLE accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  account_number TEXT NOT NULL,
  type TEXT NOT NULL,
  balance NUMERIC(14,2) NOT NULL DEFAULT 0,
  currency TEXT NOT NULL DEFAULT 'USD',
  status TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_account INTEGER,
  to_account INTEGER,
  amount NUMERIC(14,2) NOT NULL,
  fee NUMERIC(14,2) NOT NULL DEFAULT 0,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'completed',
  reference TEXT,
  created_at TEXT
);
CREATE TABLE beneficiaries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  account_number TEXT NOT NULL,
  bank TEXT,
  created_at TEXT
);
CREATE TABLE documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  filename TEXT NOT NULL,
  stored_name TEXT NOT NULL,
  uploaded_at TEXT
);
CREATE TABLE support_tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  subject TEXT,
  message TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  reply TEXT,
  created_at TEXT
);
CREATE TABLE sessions (
  sid TEXT PRIMARY KEY,
  user_id INTEGER,
  created_at TEXT,
  last_seen TEXT
);
CREATE TABLE reset_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  token TEXT NOT NULL,
  created_at TEXT,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT,
  actor TEXT,
  action TEXT,
  detail TEXT
);
CREATE TABLE coupons (
  code TEXT PRIMARY KEY,
  reward NUMERIC(14,2) NOT NULL,
  max_uses_per_user INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE coupon_redemptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  created_at TEXT
);
CREATE TABLE loans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  amount NUMERIC(14,2) NOT NULL,
  interest_rate NUMERIC(6,3) NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending_review',
  approved_by INTEGER,
  created_at TEXT
);
CREATE TABLE payment_batches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_by INTEGER NOT NULL,
  approved_by INTEGER,
  to_account_number TEXT NOT NULL,
  amount NUMERIC(14,2) NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending_approval',
  created_at TEXT
);
CREATE TABLE app_config (
  name TEXT PRIMARY KEY,
  value TEXT
);
CREATE TABLE webhook_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  payload TEXT,
  signature_ok INTEGER,
  created_at TEXT
);
CREATE TABLE installed_packages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT,
  version TEXT,
  source TEXT,
  signature_verified INTEGER,
  installed_at TEXT
);
CREATE TABLE lab_findings (
  vuln_id TEXT PRIMARY KEY,
  found_at TEXT
);
CREATE TABLE challenge_progress (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student TEXT NOT NULL,
  challenge_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'in_progress',
  attempts INTEGER NOT NULL DEFAULT 0,
  hints_used INTEGER NOT NULL DEFAULT 0,
  score INTEGER NOT NULL DEFAULT 0,
  started_at TEXT,
  completed_at TEXT
);
CREATE TABLE challenge_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student TEXT,
  challenge_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  detail TEXT,
  created_at TEXT
);
CREATE TABLE challenge_tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student TEXT NOT NULL,
  subject TEXT,
  message TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  fired INTEGER NOT NULL DEFAULT 0,
  created_at TEXT
);
CREATE TABLE challenge_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  challenge_id TEXT NOT NULL,
  username TEXT NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  secret_note TEXT,
  balance NUMERIC(14,2) NOT NULL DEFAULT 0
)
