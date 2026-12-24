# VulnBank Academy — Hands-On Penetration Testing Labs

The Academy turns VulnBank into a PortSwigger-/HTB-style training platform:
students **discover and exploit** vulnerabilities themselves, and the **server**
decides whether a lab is solved. There is no front-end-only "click Launch Lab =
done" completion anywhere.

Open it at `http://127.0.0.1:8000/#/academy`.

## How a lab works

Each challenge has:
- a **challenge id** and its own **isolated vulnerable endpoints** under
  `/api/lab/<id>/...` (exploiting a lab never corrupts the main banking data);
- **two modes** — Student (objective, scenario, task, progressive hints, flag
  submission; no solution shown) and Instructor (adds root cause, vulnerable
  code, methodology, Burp steps, payload, remediation, secure code, walkthrough,
  and the answer-key flag);
- **server-side validation**: a lab is marked solved only when the backend
  observes the exploit — either auto-detected (e.g. an admin bot renders a
  stored XSS payload and the beacon fires; a forged `alg:none` admin token is
  accepted; a balance is pushed over the threshold by a coupon race) or by the
  student submitting a flag they recovered, which `/api/challenges/<id>/submit`
  checks against the server-held secret;
- **per-student progress**: status, attempts, hints used, score, timestamps;
- **reset**: `POST /api/challenges/<id>/reset` clears your progress and isolated
  state for that lab.

### Completion is never client-side

`mark_solved()` lives in the backend and is called only by the validated lab
endpoints or by a correct `/submit`. The UI reflects the server's status; it
cannot set it.

## The three-pane lab workspace

- **Left** — instructions: objective, scenario, starting conditions, your task
  (and, in instructor mode, the full walkthrough + answer key).
- **Center** — the target endpoint, credentials (where relevant), a Burp Suite
  testing guide, and an optional in-page request runner (you can equally use
  Burp, Postman or curl).
- **Right** — progressive hints (each costs score), the flag submission box, and
  your live progress.

## Full lab catalogue (50 labs, all 10 categories)

### A01 - Broken Access Control  (8 labs)
- **IDOR - Read Another User's Statement** (`idor-statement`, apprentice, verify=flag)
- **JWT Manipulation - alg:none** (`jwt-none`, practitioner, verify=auto)
- **Vertical Privilege Escalation (Mass Assignment)** (`idor-mass-assign`, practitioner, verify=auto)
- **IDOR - Access Another User's Transaction** (`idor-transaction`, apprentice, verify=flag)
- **Forced Browsing - Hidden Admin Page** (`forced-browsing`, apprentice, verify=flag)
- **Path Traversal - Read a Server File** (`path-traversal`, practitioner, verify=flag)
- **SSRF - Reach an Internal Service** (`ssrf-fetch`, practitioner, verify=auto)
- **Unauthorized HTTP Methods / Missing API Authorization** (`missing-method-authz`, practitioner, verify=auto)

### A02 - Security Misconfiguration  (5 labs)
- **Security Misconfiguration - Exposed Debug Endpoint** (`misconfig-debug`, apprentice, verify=flag)
- **Insecure CORS - Credentialed Cross-Origin Read** (`cors-misconfig`, practitioner, verify=auto)
- **Directory Listing - Exposed Backup** (`dir-listing`, apprentice, verify=flag)
- **Default Credentials - Admin Console** (`default-creds`, apprentice, verify=auto)
- **Verbose Error Messages - Info Disclosure** (`verbose-errors`, apprentice, verify=flag)

### A03 - Software Supply Chain Failures  (1 labs)
- **Software Supply Chain - Dependency Confusion** (`supply-depconfusion`, practitioner, verify=flag)

### A04 - Cryptographic Failures  (5 labs)
- **Cryptographic Failures - Crack a Weak Hash** (`crypto-md5`, apprentice, verify=flag)
- **ECB Mode - Reveal Repeating Blocks** (`ecb-pattern`, practitioner, verify=auto)
- **Hardcoded Key - Forge a Signed Token** (`hardcoded-key`, practitioner, verify=auto)
- **Plaintext Sensitive Data - Exposed PII** (`plaintext-store`, apprentice, verify=flag)
- **Insecure Randomness - Predictable Token** (`insecure-random`, practitioner, verify=auto)

### A05 - Injection  (16 labs)
- **SQL Injection - Authentication Bypass** (`sqli-auth-bypass`, apprentice, verify=auto)
- **SQL Injection - Retrieve Hidden Records** (`sqli-hidden-records`, apprentice, verify=flag)
- **Blind SQL Injection - Boolean-Based** (`sqli-blind`, practitioner, verify=flag)
- **NoSQL Injection - Authentication Bypass** (`nosql-auth-bypass`, apprentice, verify=auto)
- **Stored XSS - Support Ticket to Admin** (`stored-xss-support`, practitioner, verify=auto)
- **Reflected XSS - Search** (`reflected-xss-search`, apprentice, verify=auto)
- **DOM-Based XSS - URL Fragment** (`dom-xss-fragment`, practitioner, verify=auto)
- **OS Command Injection (sandboxed)** (`cmd-injection`, practitioner, verify=flag)
- **Server-Side Template Injection** (`ssti-greeting`, practitioner, verify=flag)
- **XML External Entity (XXE)** (`xxe-invoice`, practitioner, verify=flag)
- **SQL Injection - Union-Based Column Extraction** (`sqli-union`, practitioner, verify=flag)
- **SQL Injection - Error-Based Extraction** (`sqli-error`, practitioner, verify=flag)
- **LDAP Injection - Filter Bypass** (`ldap-injection`, practitioner, verify=flag)
- **XPath Injection - Authentication Bypass** (`xpath-injection`, practitioner, verify=auto)
- **Expression Language Injection** (`el-injection`, practitioner, verify=flag)
- **CRLF / Header Injection** (`header-crlf`, practitioner, verify=auto)

### A06 - Insecure Design  (4 labs)
- **Race Condition - Coupon Double-Spend** (`race-coupon`, practitioner, verify=auto)
- **Negative Transaction Amount** (`negative-amount`, apprentice, verify=auto)
- **Missing Transaction Limit** (`missing-limits`, apprentice, verify=auto)
- **Workflow Bypass - Skip Approval** (`workflow-bypass`, practitioner, verify=auto)

### A07 - Authentication Failures  (3 labs)
- **Username Enumeration + Weak Reset** (`auth-enum-reset`, apprentice, verify=auto)
- **Session Fixation** (`session-fixation`, practitioner, verify=auto)
- **Missing MFA Enforcement** (`no-mfa`, apprentice, verify=auto)

### A08 - Software or Data Integrity Failures  (3 labs)
- **Data Integrity - Forge an Unverified Webhook** (`integrity-webhook`, practitioner, verify=auto)
- **Insecure Deserialization - Tamper a Signed-less Token** (`insecure-deser`, practitioner, verify=auto)
- **Client-Side Data Trust - Price Tampering** (`client-trust`, apprentice, verify=auto)

### A09 - Security Logging and Alerting Failures  (2 labs)
- **Logging Failures - Attack Without a Trace** (`logging-bypass`, apprentice, verify=auto)
- **Log Injection - Forge a Log Entry** (`log-injection`, apprentice, verify=auto)

### A10 - Mishandling of Exceptional Conditions  (3 labs)
- **Exceptional Conditions - Fail-Open Auth** (`exception-failopen`, apprentice, verify=auto)
- **Stack Trace Disclosure** (`stacktrace-leak`, apprentice, verify=flag)
- **Improper Rollback - Inconsistent State** (`rollback-fail`, practitioner, verify=auto)

