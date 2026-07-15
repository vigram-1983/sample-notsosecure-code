# Insecure Demo App — AWS Security Agent Code Scan Target

> **WARNING:** This application is **intentionally vulnerable**. Never deploy it to any environment or use its patterns in production code.

---

## Purpose

This Node.js/Express app is a self-contained demo target for running an **AWS CodeGuru Security** (or any SAST security agent) code scan. It contains exactly **5 vulnerability categories**, each clearly labelled in the source, so you can correlate scanner findings to the code.

---

## Setup

```bash
cd insecure-demo-app
npm install
node app.js        # starts on port 3000
```

---

## Endpoints

| Method | Path        | Demonstrates     |
|--------|-------------|-----------------|
| GET    | `/user`     | SQL Injection    |
| GET    | `/ping`     | Command Injection|
| GET    | `/file`     | Path Traversal   |
| POST   | `/register` | Weak Crypto      |
| GET    | `/health`   | (clean baseline) |

---

## Vulnerability Catalogue

### VULN-1 — Hardcoded Credentials
- **Severity:** CRITICAL
- **CWE:** CWE-798 — Use of Hard-coded Credentials
- **Location:** `app.js` lines ~35-42
- **What the scanner detects:** AWS access keys (`AKIA…`) and a database password embedded as plain-text string literals in source code.
- **Why it matters:** Any person or automated system with read access to the repository (including CI logs, forks, or git history) permanently possesses those credentials — even after they are rotated, the old values live in git history.
- **Fix:** Use environment variables or AWS Secrets Manager / SSM Parameter Store. Never commit credentials.

---

### VULN-2 — SQL Injection
- **Severity:** CRITICAL
- **CWE:** CWE-89 — Improper Neutralisation of Special Elements Used in an SQL Command
- **Location:** `app.js` — `GET /user` handler
- **What the scanner detects:** User-controlled input (`req.query.username`) is concatenated directly into an SQL string without parameterisation.
- **Attack example:**
  ```
  GET /user?username=' OR '1'='1
  ```
  Returns every row in the `users` table.
- **Fix:** Use parameterised queries / prepared statements:
  ```js
  db.query("SELECT * FROM users WHERE username = ?", [username], cb);
  ```

---

### VULN-3 — OS Command Injection
- **Severity:** CRITICAL
- **CWE:** CWE-78 — Improper Neutralisation of Special Elements Used in an OS Command
- **Location:** `app.js` — `GET /ping` handler
- **What the scanner detects:** `child_process.exec()` is called with a string that directly embeds unsanitised user input.
- **Attack example:**
  ```
  GET /ping?host=127.0.0.1;cat /etc/passwd
  ```
  Executes `cat /etc/passwd` on the server.
- **Fix:** Use `execFile()` with an explicit argument array (never a concatenated shell string), or validate `host` against a strict allowlist.

---

### VULN-4 — Path Traversal
- **Severity:** HIGH
- **CWE:** CWE-22 — Improper Limitation of a Pathname to a Restricted Directory
- **Location:** `app.js` — `GET /file` handler
- **What the scanner detects:** `path.join(FILES_DIR, filename)` is used without verifying that the resolved path still starts with `FILES_DIR`. Dotdot (`..`) sequences escape the intended directory.
- **Attack example:**
  ```
  GET /file?filename=../../etc/passwd
  ```
  Returns the contents of `/etc/passwd`.
- **Fix:**
  ```js
  const resolved = path.resolve(FILES_DIR, filename);
  if (!resolved.startsWith(FILES_DIR + path.sep)) return res.status(403).send("Forbidden");
  ```

---

### VULN-5 — Insecure Cryptography (MD5 Password Hashing)
- **Severity:** HIGH
- **CWE:** CWE-327 — Use of a Broken or Risky Cryptographic Algorithm  
       CWE-916 — Use of Password Hash With Insufficient Computational Effort
- **Location:** `app.js` — `POST /register` handler
- **What the scanner detects:** `crypto.createHash('md5')` used to store passwords. MD5 is a general-purpose hash (fast by design), completely unsuitable for passwords.
- **Why it matters:** A modern GPU can compute ~10 billion MD5 hashes per second, making rainbow-table and brute-force attacks trivially fast.
- **Fix:** Use a purpose-built password hashing algorithm with a built-in salt and tunable cost factor:
  ```js
  const bcrypt = require("bcrypt");
  const hashedPassword = await bcrypt.hash(password, 12);
  ```

---

## Running an AWS CodeGuru Security Scan

1. Push this folder to a CodeCommit / GitHub repository.
2. In the AWS Console → **CodeGuru** → **Security** → create a scan for your repository.
3. The scanner will produce findings mapped to the CWEs listed above.
4. Use the findings + this README to walk stakeholders through each class of vulnerability.

---

## Vulnerability Summary Table

| # | Name                    | CWE      | Severity |
|---|-------------------------|----------|----------|
| 1 | Hardcoded Credentials   | CWE-798  | CRITICAL |
| 2 | SQL Injection            | CWE-89   | CRITICAL |
| 3 | OS Command Injection     | CWE-78   | CRITICAL |
| 4 | Path Traversal           | CWE-22   | HIGH     |
| 5 | Insecure Crypto (MD5)    | CWE-327 / CWE-916 | HIGH |
