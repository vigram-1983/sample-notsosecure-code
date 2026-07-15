/**
 * INSECURE DEMO APPLICATION
 * -------------------------
 * This file intentionally contains security vulnerabilities
 * for use as a demo target in AWS CodeGuru Security / AWS security agent code scans.
 *
 * DO NOT use any pattern in this file in production code.
 *
 * Vulnerabilities demonstrated:
 *   [VULN-1] Hardcoded Credentials (AWS keys + DB password)
 *   [VULN-2] SQL Injection
 *   [VULN-3] OS Command Injection
 *   [VULN-4] Path Traversal
 *   [VULN-5] Insecure Cryptography (MD5 password hashing)
 */

"use strict";

const express = require("express");
const mysql   = require("mysql2");
const { exec } = require("child_process");
const path    = require("path");
const fs      = require("fs");
const crypto  = require("crypto");
const AWS     = require("aws-sdk");
const yaml    = require("js-yaml");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// =============================================================================
// [VULN-1] HARDCODED CREDENTIALS
// Severity : CRITICAL
// CWE      : CWE-798 (Use of Hard-coded Credentials)
// AWS Rule : AWS-SEC-001
//
// AWS access keys and the database password are embedded directly in source
// code. Any developer, CI pipeline, or attacker with read access to the repo
// gains full access to the AWS account and the database.
// =============================================================================
const AWS_ACCESS_KEY_ID     = "AKIAIOSFODNN7EXAMPLE";          // hardcoded AWS key
const AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"; // hardcoded secret
const DB_PASSWORD           = "Sup3rS3cr3tP@ssw0rd!";          // hardcoded DB password

AWS.config.update({
  accessKeyId:     AWS_ACCESS_KEY_ID,
  secretAccessKey: AWS_SECRET_ACCESS_KEY,
  region:          "us-east-1",
});

const db = mysql.createConnection({
  host:     "localhost",
  user:     "admin",
  password: DB_PASSWORD,           // hardcoded
  database: "license_db",
});

// =============================================================================
// [VULN-2] SQL INJECTION
// Severity : CRITICAL
// CWE      : CWE-89 (Improper Neutralisation of Special Elements in SQL)
// AWS Rule : AWS-SEC-002
//
// User-supplied `username` is concatenated directly into the SQL string.
// An attacker can pass  username=" OR '1'='1'  to dump the entire table,
// or  username="'; DROP TABLE users; --  to destroy data.
// =============================================================================
app.get("/user", (req, res) => {
  const username = req.query.username;

  // INSECURE: raw string concatenation — never do this
  const query = "SELECT * FROM users WHERE username = '" + username + "'";

  db.query(query, (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(results);
  });
});

// =============================================================================
// [VULN-3] OS COMMAND INJECTION
// Severity : CRITICAL
// CWE      : CWE-78 (Improper Neutralisation of Special Elements in OS Command)
// AWS Rule : AWS-SEC-003
//
// The `host` query parameter is passed directly to `ping` via exec().
// An attacker can supply  host=127.0.0.1; cat /etc/passwd  to execute
// arbitrary shell commands on the server.
// =============================================================================
app.get("/ping", (req, res) => {
  const host = req.query.host;

  // INSECURE: user input injected into shell command
  exec("ping -c 1 " + host, (err, stdout, stderr) => {
    if (err) return res.status(500).json({ error: stderr });
    res.json({ result: stdout });
  });
});

// =============================================================================
// [VULN-4] PATH TRAVERSAL
// Severity : HIGH
// CWE      : CWE-22 (Improper Limitation of Pathname to Restricted Directory)
// AWS Rule : AWS-SEC-004
//
// The `filename` query parameter is joined to a base directory without
// canonicalisation. An attacker can request
//   filename=../../etc/passwd
// to read any file the process has permission to read on the host filesystem.
// =============================================================================
const FILES_DIR = path.join(__dirname, "files");

app.get("/file", (req, res) => {
  const filename = req.query.filename;

  // INSECURE: no path.resolve / path normalisation check
  const filePath = path.join(FILES_DIR, filename);

  fs.readFile(filePath, "utf8", (err, data) => {
    if (err) return res.status(404).json({ error: "File not found" });
    res.send(data);
  });
});

// =============================================================================
// [VULN-5] INSECURE CRYPTOGRAPHY — MD5 PASSWORD HASHING
// Severity : HIGH
// CWE      : CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
//            CWE-916 (Use of Password Hash With Insufficient Computational Effort)
// AWS Rule : AWS-SEC-005
//
// MD5 is cryptographically broken and extremely fast, making it trivial to
// crack via rainbow tables or GPU brute-force. Passwords must be hashed with
// bcrypt, scrypt, or Argon2 (adaptive, slow, salted algorithms).
// =============================================================================
app.post("/register", (req, res) => {
  const { username, password } = req.body;

  // INSECURE: MD5 is not a password hashing algorithm
  const hashedPassword = crypto.createHash("md5").update(password).digest("hex");

  const query = "INSERT INTO users (username, password) VALUES (?, ?)";
  db.query(query, [username, hashedPassword], (err) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: "User registered", hashedPassword });
  });
});

// =============================================================================
// Health check (intentionally clean — baseline for scanner comparison)
// =============================================================================
app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Insecure demo app listening on port ${PORT}`);
});

module.exports = app;
