# Server Log Forensic Analyzer

*A production‑grade Python 3 tool for parsing web server access logs (Apache / Nginx) and detecting SQL injection, XSS, and brute‑force activity with per‑IP aggregation and clean ASCII summary tables.*

---

## 🧠 Technical Overview

The analyzer ingests log files in the standard combined log format, processes each line using a single regular expression, and maintains an in‑memory index keyed by client IP address. For each request it:

- Tracks total request count.
- Scans the request URI for **SQL injection** patterns (classic tautologies, `UNION`, `SELECT`, comment injection, etc.).
- Scans the request URI for **XSS** patterns (`<script>`, `alert()`, event handlers, `javascript:` URIs, etc.).
- Records timestamps of `401 Unauthorized` responses.
- After the full scan, performs a sliding‑window analysis over the 401 timestamps per IP to flag **brute‑force** attempts (default: ≥5 failures within 60 seconds).

All detection logic relies solely on Python’s built‑in `re` module – no external dependencies.

---

## 📋 Prerequisites

- Python 3.6 or higher (tested on 3.8–3.12).
- A log file in **Apache/Nginx combined log format** (see sample below).
- Basic terminal / command‑line access.

No additional libraries or packages are required.

---

## ⚙️ Installation

Clone the repository and make the script executable:

```bash
git clone https://github.com/yourusername/server-log-forensic.git
cd server-log-forensic
chmod +x server_log_forensic.py
