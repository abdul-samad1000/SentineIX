# 🛡️ SentinelX - Lightweight SOC Monitoring & Threat Intelligence Platform

**SentinelX** is a complete, production-inspired, lightweight Security Operations Center (SOC) monitoring and Threat Intelligence platform designed specifically to run locally on **Kali Linux**.

It ingests real Linux authentication and system logs, performs real-time threat detection against known **MITRE ATT&CK** techniques, triggers actionable alerts, enriches threat intelligence via **AbuseIPDB** and **VirusTotal**, and provides a SOC analyst investigation workbench.

---

## 🌟 Key Architecture & Features

### 1. 📜 Real Log Collection & Ingestion Engine
* Ingests real system logs from `/var/log/auth.log`, `/var/log/syslog`, `/var/log/nginx/access.log`, and custom log streams.
* Line-offset tracking ensures zero redundant processing on system log append operations.
* Multi-pattern regex normalizers convert raw log strings into structured JSON security events.

### 2. 🚨 Rule-Based Threat Detection Engine
Evaluates normalized log events against stateful, sliding time-window rules:
* **SSH Brute Force Attack (MITRE T1110.001)**: Triggers Critical alert when >3 failed password attempts occur within 60s.
* **Invalid User Enumeration (MITRE T1078)**: Flags attempts to log in using non-existent accounts.
* **Privilege Escalation / Sudo Abuse (MITRE T1548.003)**: Detects interactive shell execution via `sudo` commands.
* **Web Exploit & SQL Injection (MITRE T1190)**: Identifies SQLi queries (`UNION SELECT`) and path traversal probes (`/etc/passwd`).
* **Network Port Scan Sweep (MITRE T1046)**: Tracks multi-port connection sweeps within 30s.

### 3. 💾 SQLite Database Storage & Management
* SQLite database (`data/sentinelx.db`) storing `users`, `logs`, `alerts`, `threat_intel_cache`, and `audit_trail`.
* Includes parameterized SQL queries to prevent SQL injection and a timestamped database backup utility.

### 4. 🎯 Threat Intelligence & Firewall Enforcer
* Integrates with **AbuseIPDB** and **VirusTotal** APIs (configured via `.env`).
* **Offline Heuristic Risk Calculator**: Automatically scores IP risk when API keys are not provided.
* **One-Click iptables Firewall Enforcer**: Instantly blocks malicious IPs directly from the UI.

### 5. 🔍 SOC Alert Management Center
* Allows analysts to triage alerts by status: `NEW` ➔ `INVESTIGATING` ➔ `RESOLVED` / `FALSE_POSITIVE`.
* Appends analyst investigation notes and history timestamps to each security incident.

### 6. 🎓 Educational Mode & MITRE ATT&CK Learning Lab
* Interactive learning module mapping each threat alert to MITRE ATT&CK techniques, explaining underlying cybersecurity concepts, and providing exact Linux forensic CLI commands (`journalctl -u ssh`, `lastb`, `sudo -l`, `ss -tulpn`).

### 7. 📄 Executive Reporting & CSV Export
* Generates printable executive HTML incident audit reports and exports raw alerts to CSV.

### 8. 🧠 Local AI SOC Assistant
* Uses the free, local Ollama runtime and an open-source model for analyst-only alert, incident, report, and threat-hunting assistance.
* AI responses are advisory: they cannot block IPs, close incidents, modify detection rules, or execute SOAR actions.
* If Ollama is unavailable, SentinelX remains fully usable and shows the assistant as offline.

---

## 🚀 Quick Start Instructions

### Local AI Setup (Optional)
Install Ollama from [ollama.com](https://ollama.com), start the local runtime, and download an open-source model:
```bash
ollama serve
ollama pull llama3.2:3b
```
Then start SentinelX normally. The default local endpoint is `http://127.0.0.1:11434` and the default model is `llama3.2:3b`. You can override them without API keys or subscriptions:
```bash
export SENTINELX_OLLAMA_URL=http://127.0.0.1:11434
export SENTINELX_OLLAMA_MODEL=llama3.2:3b
```
Open **Local AI Assistant** in SentinelX to check availability. The alert, incident, and reports pages also expose analyst-only AI assistance buttons.

### 1. Launch SentinelX
```bash
cd ~/Projects/sentinelx
./start_sentinelx.sh
```
Or directly via Python:
```bash
python3 sentinelx_app/app.py
```

### 2. Access Web Platform
Open your browser and navigate to:
👉 **`http://127.0.0.1:5000`**

### 3. Default Login Credentials
* **Username:** `admin`
* **Password:** `sentinelx123`

---

## 🧪 Testing & Attack Simulation

SentinelX includes a safe test generator that injects simulated attack logs into `data/test_auth.log` so you can verify ingestion and alert creation instantly without attacking external targets!

Run the simulation script in a separate terminal window:
```bash
python3 tests/generate_test_attacks.py
```
You will immediately see real-time alerts appear in the SentinelX Dashboard and Alert Management Center!

To run unit tests:
```bash
python3 tests/test_detection_rules.py
```

---

## 📂 Project Layout

```
sentinelx/
├── .env.example               # Environment variables template
├── requirements.txt           # Python dependencies
├── start_sentinelx.sh         # Executable launch script
├── README.md                  # Documentation
├── data/                      # SQLite database & test logs directory
├── sentinelx_app/
│   ├── app.py                 # Flask web server & API routes
│   ├── config.py              # Application configuration manager
│   ├── models.py              # SQLite schema, queries & backup engine
│   ├── collector/
│   │   └── log_watcher.py     # Real-time log reader & normalizer
│   ├── detection/
│   │   └── engine.py          # Stateful threat detection engine
│   ├── threat_intel/
│   │   └── reputation.py      # AbuseIPDB, VirusTotal & heuristic calculator
│   ├── network/
│   │   └── scanner.py         # LAN discovery & socket inspector
│   ├── reports/
│   │   └── report_generator.py # HTML & CSV report generator
│   ├── ai/
│   │   ├── ai_engine.py        # Local Ollama advisory client
│   │   ├── prompts.py          # SOC analysis prompts and guardrails
│   │   └── config.py           # Local runtime configuration
│   ├── static/
│   │   └── css/sentinelx.css  # Dark cyber SOC design system
│   └── templates/             # HTML templates (dashboard, alerts, logs, intel, lab)
└── tests/
    ├── generate_test_attacks.py # Safe attack simulator
    └── test_detection_rules.py  # Unit test suite
```

---

*Built for Kali Linux Cybersecurity Analysts & Incident Responders.*
