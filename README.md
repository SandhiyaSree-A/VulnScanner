# VulnScanner — Python Vulnerability Scanner

A lightweight, educational vulnerability assessment tool built with Python and Flask.
Designed for cybersecurity portfolios and internship submissions.

---

## ⚠ Legal Disclaimer

**Only scan systems you own or have explicit written authorisation to test.**
Unauthorised scanning is illegal under the Computer Fraud and Abuse Act (CFAA) and
equivalent legislation worldwide. The operator assumes sole responsibility for ensuring
proper authorisation before use.

---

## Features

| Module | What it does |
|---|---|
| `scanner.py` | Multi-threaded port scanner (ThreadPoolExecutor) |
| `banner_grabber.py` | Raw TCP banner grabbing for FTP/SSH/HTTP/SMTP/etc |
| `vulnerability_checker.py` | 20+ rule-based CVE detections; weak-config analysis |
| `database.py` | SQLite persistence (scans + normalised vulnerabilities) |
| `report_generator.py` | Self-contained downloadable HTML reports |
| `app.py` | Flask web app with sync + async (JSON) scan endpoints |

### Scanned Ports

| Port | Service |
|------|---------|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 25 | SMTP |
| 80 | HTTP |
| 110 | POP3 |
| 143 | IMAP |
| 443 | HTTPS |
| 445 | SMB |
| 3389 | RDP |

### Vulnerability Detection Rules

- OpenSSH 2.x–7.3 (multiple CVEs)
- Apache 1.x, 2.2.x, early 2.4.x
- nginx < 1.10
- vsFTPd 2.3.4 (CVE-2011-2523 backdoor)
- vsFTPd < 2.3, ProFTPD 1.2/1.3
- Microsoft IIS 4–8
- OpenSSL < 1.1.1
- Samba 3.x / 4.0–4.4
- Exim < 4.9
- Telnet enabled
- FTP exposed / Missing HTTPS / SMB exposed / RDP exposed

### Risk Scoring

| Score | Level |
|-------|-------|
| 0–19 | Low |
| 20–44 | Medium |
| 45–69 | High |
| 70–100 | Critical |

Weights: Critical +30 · High +15 · Medium +8 · Low +3
Exposure bonus: ≥6 open ports +10pts, ≥4 open ports +5pts

---

## Database Schema

```sql
CREATE TABLE scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT    NOT NULL,
    ip            TEXT,
    scan_date     TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    open_ports    TEXT,          -- JSON list of port-dicts
    services      TEXT,          -- JSON dict  port→service name
    banners       TEXT,          -- JSON dict  port→banner string
    weak_configs  TEXT,          -- JSON list of description strings
    risk_score    INTEGER DEFAULT 0,
    risk_level    TEXT    DEFAULT 'Low',
    recommendations TEXT,        -- JSON list of strings
    vuln_count    INTEGER DEFAULT 0,
    scan_duration REAL    DEFAULT 0
);

CREATE TABLE vulnerabilities (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    port          INTEGER,
    service       TEXT,
    banner        TEXT,
    vuln_type     TEXT,   -- 'outdated' | 'known_vuln' | 'weak_config'
    severity      TEXT,   -- Critical / High / Medium / Low
    description   TEXT,
    cve           TEXT,
    recommendation TEXT
);
```

---

## Folder Structure

```
VulnScanner/
├── app.py                   # Flask routes & entry-point
├── scanner.py               # Multi-threaded port scanner + risk engine
├── banner_grabber.py        # TCP banner grabbing per protocol
├── vulnerability_checker.py # Rule-based vuln detection
├── database.py              # SQLite persistence layer
├── report_generator.py      # HTML report generation
├── requirements.txt
├── README.md
├── vulnscanner.db           # Created automatically on first run
├── static/
│   ├── css/
│   │   └── style.css        # Terminal-noir dark theme
│   └── js/
│       └── scanner.js       # Async scan UI controller
└── templates/
    ├── base.html
    ├── index.html           # Dashboard + scanner
    ├── result.html          # Scan results
    └── history.html         # Scan history
```

---

## Installation

### Prerequisites
- Python 3.11+
- pip

### Steps

```bash
# 1. Clone / extract the project
cd VulnScanner

# 2. (Recommended) create a virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python app.py
```

Open your browser at **http://localhost:5000**

---

## Usage

1. Navigate to **http://localhost:5000**
2. Enter a target domain name or IP address
3. Click **SCAN TARGET** (or press Enter)
4. View the real-time progress, then the results dashboard
5. Download an HTML report from the result page
6. Browse all previous scans in **History**

---

## API Endpoints

| Method | URL | Description |
|--------|-----|-------------|
| GET | `/` | Dashboard |
| POST | `/scan` | Form-based scan (redirects to result) |
| POST | `/api/scan` | JSON scan API (returns redirect URL + summary) |
| GET | `/result/<id>` | Scan result page |
| GET | `/history` | Full scan history |
| GET | `/report/<id>/download` | Download HTML report |
| GET | `/report/<id>` | View HTML report in browser |

### POST /api/scan

**Request:**
```json
{ "target": "scanme.nmap.org" }
```

**Response:**
```json
{
  "scan_id": 3,
  "redirect": "/result/3",
  "risk_score": 45,
  "risk_level": "High",
  "vuln_count": 4,
  "open_port_count": 3
}
```

---

## Customisation

- **Add ports:** Edit `TARGET_PORTS` in `scanner.py`
- **Add vuln rules:** Append entries to `VULN_RULES` in `vulnerability_checker.py`
- **Change timeouts:** Edit `CONNECT_TIMEOUT` / `TIMEOUT` constants
- **Risk weights:** Modify `_WEIGHT` in `scanner.py`

---

## Technologies Used

- **Python 3.11+** — core language
- **Flask 3.0** — web framework
- **SQLite / sqlite3** — embedded database
- **socket** — raw TCP port scanning & banner grabbing
- **ssl** — HTTPS banner grabbing
- **concurrent.futures.ThreadPoolExecutor** — multi-threaded scanning
- **re** — regex banner matching
- **Orbitron + Share Tech Mono** (Google Fonts) — terminal-noir UI fonts
