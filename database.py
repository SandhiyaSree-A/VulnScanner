"""
database.py — SQLite persistence layer for VulnScanner.

Schema
------
  scans           : one row per scan job
  vulnerabilities : zero-or-more findings per scan (normalised)
"""

import sqlite3
import json
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "vulnscanner.db")


# ── connection ────────────────────────────────────────────────────────────────

def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    return c


# ── schema ────────────────────────────────────────────────────────────────────

def init_db() -> None:
    with _conn() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            target        TEXT    NOT NULL,
            ip            TEXT,
            scan_date     TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
            open_ports    TEXT,          -- JSON list of port-dicts
            services      TEXT,          -- JSON dict  port→service
            banners       TEXT,          -- JSON dict  port→banner
            weak_configs  TEXT,          -- JSON list of strings
            risk_score    INTEGER DEFAULT 0,
            risk_level    TEXT    DEFAULT 'Low',
            recommendations TEXT,        -- JSON list of strings
            vuln_count    INTEGER DEFAULT 0,
            scan_duration REAL    DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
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
        """)


# ── write ─────────────────────────────────────────────────────────────────────

def save_scan(
    target: str,
    ip: str,
    open_ports: list,
    services: dict,
    banners: dict,
    weak_configs: list,
    risk_score: int,
    risk_level: str,
    recommendations: list,
    vulnerabilities: list,
    scan_duration: float,
) -> int:
    with _conn() as con:
        cur = con.execute(
            """INSERT INTO scans
               (target, ip, open_ports, services, banners, weak_configs,
                risk_score, risk_level, recommendations, vuln_count, scan_duration)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                target,
                ip,
                json.dumps(open_ports),
                json.dumps({str(k): v for k, v in services.items()}),
                json.dumps({str(k): v for k, v in banners.items()}),
                json.dumps(weak_configs),
                risk_score,
                risk_level,
                json.dumps(recommendations),
                len(vulnerabilities),
                round(scan_duration, 2),
            ),
        )
        scan_id = cur.lastrowid
        for v in vulnerabilities:
            con.execute(
                """INSERT INTO vulnerabilities
                   (scan_id, port, service, banner, vuln_type,
                    severity, description, cve, recommendation)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    scan_id,
                    v.get("port"),
                    v.get("service"),
                    v.get("banner", "")[:200],
                    v.get("vuln_type"),
                    v.get("severity"),
                    v.get("description"),
                    v.get("cve", ""),
                    v.get("recommendation"),
                ),
            )
    return scan_id


# ── read ──────────────────────────────────────────────────────────────────────

def _parse(row: sqlite3.Row) -> dict:
    d = dict(row)
    for field in ("open_ports", "weak_configs", "recommendations"):
        try:
            d[field] = json.loads(d[field]) if d[field] else []
        except Exception:
            d[field] = []
    for field in ("services", "banners"):
        try:
            d[field] = json.loads(d[field]) if d[field] else {}
        except Exception:
            d[field] = {}
    return d


def get_all_scans() -> list[dict]:
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM scans ORDER BY scan_date DESC"
        ).fetchall()
    return [_parse(r) for r in rows]


def get_scan(scan_id: int) -> dict | None:
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    return _parse(row) if row else None


def get_vulns(scan_id: int) -> list[dict]:
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM vulnerabilities WHERE scan_id = ? ORDER BY id",
            (scan_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_stats() -> dict:
    with _conn() as con:
        total_scans = con.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        total_vulns = con.execute("SELECT SUM(vuln_count) FROM scans").fetchone()[0] or 0
        critical    = con.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE severity='Critical'"
        ).fetchone()[0]
        high        = con.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE severity='High'"
        ).fetchone()[0]
        last_scan   = con.execute(
            "SELECT scan_date FROM scans ORDER BY scan_date DESC LIMIT 1"
        ).fetchone()
    return dict(
        total_scans=total_scans,
        total_vulns=int(total_vulns),
        critical=critical,
        high=high,
        last_scan=last_scan[0] if last_scan else "—",
    )
