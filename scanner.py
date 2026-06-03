"""
scanner.py — multi-threaded port scanner, banner grabber, and risk engine.
"""

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from banner_grabber import grab_banner
from vulnerability_checker import check_banner, check_weak_configs, _svc

# ── default scan targets ──────────────────────────────────────────────────────

TARGET_PORTS: list[int] = [21, 22, 23, 25, 80, 110, 143, 443, 445, 3389]

CONNECT_TIMEOUT = 2    # seconds per port
SCAN_WORKERS    = 20   # simultaneous port probes
BANNER_WORKERS  = 10   # simultaneous banner grabs

# ── risk weights ──────────────────────────────────────────────────────────────

_WEIGHT = {"Critical": 30, "High": 15, "Medium": 8, "Low": 3}


# ── helpers ───────────────────────────────────────────────────────────────────

def resolve_host(target: str) -> tuple[str, str]:
    """
    Return (ip_address, hostname).
    Strips protocol prefixes and path components.
    Raises ValueError if resolution fails.
    """
    host = (
        target.strip()
        .lower()
        .replace("https://", "")
        .replace("http://", "")
        .split("/")[0]
        .split(":")[0]
    )
    try:
        ip = socket.gethostbyname(host)
        return ip, host
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve '{host}': {exc}") from exc


def _probe_port(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT):
            return True
    except (OSError, ConnectionRefusedError, socket.timeout):
        return False


def _risk(vulns: list[dict], open_ports: list[int]) -> tuple[int, str]:
    score = sum(_WEIGHT.get(v.get("severity", "Low"), 3) for v in vulns)
    # exposure bonus for many open ports
    score += {True: 10, False: 0}[len(open_ports) >= 6] or (5 if len(open_ports) >= 4 else 0)
    score = min(score, 100)
    level = ("Critical" if score >= 70 else
             "High"     if score >= 45 else
             "Medium"   if score >= 20 else "Low")
    return score, level


# ── public API ────────────────────────────────────────────────────────────────

def scan(target: str, ports: list[int] | None = None) -> dict:
    """
    Full scan pipeline.

    Returns a dict with keys:
        target, ip, hostname, open_ports (list of dicts),
        services (dict port→name), banners (dict port→string),
        weak_configs (list of strings), vulnerabilities (list of dicts),
        risk_score, risk_level, recommendations (list), scan_duration
    """
    if ports is None:
        ports = TARGET_PORTS

    t0 = time.time()

    # 1 — resolve host
    ip, hostname = resolve_host(target)

    # 2 — threaded port scan
    open_ports: list[int] = []
    with ThreadPoolExecutor(max_workers=SCAN_WORKERS) as pool:
        futures = {pool.submit(_probe_port, ip, p): p for p in ports}
        for f in as_completed(futures):
            p = futures[f]
            try:
                if f.result():
                    open_ports.append(p)
            except Exception:
                pass
    open_ports.sort()

    # 3 — threaded banner grab
    banners: dict[int, str] = {}
    with ThreadPoolExecutor(max_workers=BANNER_WORKERS) as pool:
        futures = {pool.submit(grab_banner, ip, p): p for p in open_ports}
        for f in as_completed(futures):
            p = futures[f]
            try:
                banners[p] = f.result() or ""
            except Exception:
                banners[p] = ""

    # 4 — build services map
    services: dict[int, str] = {p: _svc(p) for p in open_ports}

    # 5 — vulnerability analysis
    all_vulns: list[dict] = []

    for p in open_ports:
        banner = banners.get(p, "")
        if banner:
            all_vulns.extend(check_banner(p, banner))

    cfg_vulns, weak_cfg_strings = check_weak_configs(open_ports)
    all_vulns.extend(cfg_vulns)

    # deduplicate by (port, first-60-chars-of-description)
    seen: set[tuple] = set()
    unique_vulns: list[dict] = []
    for v in all_vulns:
        key = (v.get("port"), v.get("description", "")[:60])
        if key not in seen:
            seen.add(key)
            unique_vulns.append(v)

    # 6 — risk score
    risk_score, risk_level = _risk(unique_vulns, open_ports)

    # 7 — deduplicated recommendations
    recommendations: list[str] = list(
        dict.fromkeys(
            v["recommendation"] for v in unique_vulns if v.get("recommendation")
        )
    )

    return {
        "target":   target.strip(),
        "ip":       ip,
        "hostname": hostname,
        "open_ports": [
            {"port": p, "service": services[p], "banner": banners.get(p, "")}
            for p in open_ports
        ],
        "services":        services,
        "banners":         banners,
        "weak_configs":    weak_cfg_strings,
        "vulnerabilities": unique_vulns,
        "risk_score":      risk_score,
        "risk_level":      risk_level,
        "recommendations": recommendations,
        "scan_duration":   round(time.time() - t0, 2),
    }
