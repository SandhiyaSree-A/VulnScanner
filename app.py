"""
app.py — Flask web application for VulnScanner.
"""

import re
import socket
from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, Response, abort,
)
import database
import scanner
import report_generator

# ── app ───────────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = "vulnscanner-dev-change-in-production"

database.init_db()


# ── input validation ──────────────────────────────────────────────────────────

_HOSTNAME = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
_IP = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_LOCAL = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|::1)$", re.I)


def _clean(raw: str) -> tuple[str, str | None]:
    """Return (cleaned_target, error_or_None)."""
    t = (raw.strip()
         .replace("https://", "")
         .replace("http://", "")
         .split("/")[0]
         .split(":")[0])
    if not t:
        return "", "Target cannot be empty."
    if len(t) > 253:
        return "", "Target too long."
    if _LOCAL.match(t):
        return t, None
    if _IP.match(t):
        octets = t.split(".")
        if all(0 <= int(o) <= 255 for o in octets):
            return t, None
        return "", "Invalid IP address."
    if _HOSTNAME.match(t):
        return t, None
    return "", "Enter a valid domain name or IP address."


# ── routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    stats  = database.get_stats()
    recent = database.get_all_scans()[:6]
    return render_template("index.html", stats=stats, recent=recent)


@app.route("/scan", methods=["POST"])
def run_scan():
    raw = request.form.get("target", "")
    target, err = _clean(raw)

    if err:
        stats  = database.get_stats()
        recent = database.get_all_scans()[:6]
        return render_template("index.html", stats=stats, recent=recent, error=err), 400

    try:
        result = scanner.scan(target)
    except ValueError as exc:
        stats  = database.get_stats()
        recent = database.get_all_scans()[:6]
        return render_template("index.html", stats=stats, recent=recent, error=str(exc)), 400
    except Exception as exc:
        stats  = database.get_stats()
        recent = database.get_all_scans()[:6]
        return render_template("index.html", stats=stats, recent=recent,
                               error=f"Scan error: {exc}"), 500

    scan_id = database.save_scan(
        target          = result["target"],
        ip              = result["ip"],
        open_ports      = result["open_ports"],
        services        = result["services"],
        banners         = result["banners"],
        weak_configs    = result["weak_configs"],
        risk_score      = result["risk_score"],
        risk_level      = result["risk_level"],
        recommendations = result["recommendations"],
        vulnerabilities = result["vulnerabilities"],
        scan_duration   = result["scan_duration"],
    )
    return redirect(url_for("result", scan_id=scan_id))


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Async JSON scan API — called by the front-end progress UI."""
    data   = request.get_json(silent=True) or {}
    raw    = data.get("target", "")
    target, err = _clean(raw)

    if err:
        return jsonify({"error": err}), 400

    try:
        result = scanner.scan(target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Scan failed: {exc}"}), 500

    scan_id = database.save_scan(
        target          = result["target"],
        ip              = result["ip"],
        open_ports      = result["open_ports"],
        services        = result["services"],
        banners         = result["banners"],
        weak_configs    = result["weak_configs"],
        risk_score      = result["risk_score"],
        risk_level      = result["risk_level"],
        recommendations = result["recommendations"],
        vulnerabilities = result["vulnerabilities"],
        scan_duration   = result["scan_duration"],
    )

    return jsonify({
        "scan_id":  scan_id,
        "redirect": url_for("result", scan_id=scan_id),
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "vuln_count": len(result["vulnerabilities"]),
        "open_port_count": len(result["open_ports"]),
    })


@app.route("/result/<int:scan_id>")
def result(scan_id: int):
    scan  = database.get_scan(scan_id)
    if not scan:
        abort(404)
    vulns = database.get_vulns(scan_id)
    return render_template("result.html", scan=scan, vulns=vulns)


@app.route("/history")
def history():
    scans = database.get_all_scans()
    stats = database.get_stats()
    return render_template("history.html", scans=scans, stats=stats)


@app.route("/report/<int:scan_id>/download")
def download_report(scan_id: int):
    scan = database.get_scan(scan_id)
    if not scan:
        abort(404)
    vulns = database.get_vulns(scan_id)
    html  = report_generator.generate_report_html(scan, vulns)
    return Response(
        html,
        mimetype="text/html",
        headers={"Content-Disposition":
                 f"attachment; filename=vulnscan-{scan_id}.html"},
    )


@app.route("/report/<int:scan_id>")
def view_report(scan_id: int):
    scan = database.get_scan(scan_id)
    if not scan:
        abort(404)
    vulns = database.get_vulns(scan_id)
    html  = report_generator.generate_report_html(scan, vulns)
    return Response(html, mimetype="text/html")


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
