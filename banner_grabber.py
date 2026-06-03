"""
banner_grabber.py — pull identifying banners from open TCP services.
"""

import socket
import ssl
import re

TIMEOUT = 3  # seconds per attempt


# ── protocol-specific grabbers ────────────────────────────────────────────────

def _grab_http(host: str, port: int, tls: bool = False) -> str:
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw_sock = socket.create_connection((host, port), timeout=TIMEOUT)
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = socket.create_connection((host, port), timeout=TIMEOUT)

        with sock:
            sock.sendall(
                f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
            )
            data = b""
            while True:
                chunk = sock.recv(2048)
                if not chunk:
                    break
                data += chunk
                if len(data) > 8192:
                    break

        text = data.decode("utf-8", errors="replace")
        # prefer the Server: header
        m = re.search(r"(?im)^Server:\s*(.+)$", text)
        if m:
            return m.group(1).strip()
        # fallback: first status line
        return text.split("\r\n")[0][:120]
    except Exception:
        return ""


def _grab_raw(host: str, port: int, probe: bytes = b"") -> str:
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            if probe:
                sock.sendall(probe)
            sock.settimeout(TIMEOUT)
            data = b""
            try:
                while True:
                    chunk = sock.recv(512)
                    if not chunk:
                        break
                    data += chunk
                    if len(data) > 2048:
                        break
            except (socket.timeout, ConnectionResetError):
                pass
        return data.decode("utf-8", errors="replace").strip()[:300]
    except Exception:
        return ""


# ── port → grabber dispatch ───────────────────────────────────────────────────

_GRABBERS = {
    21:   lambda h, p: _grab_raw(h, p),                       # FTP server-first
    22:   lambda h, p: _grab_raw(h, p),                       # SSH server-first
    23:   lambda h, p: _grab_raw(h, p, b"\xff\xfd\x18"),      # Telnet
    25:   lambda h, p: _grab_raw(h, p),                       # SMTP server-first
    80:   lambda h, p: _grab_http(h, p, tls=False),
    110:  lambda h, p: _grab_raw(h, p),                       # POP3
    143:  lambda h, p: _grab_raw(h, p),                       # IMAP
    443:  lambda h, p: _grab_http(h, p, tls=True),
    445:  lambda h, p: _grab_raw(h, p, b"\x00" * 4),          # SMB best-effort
    3389: lambda h, p: "",                                      # RDP – no plain banner
}


# ── public API ────────────────────────────────────────────────────────────────

def grab_banner(host: str, port: int) -> str:
    """Return a sanitised banner string for *port* on *host* (empty on failure)."""
    grabber = _GRABBERS.get(port, lambda h, p: _grab_raw(h, p))
    try:
        raw = grabber(host, port)
    except Exception:
        raw = ""
    # strip control chars (keep newline / tab for readability)
    sanitised = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw)
    return sanitised.strip()[:250]


def grab_banners(host: str, open_ports: list[int]) -> dict[int, str]:
    """Return {port: banner_string} for every port in *open_ports*."""
    return {p: grab_banner(host, p) for p in open_ports}
