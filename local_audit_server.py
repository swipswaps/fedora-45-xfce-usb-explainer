#!/usr/bin/env python3
"""
Read-only localhost audit server for the Fedora 45 Xfce USB explainer.

Design & Security Guarantees:
- Binds exclusively to 127.0.0.1 (loopback interface) on port 8745.
- Strictly read-only: never invokes sudo, dd, mount, umount, or block open().
- Includes CORS and Private Network Access headers so the static GitHub Pages
  explainer can optionally read local JSON reports when running locally.

References:
- Python http.server: https://docs.python.org/3/library/http.server.html
- WICG Private Network Access: https://wicg.github.io/private-network-access/
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import sys

HOST = "127.0.0.1"
PORT = 8745
REPO_ROOT = Path(__file__).resolve().parent


def gather_audit_payload():
    """Collect recent JSON audit reports from local evidence directories."""
    items = []
    for subdir_name in ("fedora-usb-media", ".build-evidence"):
        subdir = REPO_ROOT / subdir_name
        if not subdir.is_dir():
            continue
        for path in sorted(subdir.rglob("*.json"), reverse=True)[:10]:
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
                items.append({
                    "file": str(path.relative_to(REPO_ROOT)),
                    "report": parsed,
                })
            except Exception as exc:
                items.append({
                    "file": str(path.relative_to(REPO_ROOT)),
                    "parse_error": repr(exc),
                })
    return {
        "ok": True,
        "plane": "local-read-only",
        "repo_root": str(REPO_ROOT),
        "builder_present": (REPO_ROOT / "fedora_xfce_usb.py").is_file(),
        "report_count": len(items),
        "reports": items,
    }


class ReadOnlyAuditHandler(BaseHTTPRequestHandler):
    """Serve read-only JSON status and preflight headers."""

    def _send_json_headers(self, status_code):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def do_OPTIONS(self):
        self._send_json_headers(204)

    def do_GET(self):
        if self.path in ("/api/status", "/health"):
            payload = json.dumps(gather_audit_payload(), indent=2).encode("utf-8")
            self._send_json_headers(200)
            self.wfile.write(payload)
        else:
            self._send_json_headers(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def log_message(self, fmt, *args):
        sys.stdout.write("[local-audit-server] " + (fmt % args) + "\n")
        sys.stdout.flush()


def main():
    srv = ThreadingHTTPServer((HOST, PORT), ReadOnlyAuditHandler)
    print(f"Serving read-only audit data at http://{HOST}:{PORT}/api/status")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping local_audit_server.py")
        srv.server_close()


if __name__ == "__main__":
    main()
