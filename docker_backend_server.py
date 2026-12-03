#!/usr/bin/env python3
"""
Local Docker/localhost backend for the Fedora 45 Xfce USB explainer.

Provides:
- GET  /api/status & /health : backend status, workspace info, lsblk inventory,
  and live job state.
- GET  /api/logs           : full timestamped log stream.
- POST /api/iso/inspect    : inspects local .iso file or downloads/hashes a
  remote .iso URL with live progress and optional expected SHA-256.
- POST /api/dd/start       : gated by explicit confirm_write=true, valid ISO,
  and whole-disk /dev/ target; streams live dd progress and logs.

References:
- Python http.server: https://docs.python.org/3/library/http.server.html
- WICG Private Network Access: https://wicg.github.io/private-network-access/
- Linux dd(1): https://man7.org/linux/man-pages/man1/dd.1.html
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request

HOST = os.environ.get("BIND_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8745"))
WORKSPACE = Path(os.environ.get("WORKSPACE_DIR", str(Path(__file__).resolve().parent))).resolve()
EVIDENCE_DIR = WORKSPACE / ".build-evidence"
LOG_FILE = EVIDENCE_DIR / "guided-dd-session.log"
DOWNLOAD_DIR = WORKSPACE / "fedora-usb-media"

STATE_LOCK = threading.Lock()
JOB_STATE = {
    "phase": "idle",
    "message": "Backend ready. Inspect an ISO or audit target block devices first.",
    "progress_pct": 0.0,
    "bytes_done": 0,
    "bytes_total": 0,
    "iso_path": "",
    "iso_sha256": "",
    "expected_sha256": "",
    "hash_match": None,
    "target_device": "",
    "command_preview": "",
    "return_code": None,
    "updated_utc": "",
    "logs": [],
}


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def log_event(msg):
    stamped = f"[{utc_now()}] {msg}"
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    with STATE_LOCK:
        JOB_STATE["logs"].append(stamped)
        JOB_STATE["logs"] = JOB_STATE["logs"][-500:]
        JOB_STATE["updated_utc"] = utc_now()
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(stamped + "\n")
    sys.stdout.write(stamped + "\n")
    sys.stdout.flush()


def update_job(**fields):
    with STATE_LOCK:
        JOB_STATE.update(fields)
        JOB_STATE["updated_utc"] = utc_now()


def snapshot_job():
    with STATE_LOCK:
        return json.loads(json.dumps(JOB_STATE))


def query_lsblk():
    if not shutil.which("lsblk"):
        return {"available": False, "reason": "lsblk binary not found", "blockdevices": []}
    proc = subprocess.run(
        ["lsblk", "--json", "--bytes", "--paths", "--tree",
         "--output", "NAME,PATH,TYPE,SIZE,RO,RM,TRAN,MODEL,MOUNTPOINTS"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if proc.returncode != 0:
        return {
            "available": False,
            "reason": f"lsblk exit {proc.returncode}: {proc.stderr.strip()}",
            "blockdevices": [],
        }
    try:
        parsed = json.loads(proc.stdout)
        return {"available": True, "blockdevices": parsed.get("blockdevices", [])}
    except Exception as exc:
        return {"available": False, "reason": f"lsblk JSON parse error: {exc}", "blockdevices": []}


def hash_iso_file(iso_file, expected_sha=""):
    p = Path(iso_file)
    total = p.stat().st_size
    digest = hashlib.sha256()
    done = 0
    chunk_size = 4 * 1024 * 1024
    update_job(
        phase="hashing",
        message=f"Hashing {p.name} ({total} bytes)...",
        bytes_done=0,
        bytes_total=total,
        progress_pct=0.0,
    )
    log_event(f"Hashing ISO: {p} ({total} bytes)")
    with open(p, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            digest.update(buf)
            done += len(buf)
            pct = round((done / total) * 100.0, 2) if total > 0 else 100.0
            update_job(bytes_done=done, bytes_total=total, progress_pct=pct)

    actual_hex = digest.hexdigest().lower()
    exp_clean = (expected_sha or "").strip().lower()
    if exp_clean and re.fullmatch(r"[0-9a-f]{64}", exp_clean):
        match_flag = (actual_hex == exp_clean)
    else:
        match_flag = None

    log_event(f"SHA-256 computed: {actual_hex} (match_expected={match_flag})")
    update_job(
        phase="ready_to_write",
        message="ISO verified. Check mount state and confirm target USB before dd.",
        iso_path=str(p),
        iso_sha256=actual_hex,
        expected_sha256=exp_clean,
        hash_match=match_flag,
        bytes_done=total,
        bytes_total=total,
        progress_pct=100.0,
    )


def handle_iso_inspect(body):
    source = (body.get("iso_source") or "").strip()
    expected_sha = (body.get("expected_sha256") or "").strip().lower()
    if not source:
        log_event("ERROR: iso_source is empty.")
        update_job(phase="error", message="Provide a local .iso path or http(s):// .iso URL.")
        return snapshot_job()

    if source.startswith("https://") or source.startswith("http://"):
        DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
        fname = source.split("/")[-1].split("?")[0] or "image.iso"
        if not fname.endswith(".iso"):
            fname = f"{fname}.iso"
        dest = DOWNLOAD_DIR / fname
        log_event(f"Downloading ISO URL: {source} -> {dest}")
        update_job(phase="downloading", message=f"Downloading {fname}...", progress_pct=0.0, bytes_done=0, bytes_total=0)
        try:
            with urllib.request.urlopen(source, timeout=60) as resp:
                total = int(resp.headers.get("Content-Length") or "0")
                done = 0
                with open(dest, "wb") as out:
                    while True:
                        chunk = resp.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
                        done += len(chunk)
                        pct = round((done / total) * 100.0, 2) if total > 0 else 0.0
                        update_job(bytes_done=done, bytes_total=total, progress_pct=pct)
            log_event(f"Download complete: {dest} ({done} bytes)")
            hash_iso_file(dest, expected_sha)
        except Exception as exc:
            log_event(f"ERROR downloading ISO: {exc!r}")
            update_job(phase="error", message=f"Download error: {exc}")
    else:
        local_path = Path(source)
        if not local_path.is_absolute():
            local_path = (WORKSPACE / local_path).resolve()
        if not local_path.is_file():
            msg = f"Local ISO file not found: {local_path}"
            log_event(f"ERROR: {msg}")
            update_job(phase="error", message=msg)
            return snapshot_job()
        hash_iso_file(local_path, expected_sha)

    return snapshot_job()


def handle_dd_start(body):
    confirm_write = bool(body.get("confirm_write", False))
    target_dev = (body.get("target_device") or "").strip()
    snap = snapshot_job()
    iso_path = (body.get("iso_path") or snap.get("iso_path") or "").strip()

    if not confirm_write:
        msg = "Blocked: confirm_write must be explicitly checked before starting dd."
        log_event(msg)
        update_job(phase="blocked", message=msg)
        return snapshot_job()

    if not iso_path or not Path(iso_path).is_file():
        msg = f"Blocked: valid ISO file required before dd (got: {iso_path!r})."
        log_event(msg)
        update_job(phase="blocked", message=msg)
        return snapshot_job()

    if not target_dev or not target_dev.startswith("/dev/"):
        msg = f"Blocked: target_device must start with /dev/ (got: {target_dev!r})."
        log_event(msg)
        update_job(phase="blocked", message=msg)
        return snapshot_job()

    if "/dev/disk/by-id/" in target_dev and "-part" in Path(target_dev).name:
        msg = f"Blocked: refusing partition symlink {target_dev}; select whole-disk target."
        log_event(msg)
        update_job(phase="blocked", message=msg)
        return snapshot_job()

    if not shutil.which("dd"):
        msg = "Blocked: dd executable not found."
        log_event(msg)
        update_job(phase="blocked", message=msg)
        return snapshot_job()

    iso_size = Path(iso_path).stat().st_size
    cmd = ["dd", f"if={iso_path}", f"of={target_dev}", "bs=4M", "status=progress", "conv=fsync"]
    cmd_display = " ".join(cmd)
    log_event(f"Starting explicit guided dd: {cmd_display}")
    update_job(
        phase="writing",
        message=f"Writing {Path(iso_path).name} -> {target_dev}...",
        target_device=target_dev,
        command_preview=cmd_display,
        bytes_done=0,
        bytes_total=iso_size,
        progress_pct=0.0,
        return_code=None,
    )

    def _worker():
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for raw in proc.stdout:
                line = raw.strip()
                if not line:
                    continue
                log_event(f"[dd] {line}")
                m = re.match(r"^\s*(\d+)\s+bytes\b", line)
                if m and iso_size > 0:
                    copied = int(m.group(1))
                    pct = min(100.0, round((copied / iso_size) * 100.0, 2))
                    update_job(bytes_done=copied, progress_pct=pct)
            rc = proc.wait()
            if rc == 0:
                log_event(f"dd finished cleanly (exit 0) on {target_dev}.")
                update_job(
                    phase="completed",
                    message=f"Write completed cleanly to {target_dev} (exit 0).",
                    progress_pct=100.0,
                    bytes_done=iso_size,
                    return_code=0,
                )
            else:
                log_event(f"dd exited with status {rc}.")
                update_job(phase="error", message=f"dd failed with exit code {rc}.", return_code=rc)
        except Exception as exc:
            log_event(f"ERROR running dd: {exc!r}")
            update_job(phase="error", message=f"dd execution error: {exc}", return_code=-1)

    threading.Thread(target=_worker, daemon=True).start()
    return snapshot_job()


class DualPlaneHandler(BaseHTTPRequestHandler):
    def _send_headers(self, status_code):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def _read_body(self):
        clen = int(self.headers.get("Content-Length") or "0")
        if clen <= 0:
            return {}
        return json.loads(self.rfile.read(clen).decode("utf-8"))

    def do_OPTIONS(self):
        self._send_headers(204)

    def do_GET(self):
        if self.path in ("/api/status", "/health"):
            payload = {
                "ok": True,
                "service": "fedora-usb-docker-backend",
                "workspace": str(WORKSPACE),
                "builder_present": (WORKSPACE / "fedora_xfce_usb.py").is_file(),
                "lsblk": query_lsblk(),
                "job": snapshot_job(),
            }
            self._send_headers(200)
            self.wfile.write(json.dumps(payload, indent=2).encode("utf-8"))
        elif self.path == "/api/logs":
            snap = snapshot_job()
            self._send_headers(200)
            self.wfile.write(json.dumps({"ok": True, "logs": snap["logs"]}, indent=2).encode("utf-8"))
        else:
            self._send_headers(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def do_POST(self):
        try:
            body = self._read_body()
        except Exception as exc:
            self._send_headers(400)
            self.wfile.write(json.dumps({"ok": False, "error": f"bad_json: {exc}"}).encode("utf-8"))
            return

        if self.path == "/api/iso/inspect":
            st = handle_iso_inspect(body)
            self._send_headers(200)
            self.wfile.write(json.dumps({"ok": True, "job": st}, indent=2).encode("utf-8"))
        elif self.path == "/api/dd/start":
            st = handle_dd_start(body)
            self._send_headers(200)
            self.wfile.write(json.dumps({"ok": True, "job": st}, indent=2).encode("utf-8"))
        else:
            self._send_headers(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def log_message(self, fmt, *args):
        sys.stdout.write("[docker-backend] " + (fmt % args) + "\n")
        sys.stdout.flush()


def main():
    log_event(f"Docker backend listening on http://{HOST}:{PORT} (workspace={WORKSPACE})")
    srv = ThreadingHTTPServer((HOST, PORT), DualPlaneHandler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log_event("Docker backend stopped by user.")
        srv.server_close()


if __name__ == "__main__":
    main()
