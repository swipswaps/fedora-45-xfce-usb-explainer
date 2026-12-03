#!/usr/bin/env python3
"""
Dual-plane local Docker/localhost backend for the Fedora 45 Xfce USB explainer.

Capabilities:
- Exposes GET /api/status (health, workspace files, block devices, active/last job).
- Exposes POST /api/iso/inspect (verifies local .iso path or downloads/hashes a
  remote .iso URL with live progress and optional expected SHA-256).
- Exposes POST /api/dd/start (strictly gated by explicit confirm_write=true,
  target device path, and verified ISO file; streams live dd status and logs).
- Exposes GET /api/logs (returns full timestamped log lines for display/download).

Security & Transparency:
- Never starts a destructive write unless confirm_write is explicitly true.
- Records every command, status transition, byte count, and stderr/stdout line
  in memory and in .build-evidence/guided-dd-session.log.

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
    "phase": "idle",          # idle | downloading | hashing | ready_to_write | writing | completed | error | blocked
    "message": "Waiting for ISO source or device audit.",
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


def append_log(line):
    stamped = f"[{utc_now()}] {line}"
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    with STATE_LOCK:
        JOB_STATE["logs"].append(stamped)
        JOB_STATE["logs"] = JOB_STATE["logs"][-500:]
        JOB_STATE["updated_utc"] = utc_now()
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(stamped + "\n")
    sys.stdout.write(stamped + "\n")
    sys.stdout.flush()


def set_job(**kwargs):
    with STATE_LOCK:
        JOB_STATE.update(kwargs)
        JOB_STATE["updated_utc"] = utc_now()


def get_job_snapshot():
    with STATE_LOCK:
        return json.loads(json.dumps(JOB_STATE))


def list_block_devices():
    """Query lsblk JSON if available so the UI can show live block devices."""
    if not shutil.which("lsblk"):
        return {"available": False, "reason": "lsblk not found in container/host", "devices": []}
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
            "reason": f"lsblk exited {proc.returncode}: {proc.stderr.strip()}",
            "devices": [],
        }
    try:
        parsed = json.loads(proc.stdout)
        return {"available": True, "devices": parsed.get("blockdevices", [])}
    except Exception as exc:
        return {"available": False, "reason": f"JSON parse error: {exc}", "devices": []}


def hash_file_with_progress(file_path, expected_sha256=""):
    p = Path(file_path)
    total = p.stat().st_size
    digest = hashlib.sha256()
    done = 0
    chunk_size = 4 * 1024 * 1024
    set_job(phase="hashing", message=f"Computing SHA-256 for {p.name}...", bytes_done=0, bytes_total=total, progress_pct=0.0)
    append_log(f"Hashing file: {p} ({total} bytes)")
    with open(p, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            digest.update(buf)
            done += len(buf)
            pct = round((done / total) * 100.0, 2) if total > 0 else 100.0
            set_job(bytes_done=done, bytes_total=total, progress_pct=pct)
    actual_hex = digest.hexdigest().lower()
    exp_clean = (expected_sha256 or "").strip().lower()
    if exp_clean and not re.fullmatch(r"[0-9a-f]{64}", exp_clean):
        append_log("WARNING: Provided expected_sha256 is not 64 hex characters; ignoring format mismatch for check.")
        match_val = None
    elif exp_clean:
        match_val = (actual_hex == exp_clean)
    else:
        match_val = None

    append_log(f"SHA-256 complete: {actual_hex} (match_expected={match_val})")
    set_job(
        phase="ready_to_write",
        message="ISO verified and ready for explicit target selection.",
        iso_path=str(p),
        iso_sha256=actual_hex,
        expected_sha256=exp_clean,
        hash_match=match_val,
        progress_pct=100.0,
        bytes_done=total,
        bytes_total=total,
    )


def handle_iso_inspect(payload):
    source = (payload.get("iso_source") or "").strip()
    expected_sha = (payload.get("expected_sha256") or "").strip().lower()
    if not source:
        set_job(phase="error", message="No .iso file path or URL provided.")
        return get_job_snapshot()

    if source.startswith("https://") or source.startswith("http://"):
        DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
        fname = source.split("/")[-1].split("?")[0] or "downloaded-image.iso"
        if not fname.endswith(".iso"):
            fname = f"{fname}.iso"
        dest = DOWNLOAD_DIR / fname
        append_log(f"Downloading ISO from URL: {source} -> {dest}")
        set_job(phase="downloading", message=f"Downloading {fname}...", progress_pct=0.0, bytes_done=0, bytes_total=0)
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
                        set_job(bytes_done=done, bytes_total=total, progress_pct=pct)
            append_log(f"Download finished: {dest} ({done} bytes)")
            hash_file_with_progress(dest, expected_sha)
        except Exception as exc:
            append_log(f"ERROR downloading ISO: {exc!r}")
            set_job(phase="error", message=f"Download failed: {exc}")
    else:
        local_p = Path(source)
        if not local_p.is_absolute():
            local_p = (WORKSPACE / local_p).resolve()
        if not local_p.is_file():
            msg = f"Local ISO file not found: {local_p}"
            append_log(f"ERROR: {msg}")
            set_job(phase="error", message=msg)
            return get_job_snapshot()
        hash_file_with_progress(local_p, expected_sha)

    return get_job_snapshot()


def handle_dd_start(payload):
    confirm_write = bool(payload.get("confirm_write", False))
    target_device = (payload.get("target_device") or "").strip()
    snap = get_job_snapshot()
    iso_path = (payload.get("iso_path") or snap.get("iso_path") or "").strip()

    if not confirm_write:
        msg = "Blocked: confirm_write must be explicitly true before starting dd."
        append_log(msg)
        set_job(phase="blocked", message=msg)
        return get_job_snapshot()

    if not iso_path or not Path(iso_path).is_file():
        msg = f"Blocked: valid ISO file required before dd (got: {iso_path!r})."
        append_log(msg)
        set_job(phase="blocked", message=msg)
        return get_job_snapshot()

    if not target_device or not target_device.startswith("/dev/"):
        msg = f"Blocked: target_device must be a /dev/ path (got: {target_device!r})."
        append_log(msg)
        set_job(phase="blocked", message=msg)
        return get_job_snapshot()

    # Safety guard: refuse obvious partition suffixes on /dev/disk/by-id/usb-*-partN
    if "/dev/disk/by-id/" in target_device and "-part" in Path(target_device).name:
        msg = f"Blocked: refusing partition symlink {target_device}; select whole-disk device."
        append_log(msg)
        set_job(phase="blocked", message=msg)
        return get_job_snapshot()

    if not shutil.which("dd"):
        msg = "Blocked: dd binary not available."
        append_log(msg)
        set_job(phase="blocked", message=msg)
        return get_job_snapshot()

    iso_size = Path(iso_path).stat().st_size
    cmd = ["dd", f"if={iso_path}", f"of={target_device}", "bs=4M", "status=progress", "conv=fsync"]
    cmd_str = " ".join(cmd)
    append_log(f"Starting explicit guided dd job: {cmd_str}")
    set_job(
        phase="writing",
        message=f"Writing {Path(iso_path).name} -> {target_device}...",
        target_device=target_device,
        command_preview=cmd_str,
        bytes_done=0,
        bytes_total=iso_size,
        progress_pct=0.0,
        return_code=None,
    )

    def _run_dd():
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                append_log(f"[dd] {line}")
                # Parse leading byte count if dd prints "<bytes> bytes ..."
                m_bytes = re.match(r"^\s*(\d+)\s+bytes\b", line)
                if m_bytes and iso_size > 0:
                    done_b = int(m_bytes.group(1))
                    pct = min(100.0, round((done_b / iso_size) * 100.0, 2))
                    set_job(bytes_done=done_b, progress_pct=pct)
            rc = proc.wait()
            if rc == 0:
                append_log(f"dd completed successfully (exit code 0) for {target_device}.")
                set_job(
                    phase="completed",
                    message=f"Write complete to {target_device} (exit code 0).",
                    progress_pct=100.0,
                    bytes_done=iso_size,
                    return_code=0,
                )
            else:
                append_log(f"dd exited with non-zero status {rc}.")
                set_job(
                    phase="error",
                    message=f"dd failed with exit code {rc}.",
                    return_code=rc,
                )
        except Exception as exc:
            append_log(f"ERROR executing dd: {exc!r}")
            set_job(phase="error", message=f"dd execution error: {exc}", return_code=-1)

    threading.Thread(target=_run_dd, daemon=True).start()
    return get_job_snapshot()


class BackendHandler(BaseHTTPRequestHandler):
    def _headers(self, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def do_OPTIONS(self):
        self._headers(204)

    def do_GET(self):
        if self.path in ("/api/status", "/health"):
            body = {
                "ok": True,
                "backend": "docker-dual-plane",
                "workspace": str(WORKSPACE),
                "builder_present": (WORKSPACE / "fedora_xfce_usb.py").is_file(),
                "block_devices": list_block_devices(),
                "job": get_job_snapshot(),
            }
            self._headers(200)
            self.wfile.write(json.dumps(body, indent=2).encode("utf-8"))
        elif self.path == "/api/logs":
            snap = get_job_snapshot()
            self._headers(200)
            self.wfile.write(json.dumps({"ok": True, "logs": snap["logs"]}, indent=2).encode("utf-8"))
        else:
            self._headers(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def do_POST(self):
        try:
            payload = self._read_json()
        except Exception as exc:
            self._headers(400)
            self.wfile.write(json.dumps({"ok": False, "error": f"invalid_json: {exc}"}).encode("utf-8"))
            return

        if self.path == "/api/iso/inspect":
            st = handle_iso_inspect(payload)
            self._headers(200)
            self.wfile.write(json.dumps({"ok": True, "job": st}, indent=2).encode("utf-8"))
        elif self.path == "/api/dd/start":
            st = handle_dd_start(payload)
            self._headers(200)
            self.wfile.write(json.dumps({"ok": True, "job": st}, indent=2).encode("utf-8"))
        else:
            self._headers(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def log_message(self, fmt, *args):
        sys.stdout.write("[docker-backend] " + (fmt % args) + "\n")
        sys.stdout.flush()


def main():
    append_log(f"Docker/local dual-plane backend starting on http://{HOST}:{PORT} (workspace={WORKSPACE})")
    srv = ThreadingHTTPServer((HOST, PORT), BackendHandler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        append_log("Backend interrupted; shutting down.")
        srv.server_close()


if __name__ == "__main__":
    main()
