#!/usr/bin/env python3
"""
Dual-plane local Docker/localhost backend for Fedora 45 Xfce USB explainer.
Exposes /api/status, /api/devices, /api/logs, /api/iso/inspect,
/api/dd/start, and /api/dd/cancel with CORS and Private Network Access headers.
Uses subprocess.Popen (never subprocess.run) and logs/prints errors explicitly.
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

LOCK = threading.Lock()
ACTIVE_PROC = None
JOB = {
    "phase": "idle",
    "message": "Docker backend online. Ready to inspect ISO or audit target block devices.",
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


def now_utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def log_line(msg, is_error=False):
    prefix = "ERR" if is_error else "MSG"
    line = f"[{now_utc()}] [{prefix}] {msg}"
    try:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception as exc:
        sys.stderr.write(f"[{now_utc()}] [LOG_FILE_WRITE_ERROR] {exc!r}\n")
        sys.stderr.flush()
    with LOCK:
        JOB["logs"].append(line)
        JOB["logs"] = JOB["logs"][-500:]
        JOB["updated_utc"] = now_utc()
    stream = sys.stderr if is_error else sys.stdout
    stream.write(line + "\n")
    stream.flush()


def set_state(**kw):
    with LOCK:
        JOB.update(kw)
        JOB["updated_utc"] = now_utc()


def snap_job():
    with LOCK:
        return json.loads(json.dumps(JOB))


def exec_popen_capture(cmd, timeout_sec=10.0):
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out, err = proc.communicate(timeout=timeout_sec)
        return proc.returncode, out or "", err or ""
    except Exception as exc:
        err_txt = f"Popen error for {cmd}: {exc!r}"
        log_line(err_txt, is_error=True)
        return 2, "", err_txt


def read_lsblk():
    if not shutil.which("lsblk"):
        err_txt = "lsblk binary not found in PATH"
        log_line(err_txt, is_error=True)
        return {"available": False, "reason": err_txt, "blockdevices": []}
    rc, out, err = exec_popen_capture(
        [
            "lsblk", "--json", "--bytes", "--paths", "--tree",
            "--output", "NAME,PATH,TYPE,SIZE,RO,RM,TRAN,MODEL,FSTYPE,LABEL,MOUNTPOINTS",
        ],
        timeout_sec=10.0,
    )
    if rc != 0:
        err_txt = f"lsblk failed (rc={rc}): {err.strip()}"
        log_line(err_txt, is_error=True)
        return {"available": False, "reason": err_txt, "blockdevices": []}
    try:
        data = json.loads(out)
        return {"available": True, "blockdevices": data.get("blockdevices", [])}
    except Exception as exc:
        err_txt = f"lsblk JSON parse error: {exc!r} | raw={out[:400]!r}"
        log_line(err_txt, is_error=True)
        return {"available": False, "reason": err_txt, "blockdevices": []}


def usb_by_id_links():
    by_id_dir = Path("/dev/disk/by-id")
    links = []
    if by_id_dir.is_dir():
        for entry in sorted(by_id_dir.glob("usb-*")):
            try:
                resolved = str(entry.resolve())
            except Exception as exc:
                resolved = f"resolve_error:{exc!r}"
                log_line(f"by-id resolve error for {entry}: {exc!r}", is_error=True)
            links.append({
                "link": str(entry),
                "target": resolved,
                "is_partition_link": "-part" in entry.name,
            })
    return links


def hash_iso(path_obj, expected_sha=""):
    p = Path(path_obj)
    total = p.stat().st_size
    h = hashlib.sha256()
    done = 0
    set_state(phase="hashing", message=f"Hashing {p.name}...", bytes_done=0, bytes_total=total, progress_pct=0.0)
    log_line(f"Hashing ISO: {p} ({total} bytes)")
    with open(p, "rb") as fh:
        while True:
            chunk = fh.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            pct = round((done / total) * 100.0, 2) if total > 0 else 100.0
            set_state(bytes_done=done, bytes_total=total, progress_pct=pct)

    digest = h.hexdigest().lower()
    exp = (expected_sha or "").strip().lower()
    matched = (digest == exp) if (exp and re.fullmatch(r"[0-9a-f]{64}", exp)) else None
    log_line(f"SHA-256 finished: {digest} (match_expected={matched})")
    set_state(
        phase="ready_to_write",
        message="ISO hashed. Verify unmounted target USB and check gates before dd.",
        iso_path=str(p),
        iso_sha256=digest,
        expected_sha256=exp,
        hash_match=matched,
        bytes_done=total,
        bytes_total=total,
        progress_pct=100.0,
    )


def handle_inspect(req):
    src = (req.get("iso_source") or "").strip()
    exp = (req.get("expected_sha256") or "").strip().lower()
    if not src:
        msg = "Provide a local .iso path or http(s):// .iso URL."
        log_line(f"iso_source empty: {msg}", is_error=True)
        set_state(phase="error", message=msg)
        return snap_job()

    if src.startswith("https://") or src.startswith("http://"):
        DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
        fname = src.split("/")[-1].split("?")[0] or "image.iso"
        if not fname.endswith(".iso"):
            fname = fname + ".iso"
        dest = DOWNLOAD_DIR / fname
        log_line(f"Downloading ISO: {src} -> {dest}")
        set_state(phase="downloading", message=f"Downloading {fname}...", progress_pct=0.0, bytes_done=0, bytes_total=0)
        try:
            with urllib.request.urlopen(src, timeout=60) as resp:
                total = int(resp.headers.get("Content-Length") or "0")
                done = 0
                with open(dest, "wb") as out:
                    while True:
                        buf = resp.read(1024 * 1024)
                        if not buf:
                            break
                        out.write(buf)
                        done += len(buf)
                        pct = round((done / total) * 100.0, 2) if total > 0 else 0.0
                        set_state(bytes_done=done, bytes_total=total, progress_pct=pct)
            log_line(f"Download complete: {dest} ({done} bytes)")
            hash_iso(dest, exp)
        except Exception as exc:
            err_msg = f"Download failed: {exc!r}"
            log_line(err_msg, is_error=True)
            set_state(phase="error", message=err_msg)
    else:
        lp = Path(src)
        if not lp.is_absolute():
            lp = (WORKSPACE / lp).resolve()
        if not lp.is_file():
            err_msg = f"Local ISO file not found: {lp}"
            log_line(err_msg, is_error=True)
            set_state(phase="error", message=err_msg)
            return snap_job()
        hash_iso(lp, exp)

    return snap_job()


def handle_dd(req):
    global ACTIVE_PROC
    confirmed = bool(req.get("confirm_write", False))
    dev = (req.get("target_device") or "").strip()
    cur = snap_job()
    iso_p = (req.get("iso_path") or cur.get("iso_path") or "").strip()

    if not confirmed:
        msg = "Blocked: confirm_write must be true before starting dd."
        log_line(msg, is_error=True)
        set_state(phase="blocked", message=msg)
        return snap_job()

    if not iso_p or not Path(iso_p).is_file():
        msg = f"Blocked: valid ISO file required (got {iso_p!r})."
        log_line(msg, is_error=True)
        set_state(phase="blocked", message=msg)
        return snap_job()

    if not dev or not dev.startswith("/dev/"):
        msg = f"Blocked: target_device must start with /dev/ (got {dev!r})."
        log_line(msg, is_error=True)
        set_state(phase="blocked", message=msg)
        return snap_job()

    if "/dev/disk/by-id/" in dev and "-part" in Path(dev).name:
        msg = f"Blocked: refusing partition symlink {dev}; select whole-disk device."
        log_line(msg, is_error=True)
        set_state(phase="blocked", message=msg)
        return snap_job()

    if not shutil.which("dd"):
        msg = "Blocked: dd not installed."
        log_line(msg, is_error=True)
        set_state(phase="blocked", message=msg)
        return snap_job()

    total = Path(iso_p).stat().st_size
    cmd = ["dd", f"if={iso_p}", f"of={dev}", "bs=4M", "status=progress", "conv=fsync"]
    cmd_txt = " ".join(cmd)
    log_line(f"Starting explicit dd: {cmd_txt}")
    set_state(
        phase="writing",
        message=f"Writing {Path(iso_p).name} -> {dev}...",
        target_device=dev,
        command_preview=cmd_txt,
        bytes_done=0,
        bytes_total=total,
        progress_pct=0.0,
        return_code=None,
    )

    def _run():
        global ACTIVE_PROC
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            with LOCK:
                ACTIVE_PROC = proc
            if proc.stdout is None:
                err_msg = "Failed opening stdout pipe on dd subprocess (proc.stdout is None)."
                log_line(err_msg, is_error=True)
                with LOCK:
                    ACTIVE_PROC = None
                set_state(phase="error", message=err_msg, return_code=2)
                return
            for raw in proc.stdout:
                line = raw.strip()
                if not line:
                    continue
                log_line(f"[dd] {line}")
                m = re.match(r"^\s*(\d+)\s+bytes\b", line)
                if m and total > 0:
                    done = int(m.group(1))
                    set_state(bytes_done=done, progress_pct=min(100.0, round((done / total) * 100.0, 2)))
            rc = proc.wait()
            with LOCK:
                ACTIVE_PROC = None
            if rc == 0:
                sync_rc, _, sync_err = exec_popen_capture(["sync"], timeout_sec=30.0)
                if sync_rc != 0:
                    log_line(f"sync after dd reported rc={sync_rc}: {sync_err.strip()}", is_error=True)
                log_line(f"dd completed (exit 0) on {dev}; sync rc={sync_rc}")
                set_state(
                    phase="completed",
                    message=f"dd completed (exit 0) on {dev}. Verify UEFI/BIOS boot selection.",
                    progress_pct=100.0,
                    bytes_done=total,
                    return_code=0,
                )
            else:
                err_msg = f"dd exited with code {rc}."
                log_line(err_msg, is_error=True)
                set_state(phase="error", message=err_msg, return_code=rc)
        except Exception as exc:
            with LOCK:
                ACTIVE_PROC = None
            err_msg = f"ERROR executing dd: {exc!r}"
            log_line(err_msg, is_error=True)
            set_state(phase="error", message=err_msg, return_code=2)

    threading.Thread(target=_run, daemon=True).start()
    return snap_job()


def handle_cancel():
    global ACTIVE_PROC
    with LOCK:
        proc = ACTIVE_PROC
    if proc is not None and proc.poll() is None:
        proc.terminate()
        log_line("Sent SIGTERM to active dd process.")
        set_state(phase="cancelling", message="Terminating active dd process...")
    else:
        log_line("No active dd process to cancel.")
    return snap_job()


class Handler(BaseHTTPRequestHandler):
    def _headers(self, code):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def _json_body(self):
        n = int(self.headers.get("Content-Length") or "0")
        if n <= 0:
            return {}
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def do_OPTIONS(self):
        self._headers(204)

    def do_GET(self):
        if self.path in ("/api/status", "/health"):
            body = {
                "ok": True,
                "backend": "docker-dual-plane",
                "workspace": str(WORKSPACE),
                "builder_present": (WORKSPACE / "fedora_xfce_usb.py").is_file(),
                "lsblk": read_lsblk(),
                "usb_by_id": usb_by_id_links(),
                "job": snap_job(),
            }
            self._headers(200)
            self.wfile.write(json.dumps(body, indent=2).encode("utf-8"))
        elif self.path == "/api/devices":
            body = {
                "ok": True,
                "lsblk": read_lsblk(),
                "usb_by_id": usb_by_id_links(),
            }
            self._headers(200)
            self.wfile.write(json.dumps(body, indent=2).encode("utf-8"))
        elif self.path == "/api/logs":
            st = snap_job()
            self._headers(200)
            self.wfile.write(json.dumps({"ok": True, "logs": st["logs"]}, indent=2).encode("utf-8"))
        else:
            log_line(f"404 GET {self.path}", is_error=True)
            self._headers(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def do_POST(self):
        try:
            req = self._json_body()
        except Exception as exc:
            err_detail = f"bad_json: {exc!r}"
            log_line(f"400 POST {self.path} {err_detail}", is_error=True)
            self._headers(400)
            self.wfile.write(json.dumps({"ok": False, "error": err_detail}).encode("utf-8"))
            return

        if self.path == "/api/iso/inspect":
            st = handle_inspect(req)
            self._headers(200)
            self.wfile.write(json.dumps({"ok": True, "job": st}, indent=2).encode("utf-8"))
        elif self.path == "/api/dd/start":
            st = handle_dd(req)
            self._headers(200)
            self.wfile.write(json.dumps({"ok": True, "job": st}, indent=2).encode("utf-8"))
        elif self.path == "/api/dd/cancel":
            st = handle_cancel()
            self._headers(200)
            self.wfile.write(json.dumps({"ok": True, "job": st}, indent=2).encode("utf-8"))
        else:
            log_line(f"404 POST {self.path}", is_error=True)
            self._headers(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def log_message(self, fmt, *args):
        sys.stdout.write("[docker-backend] " + (fmt % args) + "\n")
        sys.stdout.flush()


def main():
    log_line(f"Docker backend serving on http://{HOST}:{PORT} (workspace={WORKSPACE})")
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log_line("Docker backend stopped.")
        srv.server_close()


if __name__ == "__main__":
    main()
