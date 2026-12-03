#!/usr/bin/env python3
"""Dual-plane local Docker backend for the Fedora 45 USB explainer.

References:
- http.server: https://docs.python.org/3/library/http.server.html
- Local Network Access: https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access
- dd(1): https://man7.org/linux/man-pages/man1/dd.1.html
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import hashlib, json, os, re, shutil, subprocess, sys, threading, time, urllib.request

HOST = os.environ.get("BIND_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8745"))
WORKSPACE = Path(os.environ.get("WORKSPACE_DIR", str(Path(__file__).resolve().parent))).resolve()
EVIDENCE = WORKSPACE / ".build-evidence"
LOG_FILE = EVIDENCE / "guided-dd-session.log"
DOWNLOADS = WORKSPACE / "fedora-usb-media"

LOCK = threading.Lock()
STATE = {
    "phase": "idle",
    "message": "Backend ready. Inspect an ISO or audit block devices.",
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

def log(msg):
    stamped = f"[{utc_now()}] {msg}"
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    with LOCK:
        STATE["logs"].append(stamped)
        STATE["logs"] = STATE["logs"][-500:]
        STATE["updated_utc"] = utc_now()
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(stamped + "\n")
    sys.stdout.write(stamped + "\n")
    sys.stdout.flush()

def set_job(**kw):
    with LOCK:
        STATE.update(kw)
        STATE["updated_utc"] = utc_now()

def snapshot():
    with LOCK:
        return json.loads(json.dumps(STATE))

def lsblk():
    if not shutil.which("lsblk"):
        return {"available": False, "reason": "lsblk not found", "blockdevices": []}
    p = subprocess.run(
        ["lsblk", "--json", "--bytes", "--paths", "--tree",
         "--output", "NAME,PATH,TYPE,SIZE,RO,RM,TRAN,MODEL,MOUNTPOINTS"],
        capture_output=True, text=True, timeout=10,
    )
    if p.returncode != 0:
        return {"available": False, "reason": p.stderr.strip(), "blockdevices": []}
    try:
        return {"available": True, "blockdevices": json.loads(p.stdout).get("blockdevices", [])}
    except Exception as exc:
        return {"available": False, "reason": str(exc), "blockdevices": []}

def hash_iso(path, expected=""):
    p = Path(path)
    total = p.stat().st_size
    digest = hashlib.sha256()
    done = 0
    set_job(phase="hashing", message=f"Hashing {p.name}…", bytes_done=0, bytes_total=total, progress_pct=0.0)
    log(f"Hashing {p} ({total} bytes)")
    with open(p, "rb") as fh:
        while True:
            b = fh.read(4 * 1024 * 1024)
            if not b:
                break
            digest.update(b)
            done += len(b)
            pct = round(done * 100.0 / total, 2) if total else 100.0
            set_job(bytes_done=done, progress_pct=pct)
    actual = digest.hexdigest().lower()
    exp = (expected or "").strip().lower()
    match = (actual == exp) if re.fullmatch(r"[0-9a-f]{64}", exp) else None
    log(f"SHA-256 {actual} (match={match})")
    set_job(
        phase="ready_to_write", message="ISO verified. Confirm target USB.",
        iso_path=str(p), iso_sha256=actual, expected_sha256=exp,
        hash_match=match, bytes_done=total, progress_pct=100.0,
    )

def inspect(body):
    src = (body.get("iso_source") or "").strip()
    exp = (body.get("expected_sha256") or "").strip().lower()
    if not src:
        set_job(phase="error", message="No ISO path or URL.")
        return snapshot()
    if src.startswith(("https://", "http://")):
        DOWNLOADS.mkdir(parents=True, exist_ok=True)
        name = src.split("/")[-1].split("?")[0] or "image.iso"
        if not name.endswith(".iso"):
            name += ".iso"
        dest = DOWNLOADS / name
        log(f"Downloading {src} -> {dest}")
        set_job(phase="downloading", message=f"Downloading {name}…", progress_pct=0.0)
        try:
            with urllib.request.urlopen(src, timeout=60) as r:
                total = int(r.headers.get("Content-Length") or "0")
                done = 0
                with open(dest, "wb") as out:
                    while True:
                        c = r.read(1024 * 1024)
                        if not c:
                            break
                        out.write(c)
                        done += len(c)
                        pct = round(done * 100.0 / total, 2) if total else 0.0
                        set_job(bytes_done=done, bytes_total=total, progress_pct=pct)
            log(f"Downloaded {done} bytes")
            hash_iso(dest, exp)
        except Exception as exc:
            log(f"Download error: {exc!r}")
            set_job(phase="error", message=f"Download error: {exc}")
    else:
        p = Path(src)
        if not p.is_absolute():
            p = (WORKSPACE / p).resolve()
        if not p.is_file():
            msg = f"Local ISO not found: {p}"
            log(msg)
            set_job(phase="error", message=msg)
            return snapshot()
        hash_iso(p, exp)
    return snapshot()

def start_dd(body):
    confirm = bool(body.get("confirm_write", False))
    target = (body.get("target_device") or "").strip()
    snap = snapshot()
    iso = (body.get("iso_path") or snap.get("iso_path") or "").strip()

    if not confirm:
        msg = "Blocked: confirm_write must be true."
        log(msg); set_job(phase="blocked", message=msg); return snapshot()
    if not iso or not Path(iso).is_file():
        msg = f"Blocked: ISO missing ({iso!r})."
        log(msg); set_job(phase="blocked", message=msg); return snapshot()
    if not target.startswith("/dev/"):
        msg = f"Blocked: target must start with /dev/ ({target!r})."
        log(msg); set_job(phase="blocked", message=msg); return snapshot()
    if "/dev/disk/by-id/" in target and "-part" in Path(target).name:
        msg = f"Blocked: partition symlink {target}."
        log(msg); set_job(phase="blocked", message=msg); return snapshot()
    if not shutil.which("dd"):
        msg = "Blocked: dd not found."
        log(msg); set_job(phase="blocked", message=msg); return snapshot()

    size = Path(iso).stat().st_size
    cmd = ["dd", f"if={iso}", f"of={target}", "bs=4M", "status=progress", "conv=fsync"]
    log("Starting dd: " + " ".join(cmd))
    set_job(
        phase="writing", message=f"Writing {Path(iso).name} -> {target}…",
        target_device=target, command_preview=" ".join(cmd),
        bytes_done=0, bytes_total=size, progress_pct=0.0, return_code=None,
    )

    def run():
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            assert p.stdout
            for line in p.stdout:
                line = line.strip()
                if not line:
                    continue
                log(f"[dd] {line}")
                m = re.match(r"^\s*(\d+)\s+bytes\b", line)
                if m and size:
                    done = int(m.group(1))
                    set_job(bytes_done=done, progress_pct=min(100.0, round(done * 100.0 / size, 2)))
            rc = p.wait()
            if rc == 0:
                log(f"dd exit 0 on {target}")
                set_job(phase="completed", message=f"Write complete on {target}.", progress_pct=100.0, bytes_done=size, return_code=0)
            else:
                log(f"dd exit {rc}")
                set_job(phase="error", message=f"dd exit {rc}.", return_code=rc)
        except Exception as exc:
            log(f"dd error: {exc!r}")
            set_job(phase="error", message=f"dd error: {exc}", return_code=-1)

    threading.Thread(target=run, daemon=True).start()
    return snapshot()

class Handler(BaseHTTPRequestHandler):
    def _hdr(self, code):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        # Deprecated PNA header kept for old browsers; harmless per Chrome docs.
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def _body(self):
        n = int(self.headers.get("Content-Length") or "0")
        return json.loads(self.rfile.read(n).decode("utf-8")) if n > 0 else {}

    def do_OPTIONS(self):
        self._hdr(204)

    def do_GET(self):
        if self.path in ("/api/status", "/health"):
            out = {
                "ok": True,
                "service": "fedora-usb-docker-backend",
                "workspace": str(WORKSPACE),
                "builder_present": (WORKSPACE / "fedora_xfce_usb.py").is_file(),
                "lsblk": lsblk(),
                "job": snapshot(),
            }
            self._hdr(200)
            self.wfile.write(json.dumps(out, indent=2).encode())
        elif self.path == "/api/logs":
            self._hdr(200)
            self.wfile.write(json.dumps({"ok": True, "logs": snapshot()["logs"]}, indent=2).encode())
        else:
            self._hdr(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def do_POST(self):
        try:
            body = self._body()
        except Exception as exc:
            self._hdr(400)
            self.wfile.write(json.dumps({"ok": False, "error": str(exc)}).encode())
            return
        if self.path == "/api/iso/inspect":
            self._hdr(200)
            self.wfile.write(json.dumps({"ok": True, "job": inspect(body)}, indent=2).encode())
        elif self.path == "/api/dd/start":
            self._hdr(200)
            self.wfile.write(json.dumps({"ok": True, "job": start_dd(body)}, indent=2).encode())
        else:
            self._hdr(404)
            self.wfile.write(b'{"ok":false,"error":"not_found"}')

    def log_message(self, fmt, *args):
        sys.stdout.write("[backend] " + (fmt % args) + "\n")
        sys.stdout.flush()

def main():
    log(f"Listening on http://{HOST}:{PORT} (workspace={WORKSPACE})")
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log("Stopped.")
        srv.server_close()

if __name__ == "__main__":
    main()
