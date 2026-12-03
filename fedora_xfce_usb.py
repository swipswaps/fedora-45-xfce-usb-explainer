CURRENT_REPORT = None

# USB_DRY_RUN_IMPLEMENTATION_V1\n# USB_IDENTITY_SAFETY_V2: persistent USB by-id identity and fail-closed checks
#!/usr/bin/env python3
"""
FEDORA XFCE LIVE USB BUILDER — AUDITED, SIGNATURE-VERIFIED, READ-BACK VERIFIED

OPERATOR SEQUENCE
-----------------
1. Save this file in the active project/repository directory.
2. Run: python3 -m py_compile fedora_xfce_usb.py
3. Run: python3 fedora_xfce_usb.py --audit-only
4. Review the complete storage inventory, ISO verification and JSON report.
5. Run: python3 fedora_xfce_usb.py
6. Select the USB WHOLE-DISK device by model, serial, capacity and
   /dev/disk/by-id alias. Never select a partition.
7. After SUCCESS, safely eject the device.
8. On the Mac, hold Option/Alt during power-on to select the EFI boot device.

AUDIT DELTA FROM THE PREVIOUS VERSION
-------------------------------------
- Existing Fedora keyring and CHECKSUM files are refreshed atomically.
- An existing ISO is reused only if its SHA-256 matches the authenticated
  CHECKSUM. A stale or corrupt ISO is not silently overwritten.
- Fingerprint extraction is bounded to the relevant Fedora release section.
- The privileged helper checks the opened device's kernel-reported capacity
  and read-only state, not merely the earlier unprivileged lsblk result.
- The privileged writer hashes the ISO again through an O_NOFOLLOW file
  descriptor and writes from that same descriptor.
- Active loop-device backing files are traced to their backing filesystem.
- Read-back stderr is redirected to an evidence file, avoiding a possible
  stdout/stderr pipe deadlock.
- The root helper has a separate failure path and does not write root-owned
  evidence into the user's working directory.
- sudo authentication prompts remain visible.
- The audit-only mode never invokes sudo or opens a target for writing.

OBJECTIVE
---------
Prepare official Fedora Xfce x86_64 Live installation media on a USB
whole-disk block device. Select the newest stable Fedora release >= 45
from Fedora's official stable-release directory.

TRUST CHAIN
-----------
Fedora publishes signed CHECKSUM files and instructs users to verify them
with Fedora OpenPGP certificates. This program:
  1. Downloads Fedora's official keyring and signed CHECKSUM.
  2. Obtains the release's full primary-key fingerprint from Fedora's
     independently published security documentation.
  3. Requires that exact fingerprint in the downloaded keyring.
  4. Verifies the CHECKSUM signature with gpgv and checks VALIDSIG.
  5. Extracts the SHA-256 entry for the exact selected ISO filename.
  6. Hashes the complete ISO before allowing any device write.

Fedora's security documentation says:
"If the output states that the file is valid, then it's ready to use!"

Fedora's Xfce download page says:
"If the checksum file has a valid signature from one of the the Fedora
Project's OpenPGP certificates, and the SHA256 checksum matches the
download, then the download is valid."

PRIMARY REFERENCES
------------------
Fedora download verification:
  https://fedoraproject.org/en/security/
Fedora Xfce downloads:
  https://fedoraproject.org/spins/xfce/download/
Fedora OpenPGP certificates:
  https://fedoraproject.org/fedora.gpg
  https://fedoraproject.org/fedora.pgp
Fedora Media Writer upstream source:
  https://github.com/FedoraQt/MediaWriter
GNU dd:
  https://www.gnu.org/software/coreutils/manual/html_node/dd-invocation.html
Linux open(2):
  https://man7.org/linux/man-pages/man2/open.2.html
Linux lsblk(8):
  https://man7.org/linux/man-pages/man8/lsblk.8.html
Linux findmnt(8):
  https://man7.org/linux/man-pages/man8/findmnt.8.html
Fedora USB troubleshooting discussion:
  https://discussion.fedoraproject.org/t/how-to-diagnose-issues-with-usb-installation/209511

Fedora Media Writer's upstream README describes its complete read-back:
"Fedora Media Writer writes the Fedora image sequentially to your drive
and then reads it back in full to verify the result"

Linux open(2) documents:
"If the block device is in use by the system (e.g., mounted), open() fails
with the error EBUSY."

GNU dd documents conv=fsync as:
"Synchronize output data and metadata just before finishing"

CURRENT FEDORA 45 CROSS-CHECK — NOT A HARD-CODED TRUST ANCHOR
-------------------------------------------------------------
ISO:
  Fedora-Xfce-Live-45-1.4.x86_64.iso
SHA-256:
  66e695a5b1f4203822af220e30152c1e4837d640a3aabd51ac41c6ef2cb9180c
Fedora 45 primary-key fingerprint:
  4F50 A611 4CD5 C697 6A7F 1179 655A 4B02 F577 861E

These values are independently published by Fedora's Xfce download and
security pages. Discovery remains dynamic; this code does not pin Fedora 45.

SAFETY MODEL
------------
- Never execute the main program as root.
- Never use shell=True or subprocess.run().
- Never guess a device name.
- Never automatically unmount filesystems.
- Never write to a partition.
- Never bypass OpenPGP signature verification.
- Never overwrite an existing ISO that fails verification.
- Never proceed when device identity or storage dependencies are ambiguous.
- Never reboot or initiate Fedora installation.
- Never assume USB transport means a USB flash drive.
- Never assume dd success proves correct media.
- Never assume read-back proves boot compatibility.
- Never update Fedora 36, install packages, or modify repositories.

The privileged helper opens the selected whole-disk block device using
O_EXCL without O_CREAT. It then duplicates that already-open descriptor
onto dd's input/output stream. This is an additional kernel-enforced guard,
not a substitute for storage topology inspection.

LIMITATIONS
-----------
Read-back verifies the ISO-sized byte range at the time of the read.
It does not prove controller honesty, long-term media reliability, Mac EFI
compatibility, Broadcom firmware availability, Intel HD 4000 acceleration,
or successful installation. A live boot test remains mandatory.
"""

import argparse
import array
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid

from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path


MIN_RELEASE = 45

RELEASES_URL = (
    "https://dl.fedoraproject.org/pub/fedora/linux/releases/"
)

SECURITY_URL = "https://fedoraproject.org/en/security/"
KEY_URL = "https://fedoraproject.org/fedora.gpg"

CHUNK = 4 * 1024 * 1024
CAPACITY_MARGIN = 1024 * 1024

BLKGETSIZE64 = 0x80081272
BLKROGET = 0x125E

WORK = Path.cwd() / "fedora-usb-media"

STAMP = datetime.now(timezone.utc).strftime(
    "%Y%m%dT%H%M%S%fZ"
)

LOG = WORK / ("fedora-usb-" + STAMP + ".log")
REPORT = WORK / ("fedora-usb-" + STAMP + ".json")

COMMANDS = []
ARTIFACTS = []
STARTED = time.monotonic()


class Stop(Exception):
    pass


def utc_now():
    return datetime.now(timezone.utc).isoformat()



def log(message=""):
    message = str(message)
    print(message, flush=True)

    # Refuse symlinks and non-regular evidence logs. Use O_NOFOLLOW and
    # O_APPEND so a pre-existing path cannot redirect evidence elsewhere.
    if WORK.is_dir() and not WORK.is_symlink():
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(LOG, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise Stop("Evidence log is not a user-owned regular file.")
            with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as stream:
                stream.write(message + "\n")
                stream.flush()
                os.fsync(fd)
        finally:
            os.close(fd)


def record_command(args, returncode, elapsed, stdout="", stderr=""):
    COMMANDS.append({
        "argv": [str(item) for item in args],
        "returncode": returncode,
        "elapsed_seconds": round(elapsed, 3),
        "stdout": stdout[-12000:],
        "stderr": stderr[-12000:],
    })


def command(args, check=True, input_text=None):
    args = [str(item) for item in args]

    log("$ " + " ".join(args))

    began = time.monotonic()

    process = subprocess.Popen(
        args,
        stdin=subprocess.PIPE if input_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    stdout, stderr = process.communicate(input_text)

    elapsed = time.monotonic() - began

    record_command(
        args,
        process.returncode,
        elapsed,
        stdout,
        stderr,
    )

    if stdout:
        log(stdout.rstrip())

    if stderr:
        log(stderr.rstrip())

    if check and process.returncode != 0:
        raise Stop(
            "Command failed ({}): {}".format(
                process.returncode,
                args[0],
            )
        )

    return process.returncode, stdout, stderr



def run_live(args):
    """
    Stream child output while supervising the complete child process group.
    On Ctrl+C, interrupt the group, then escalate and reap it before returning.
    """
    import signal

    args = [str(item) for item in args]
    log("$ " + " ".join(args))
    began = time.monotonic()

    process = subprocess.Popen(
        args,
        stdin=None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        start_new_session=True,
    )

    chunks = []

    try:
        while True:
            data = process.stdout.read(8192)
            if not data:
                break
            decoded = data.decode("utf-8", errors="replace")
            print(decoded, end="", flush=True)
            chunks.append(decoded)
            log_fragment = decoded
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            flags |= getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(LOG, flags, 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                    raise Stop("Unsafe evidence log during child output.")
                with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as stream:
                    stream.write(log_fragment)
                    stream.flush()
            finally:
                os.close(fd)

        returncode = process.wait()

    except BaseException:
        # A child must not continue writing after its parent has exited.
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
        raise
    finally:
        if process.stdout:
            process.stdout.close()

    record_command(
        args,
        returncode,
        time.monotonic() - began,
        "".join(chunks),
        "",
    )
    return returncode


class FedoraRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        request,
        response,
        code,
        message,
        headers,
        new_url,
    ):
        validate_url(new_url)

        return super().redirect_request(
            request,
            response,
            code,
            message,
            headers,
            new_url,
        )


def validate_url(url):
    parsed = urllib.parse.urlparse(url)

    host = (parsed.hostname or "").lower()

    if parsed.scheme != "https":
        raise Stop("Rejected non-HTTPS URL: " + url)

    if not (
        host == "fedoraproject.org"
        or host.endswith(".fedoraproject.org")
    ):
        raise Stop("Rejected non-Fedora download host: " + host)

    return url


OPENER = urllib.request.build_opener(
    FedoraRedirectHandler()
)


def fetch_bytes(url, limit=8 * 1024 * 1024):
    validate_url(url)

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Fedora-Xfce-USB-Builder/3.0",
            "Accept-Encoding": "identity",
        },
    )

    with OPENER.open(request, timeout=90) as response:
        final_url = validate_url(response.geturl())

        data = response.read(limit + 1)

        if len(data) > limit:
            raise Stop(
                "Unexpectedly large metadata response: " + final_url
            )

    return data, final_url


class DirectoryParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")

            if href:
                self.hrefs.append(href)


class TextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def directory_entries(url):
    data, final_url = fetch_bytes(url)

    parser = DirectoryParser()

    parser.feed(
        data.decode("utf-8", errors="replace")
    )

    entries = []

    for href in parser.hrefs:
        absolute = urllib.parse.urljoin(final_url, href)

        parsed = urllib.parse.urlparse(absolute)

        if (
            parsed.scheme == "https"
            and parsed.hostname
            and (
                parsed.hostname == "fedoraproject.org"
                or parsed.hostname.endswith(".fedoraproject.org")
            )
        ):
            entries.append((href, absolute))

    return entries, final_url


def discover_release():
    log("\n===== OFFICIAL RELEASE DISCOVERY =====")

    entries, base = directory_entries(RELEASES_URL)

    releases = set()

    for href, absolute in entries:
        path = urllib.parse.urlparse(absolute).path.rstrip("/")

        match = re.search(
            r"/releases/([0-9]+)$",
            path,
        )

        if match:
            number = int(match.group(1))

            if number >= MIN_RELEASE:
                releases.add(number)

    if not releases:
        raise Stop(
            "No stable Fedora release >= {} found in official release index.".format(
                MIN_RELEASE
            )
        )

    release = max(releases)

    iso_dir = urllib.parse.urljoin(
        base.rstrip("/") + "/",
        "{}/Spins/x86_64/iso/".format(release),
    )

    entries, iso_dir = directory_entries(iso_dir)

    names = []

    for href, absolute in entries:
        name = Path(
            urllib.parse.urlparse(absolute).path
        ).name

        # CHECKSUM_DISCOVERY_FIX_V2:
        # Fedora Xfce ISO naming:
        #   Fedora-Xfce-Live-{release}-{version}.x86_64.iso
        #
        # The architecture suffix is not part of the version.
        iso_match = re.fullmatch(
            r"Fedora-Xfce-Live-{}-([0-9][0-9.]*)\.x86_64\.iso".format(
                release
            ),
            name,
        )

        if iso_match:
            names.append((name, iso_match.group(1)))

    if len(names) != 1:
        raise Stop(
            "Expected exactly one stable Fedora Xfce ISO; found {}.".format(
                len(names)
            )
        )

    iso_name, version = names[0]

    # Match the signed CHECKSUM against the actual directory listing.
    # Do not retain ".x86_64" from the ISO filename in the version.
    checksum_pattern = re.compile(
        r"Fedora-Spins-{}-{}-x86_64-CHECKSUM".format(
            release,
            re.escape(version),
        )
    )

    checksum_matches = []

    for href, absolute in entries:
        candidate_name = Path(
            urllib.parse.urlparse(absolute).path
        ).name

        if checksum_pattern.fullmatch(candidate_name):
            checksum_matches.append((candidate_name, absolute))

    if len(checksum_matches) != 1:
        raise Stop(
            "Expected exactly one matching official signed CHECKSUM "
            "for Fedora {} Xfce version {}; found {}.".format(
                release,
                version,
                len(checksum_matches),
            )
        )

    checksum_name, checksum_url = checksum_matches[0]

    info = {
        "release": release,
        "directory": iso_dir,
        "iso_name": iso_name,
        "iso_url": urllib.parse.urljoin(iso_dir, iso_name),
        "checksum_name": checksum_name,
        "checksum_url": checksum_url,
    }

    log(
        "Selected stable Fedora Xfce release: {}".format(
            release
        )
    )

    log("ISO: " + info["iso_url"])
    log("CHECKSUM: " + info["checksum_url"])

    return info


def ensure_workdir():
    if WORK.exists() and WORK.is_symlink():
        raise Stop(
            "Evidence/download directory must not be a symbolic link."
        )

    WORK.mkdir(
        mode=0o700,
        parents=True,
        exist_ok=True,
    )

    info = WORK.stat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
    ):
        raise Stop(
            "Evidence directory must be a directory owned by this user."
        )

    os.chmod(WORK, 0o700)


def download_atomic(url, destination):
    """
    Always refresh metadata using a unique temporary file.
    Never trust a stale pre-existing keyring or CHECKSUM.
    """

    destination = Path(destination)

    token = "{}.{}.part".format(
        os.getpid(),
        uuid.uuid4().hex,
    )

    partial = destination.with_name(
        destination.name + "." + token
    )

    validate_url(url)

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Fedora-Xfce-USB-Builder/3.0",
            "Accept-Encoding": "identity",
        },
    )

    log("\nDOWNLOAD: " + url)

    digest = hashlib.sha256()

    total = 0

    began = time.monotonic()

    try:
        with OPENER.open(request, timeout=90) as response:
            final_url = validate_url(response.geturl())

            length_header = response.headers.get("Content-Length")

            expected_length = (
                int(length_header)
                if length_header and length_header.isdigit()
                else None
            )

            if expected_length is not None:
                free = shutil.disk_usage(WORK).free

                if free < expected_length + CAPACITY_MARGIN:
                    raise Stop(
                        "Insufficient free space for "
                        + destination.name
                    )

            fd = os.open(
                partial,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )

            with os.fdopen(fd, "wb") as output:
                while True:
                    block = response.read(1024 * 1024)

                    if not block:
                        break

                    if (
                        shutil.disk_usage(WORK).free
                        < len(block) + CAPACITY_MARGIN
                    ):
                        raise Stop(
                            "Download would consume the evidence "
                            "volume's reserved free-space margin."
                        )

                    output.write(block)

                    digest.update(block)

                    total += len(block)

                    if expected_length:
                        pct = min(
                            100.0,
                            total * 100.0 / expected_length,
                        )

                        print(
                            "\r{:,}/{:,} bytes ({:.1f}%)".format(
                                total,
                                expected_length,
                                pct,
                            ),
                            end="",
                            flush=True,
                        )

                output.flush()
                os.fsync(output.fileno())

        print()

        if (
            expected_length is not None
            and total != expected_length
        ):
            raise Stop(
                "HTTP length mismatch for " + destination.name
            )

        os.replace(partial, destination)

        ARTIFACTS.append({
            "path": str(destination),
            "url": url,
            "final_url": final_url,
            "size_bytes": total,
            "sha256": digest.hexdigest(),
            "elapsed_seconds": round(
                time.monotonic() - began,
                3,
            ),
        })

        log(
            "Downloaded {:,} bytes; SHA-256 {}".format(
                total,
                digest.hexdigest(),
            )
        )

        return destination

    except Exception:
        try:
            partial.unlink()
        except FileNotFoundError:
            pass

        raise


def sha256_file(path):
    digest = hashlib.sha256()

    size = 0

    with Path(path).open("rb") as source:
        while True:
            block = source.read(CHUNK)

            if not block:
                break

            digest.update(block)

            size += len(block)

    return digest.hexdigest(), size


def published_fingerprint(release):
    log("\n===== INDEPENDENT FEDORA RELEASE FINGERPRINT =====")

    data, final_url = fetch_bytes(SECURITY_URL)

    parser = TextParser()

    parser.feed(
        data.decode("utf-8", errors="replace")
    )

    text = re.sub(
        r"\s+",
        " ",
        " ".join(parser.parts),
    )

    heading = re.search(
        r"Fedora\s+{}\b".format(release),
        text,
        re.IGNORECASE,
    )

    if not heading:
        raise Stop(
            "Fedora security page has no Fedora {} key section.".format(
                release
            )
        )

    next_heading = re.search(
        r"Fedora\s+(?:[0-9]+|Rawhide)\b",
        text[heading.end():],
        re.IGNORECASE,
    )

    section_end = (
        heading.end() + next_heading.start()
        if next_heading
        else len(text)
    )

    section = text[heading.end():section_end]

    match = re.search(
        r"Fingerprint\s*:\s*((?:[0-9A-F]{4}\s*){9}[0-9A-F]{4})",
        section,
        re.IGNORECASE,
    )

    if not match:
        raise Stop(
            "Could not parse a 40-hex-character fingerprint "
            "for Fedora {}.".format(release)
        )

    fingerprint = re.sub(
        r"[^0-9A-F]",
        "",
        match.group(1).upper(),
    )

    if not re.fullmatch(
        r"[0-9A-F]{40}",
        fingerprint,
    ):
        raise Stop("Invalid full primary-key fingerprint.")

    log("Security page: " + final_url)
    log("Expected primary fingerprint: " + fingerprint)

    return fingerprint


def keyring_fingerprints(keyfile):
    _, stdout, _ = command([
        "gpg",
        "--batch",
        "--no-options",
        "--with-colons",
        "--fingerprint",
        "--show-keys",
        str(keyfile),
    ])

    found = []

    for line in stdout.splitlines():
        fields = line.split(":")

        if len(fields) > 9 and fields[0] == "fpr":
            found.append(fields[9].upper())

    return found


def verify_signed_checksum(
    checksum,
    keyfile,
    verified,
    expected_fingerprint,
):
    log("\n===== OPENPGP SIGNATURE VERIFICATION =====")

    if expected_fingerprint not in keyring_fingerprints(keyfile):
        raise Stop(
            "Downloaded Fedora keyring lacks the independently "
            "published release fingerprint."
        )

    try:
        verified.unlink()
    except FileNotFoundError:
        pass

    returncode, stdout, stderr = command([
        "gpgv",
        "--status-fd",
        "1",
        "--keyring",
        str(keyfile),
        "--output",
        str(verified),
        str(checksum),
    ], check=False)

    if returncode != 0:
        raise Stop(
            "gpgv rejected the Fedora CHECKSUM signature."
        )

    signatures = []

    for line in stdout.splitlines():
        if line.startswith("[GNUPG:] VALIDSIG "):
            fields = line.split()

            if len(fields) >= 3:
                signer = fields[2].upper()

                primary = (
                    fields[11].upper()
                    if len(fields) >= 12
                    else signer
                )

                signatures.append((signer, primary))

    if not signatures or not any(
        expected_fingerprint in pair
        for pair in signatures
    ):
        raise Stop(
            "gpgv did not authenticate the expected Fedora release key."
        )

    if not verified.is_file() or verified.stat().st_size == 0:
        raise Stop(
            "gpgv did not produce the verified CHECKSUM payload."
        )

    log("Authenticated Fedora CHECKSUM signature: PASS")

    return verified.read_text(encoding="utf-8")


def checksum_for_iso(contents, iso_name):
    """Extract exactly one SHA-256 entry from authenticated Fedora CHECKSUM.

    FEDORA_CHECKSUM_FORMAT_FIX_V3

    Fedora's clear-signed CHECKSUM payload uses:
        SHA256 (filename.iso) = <64 hexadecimal digits>

    GNU sha256sum-compatible records are also accepted:
        <64 hexadecimal digits>  filename.iso
        <64 hexadecimal digits> *filename.iso

    The input must already have passed OpenPGP signature verification.
    No checksum is accepted from comments, signature armor, or unrelated
    records. Duplicate exact-name entries are rejected.
    """
    import re

    if not isinstance(contents, str) or not isinstance(iso_name, str):
        raise Stop("CHECKSUM parser received invalid input types.")

    if (
        not iso_name
        or "\n" in iso_name
        or "\r" in iso_name
        or "\x00" in iso_name
    ):
        raise Stop("Invalid ISO filename supplied to CHECKSUM parser.")

    matches = []

    fedora_record = re.compile(
        r"^SHA256 \(([^()\r\n]+)\) = ([0-9a-fA-F]{64})$"
    )

    gnu_record = re.compile(
        r"^([0-9a-fA-F]{64})[ \t]+[* ]?(.+?)$"
    )

    for raw_line in contents.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        fedora_match = fedora_record.fullmatch(line)

        if fedora_match:
            filename = fedora_match.group(1)
            digest = fedora_match.group(2).lower()

            if filename == iso_name:
                matches.append(digest)

            continue

        gnu_match = gnu_record.fullmatch(line)

        if gnu_match:
            digest = gnu_match.group(1).lower()
            filename = gnu_match.group(2).strip()

            if filename == iso_name:
                matches.append(digest)

    if len(matches) != 1:
        raise Stop(
            "Authenticated CHECKSUM must contain exactly one "
            "exact-name ISO entry; found {}.".format(len(matches))
        )

    return matches[0]


def verified_existing_iso(path, expected_hash):
    if not path.is_file() or path.is_symlink():
        raise Stop(
            "Existing ISO path is not a regular non-symlink file."
        )

    actual, size = sha256_file(path)

    log("Existing ISO found; SHA-256: " + actual)

    if actual != expected_hash:
        raise Stop(
            "Existing ISO is stale or corrupt; it was NOT overwritten. "
            "Move it aside manually and rerun."
        )

    return size, actual


def flatten(nodes):
    result = []

    for node in nodes:
        result.append(node)

        result.extend(
            flatten(node.get("children") or [])
        )

    return result


def lsblk_tree():
    columns = (
        "NAME,PATH,TYPE,SIZE,RO,RM,TRAN,MODEL,SERIAL,WWN,PKNAME,"
        "MAJ:MIN,FSTYPE,UUID,MOUNTPOINTS"
    )

    _, stdout, _ = command([
        "lsblk",
        "--json",
        "--bytes",
        "--paths",
        "--tree",
        "--output",
        columns,
    ])

    return json.loads(stdout)["blockdevices"]


def mountpoints(node):
    found = []

    values = node.get("mountpoints")

    if isinstance(values, list):
        found.extend(item for item in values if item)

    elif isinstance(values, str) and values:
        found.append(values)

    value = node.get("mountpoint")

    if isinstance(value, str) and value:
        found.append(value)

    for child in node.get("children") or []:
        found.extend(mountpoints(child))

    return sorted(set(found))


def major_minor_from_path(path):
    path = str(path).split("[", 1)[0]

    if not path.startswith("/dev/"):
        return None

    try:
        info = os.stat(path)
    except OSError as error:
        raise Stop(
            "Cannot resolve mounted block source {}: {}".format(
                path,
                error,
            )
        )

    if not stat.S_ISBLK(info.st_mode):
        return None

    return "{}:{}".format(
        os.major(info.st_rdev),
        os.minor(info.st_rdev),
    )


def unescape_sysfs_path(value):
    return re.sub(
        r"\\([0-7]{3})",
        lambda match: chr(int(match.group(1), 8)),
        value,
    )


def findmnt_source_for_path(path):
    returncode, stdout, _ = command([
        "findmnt",
        "--noheadings",
        "--evaluate",
        "--output",
        "SOURCE",
        "--target",
        path,
    ], check=False)

    if returncode != 0:
        raise Stop(
            "Cannot resolve backing filesystem for active loop/swap file: "
            + path
        )

    sources = [
        line.strip()
        for line in stdout.splitlines()
        if line.strip()
    ]

    if len(sources) != 1:
        raise Stop(
            "Ambiguous backing filesystem for: " + path
        )

    return sources[0]


def sysfs_disk_dependencies(major_minor, visited=None):
    """
    Resolve whole-disk dependencies through:
      - partition parent relationships;
      - device-mapper and LVM slaves;
      - MD RAID slaves;
      - nested block-device stacks;
      - loop-device backing files.

    Unknown or unresolvable dependencies fail closed.
    """

    if visited is None:
        visited = set()

    if major_minor in visited:
        return set()

    visited.add(major_minor)

    link = Path("/sys/dev/block") / major_minor

    if not link.exists():
        raise Stop(
            "Unresolvable sysfs block dependency: " + major_minor
        )

    node = link.resolve()

    if (node / "partition").exists():
        parent_dev = node.parent / "dev"

        if not parent_dev.exists():
            raise Stop(
                "Cannot resolve partition parent: " + major_minor
            )

        return sysfs_disk_dependencies(
            parent_dev.read_text().strip(),
            visited,
        )

    dependencies = set()

    slaves = node / "slaves"

    slave_entries = (
        list(slaves.iterdir())
        if slaves.exists()
        else []
    )

    if slave_entries:
        for slave in slave_entries:
            slave_dev = slave.resolve() / "dev"

            if not slave_dev.exists():
                raise Stop(
                    "Cannot resolve sysfs slave of " + major_minor
                )

            dependencies.update(
                sysfs_disk_dependencies(
                    slave_dev.read_text().strip(),
                    visited,
                )
            )

        return dependencies

    # A mounted loop device protects the filesystem containing its
    # backing file, not merely the loop device's own major:minor number.
    loop_backing = node / "loop" / "backing_file"

    if node.name.startswith("loop") and loop_backing.exists():
        backing = unescape_sysfs_path(
            loop_backing.read_text().strip()
        )

        if not backing.startswith("/"):
            raise Stop(
                "Loop backing path is not absolute; cannot prove safe target."
            )

        source = findmnt_source_for_path(backing)

        backing_mm = major_minor_from_path(source)

        if not backing_mm:
            raise Stop(
                "Loop backing file does not resolve to a block device."
            )

        return sysfs_disk_dependencies(
            backing_mm,
            visited,
        )

    dependencies.add(major_minor)

    return dependencies


def protected_devices():
    """
    Protect every physical whole disk backing a mounted block filesystem,
    active swap device, swap file, device-mapper stack, RAID stack or loop
    backing file. Mounted external media is deliberately not selectable.
    """

    log("\n===== MOUNTED FILESYSTEM / SWAP DEPENDENCY AUDIT =====")

    _, stdout, _ = command([
        "findmnt",
        "--json",
        "--list",
        "--evaluate",
        "--output",
        "SOURCE,TARGET,FSTYPE",
    ])

    data = json.loads(stdout)

    protected = set()

    def walk(items):
        for item in items:
            source = item.get("source") or ""
            fstype = (item.get("fstype") or "").lower()

            major_minor = major_minor_from_path(source)

            if major_minor:
                protected.update(
                    sysfs_disk_dependencies(major_minor)
                )

            if fstype == "btrfs":
                registry = Path("/sys/fs/btrfs")

                for device in registry.glob("*/devices/*/dev"):
                    protected.update(
                        sysfs_disk_dependencies(
                            device.read_text().strip()
                        )
                    )

            walk(item.get("children") or [])

    walk(data.get("filesystems") or [])

    try:
        swaps = Path("/proc/swaps").read_text(
            encoding="utf-8"
        ).splitlines()[1:]
    except OSError as error:
        raise Stop(
            "Cannot inspect active swap: " + str(error)
        )

    for line in swaps:
        fields = line.split()

        if not fields:
            continue

        swap_path = unescape_sysfs_path(fields[0])

        if swap_path.startswith("/dev/"):
            major_minor = major_minor_from_path(swap_path)

            if major_minor:
                protected.update(
                    sysfs_disk_dependencies(major_minor)
                )

        else:
            source = findmnt_source_for_path(swap_path)

            major_minor = major_minor_from_path(source)

            if major_minor:
                protected.update(
                    sysfs_disk_dependencies(major_minor)
                )

    log(
        "Protected physical whole-disk major:minor values: "
        + repr(sorted(protected))
    )

    return protected


def has_holders(disk):
    major_minor = str(disk.get("maj:min"))

    link = Path("/sys/dev/block") / major_minor

    if not link.exists():
        raise Stop(
            "Cannot inspect target holders: " + major_minor
        )

    nodes = [link.resolve()]

    for child in flatten(disk.get("children") or []):
        child_link = (
            Path("/sys/dev/block")
            / str(child.get("maj:min"))
        )

        if child_link.exists():
            nodes.append(child_link.resolve())

    for node in nodes:
        holders = node / "holders"

        if holders.exists() and list(holders.iterdir()):
            return True

    return False


def disk_path(disk):
    path = disk.get("path")

    if not path:
        raise Stop(
            "lsblk returned a disk without a device path."
        )

    return os.path.realpath(path)



def _lsblk_flag(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("1", "yes", "true", "on"):
            return True
        if normalized in ("0", "no", "false", "off", ""):
            return False
    raise Stop("Unrecognized lsblk boolean value: {!r}".format(value))


def _block_identity(path):
    info = os.stat(path)
    if not stat.S_ISBLK(info.st_mode):
        raise Stop("Target is not a block device: " + str(path))
    return "{}:{}".format(os.major(info.st_rdev), os.minor(info.st_rdev))


def _sysfs_capacity_bytes(path):
    major_minor = _block_identity(path)
    size_file = Path("/sys/dev/block") / major_minor / "size"
    try:
        sectors = int(size_file.read_text(encoding="ascii").strip())
    except (OSError, ValueError) as error:
        raise Stop("Cannot read kernel block capacity for {}: {}".format(
            major_minor, error
        ))
    # Linux sysfs block-device size is expressed in 512-byte sectors.
    if sectors <= 0:
        raise Stop("Kernel reports zero capacity for " + major_minor)
    capacity = sectors * 512
    if capacity <= 0:
        raise Stop("Invalid kernel capacity for " + major_minor)
    return capacity



def stable_alias(device):
    resolved_device = os.path.realpath(device)
    by_id = Path("/dev/disk/by-id")
    if not by_id.is_dir():
        raise Stop("/dev/disk/by-id is unavailable; refusing target selection.")

    aliases = []
    for candidate in by_id.glob("usb-*"):
        if "-part" in candidate.name:
            continue
        try:
            if os.path.realpath(str(candidate)) != resolved_device:
                continue
            # Confirm the alias currently resolves to a block device.
            if not stat.S_ISBLK(os.stat(str(candidate)).st_mode):
                continue
            aliases.append(str(candidate))
        except OSError:
            continue

    if not aliases:
        raise Stop(
            "No persistent /dev/disk/by-id/usb-* whole-disk alias exists "
            "for " + resolved_device + "; refusing /dev/sdX fallback."
        )

    # Multiple aliases can legitimately identify one device. Sorting makes
    # selection deterministic; revalidation checks this exact alias again.
    return sorted(aliases)[0]


def storage_inventory():
    log("\n===== COMPLETE BLOCK-DEVICE INVENTORY =====")
    tree = lsblk_tree()
    protected = protected_devices()
    candidates = []

    for disk in [
        node for node in tree
        if node.get("type") == "disk"
    ]:
        path = disk_path(disk)
        major_minor = str(disk.get("maj:min") or "")
        transport = (disk.get("tran") or "").strip().lower()
        removable = _lsblk_flag(disk.get("rm"))
        read_only = _lsblk_flag(disk.get("ro"))
        mounted = mountpoints(disk)
        holders = has_holders(disk)

        try:
            alias = stable_alias(path)
            capacity = _sysfs_capacity_bytes(path)
            alias_mm = _block_identity(alias)
            alias_valid = alias_mm == major_minor
        except (OSError, Stop) as error:
            alias = "UNAVAILABLE"
            capacity = 0
            alias_valid = False
            log("  Identity/capacity check failed: " + str(error))

        eligible = (
            transport == "usb"
            and alias_valid
            and capacity > 0
            and not read_only
            and not mounted
            and not holders
            and major_minor not in protected
        )

        log("\nDEVICE: " + path)
        log("  by-id: " + alias)
        log(
            "  model={!r} serial={!r} wwn={!r}".format(
                disk.get("model"), disk.get("serial"), disk.get("wwn")
            )
        )
        log(
            "  kernel_size={:,} bytes ({:.2f} GiB) "
            "transport={} removable={} ro={}".format(
                capacity, capacity / (1024 ** 3),
                transport, removable, read_only
            )
        )
        log(
            "  major:minor={} alias_matches={} mounts={} holders={} "
            "protected={}".format(
                major_minor, alias_valid, mounted, holders,
                major_minor in protected
            )
        )

        for part in flatten(disk.get("children") or []):
            log(
                "  child path={} size={} fstype={} uuid={} mounts={}".format(
                    part.get("path"), part.get("size"), part.get("fstype"),
                    part.get("uuid"), mountpoints(part)
                )
            )

        if eligible:
            log("  CLASSIFICATION: SELECTABLE USB WHOLE DISK")
            candidates.append(disk)
        else:
            log("  CLASSIFICATION: NOT SELECTABLE")

    return candidates, protected


def identity_for(disk):
    device_path = disk_path(disk)
    alias = stable_alias(device_path)
    info = os.stat(alias)

    if not stat.S_ISBLK(info.st_mode):
        raise Stop("Selected alias does not resolve to a block device.")

    major_minor = "{}:{}".format(
        os.major(info.st_rdev), os.minor(info.st_rdev)
    )

    if str(disk.get("maj:min")) != major_minor:
        raise Stop("lsblk and by-id alias major:minor disagree.")

    size = _sysfs_capacity_bytes(alias)
    if size <= 0:
        raise Stop("Selected target has zero or unreadable capacity.")

    return {
        "path": alias,
        "alias": alias,
        "device_path": device_path,
        "major_minor": major_minor,
        "size": size,
        "model": (disk.get("model") or "UNKNOWN").strip(),
        "serial": (disk.get("serial") or "UNAVAILABLE").strip(),
        "wwn": (disk.get("wwn") or "UNAVAILABLE").strip(),
        "transport": (disk.get("tran") or "UNKNOWN").strip(),
        "removable": _lsblk_flag(disk.get("rm")),
    }

def inspect_signatures(path):
    if shutil.which("wipefs"):
        returncode, stdout, stderr = command([
            "wipefs",
            "--no-act",
            "--json",
            path,
        ], check=False)

        if returncode == 0:
            log("Existing on-device signatures (read-only inspection):")
            log(stdout.rstrip() or "(none reported)")

        else:
            log(
                "WARNING: wipefs read-only inventory unavailable: "
                + stderr.strip()
            )

    else:
        log(
            "WARNING: wipefs unavailable; existing signatures "
            "not separately inventoried."
        )



def choose_target(candidates, iso_size, dry_run=False):
    if not candidates:
        raise Stop(
            "No unmounted, unprotected external USB whole disks found."
        )

    log("\n===== CANDIDATE DEVICES =====")
    identities = []

    for number, disk in enumerate(candidates, 1):
        identity = identity_for(disk)
        identities.append((disk, identity))
        log(
            "{}. {} | {} | serial={} | {:,} bytes | alias={}".format(
                number, identity["path"], identity["model"],
                identity["serial"], identity["size"], identity["alias"]
            )
        )

    # A single candidate is unambiguous and needs no interactive input.
    # Multiple candidates require an explicit operator selection. In a
    # non-interactive dry run, fail closed rather than hang or guess.
    if len(identities) == 1:
        selected = 0
        log("Exactly one eligible candidate; selecting it for inspection.")
    else:
        if not sys.stdin.isatty():
            raise Stop(
                "Multiple USB candidates exist but stdin is not interactive; "
                "refusing to guess a target."
            )
        choice = input(
            "\nEnter candidate number for detailed inspection: "
        ).strip()
        if not choice.isdigit() or not (1 <= int(choice) <= len(identities)):
            raise Stop("Invalid candidate selection.")
        selected = int(choice) - 1

    disk, identity = identities[selected]

    if identity["size"] < iso_size + CAPACITY_MARGIN:
        raise Stop("Selected device is too small.")

    inspect_signatures(identity["path"])

    log("\n===== DESTRUCTIVE DEVICE REVIEW =====")
    for key in (
        "path", "alias", "model", "serial", "wwn",
        "major_minor", "size",
    ):
        log("{}: {}".format(key, identity[key]))

    log("ISO bytes: {:,}".format(iso_size))
    log("ALL DATA AND PARTITIONS ON THIS WHOLE DEVICE WILL BE DESTROYED.")

    if dry_run:
        log("")
        log("DRY RUN: destructive confirmation prompts are skipped.")
        log("DRY RUN: no device write can follow this selection.")
        log("DRY RUN: selected identity is recorded for final revalidation.")
        return identity

    phrase1 = "ERASE {} {} {}".format(
        identity["path"], identity["major_minor"], identity["serial"]
    )
    if input("\nType exactly:\n{}\n> ".format(phrase1)).strip() != phrase1:
        raise Stop("First destructive confirmation failed.")

    phrase2 = "WRITE FEDORA TO " + identity["path"]
    if input("\nType exactly:\n{}\n> ".format(phrase2)).strip() != phrase2:
        raise Stop("Second destructive confirmation failed.")

    return identity



def revalidate(identity, iso_size):
    log("\n===== FINAL TARGET REVALIDATION =====")

    alias = identity["alias"]
    if (
        not alias.startswith("/dev/disk/by-id/usb-")
        or "-part" in Path(alias).name
    ):
        raise Stop("Stored target identity is not a whole-disk USB by-id alias.")

    try:
        alias_mm_before = _block_identity(alias)
    except (OSError, Stop) as error:
        raise Stop("Persistent USB alias is unavailable: " + str(error))

    if alias_mm_before != identity["major_minor"]:
        raise Stop("USB alias now resolves to a different major:minor.")

    matches = [
        node for node in flatten(lsblk_tree())
        if (
            node.get("type") == "disk"
            and str(node.get("maj:min")) == identity["major_minor"]
        )
    ]

    if len(matches) != 1:
        raise Stop("Target is no longer uniquely identified as one whole disk.")

    current = identity_for(matches[0])

    for field in ("alias", "major_minor", "size", "model", "serial", "wwn"):
        if str(current[field]) != str(identity[field]):
            raise Stop(
                "Target identity changed ({}) — refusing write.".format(field)
            )

    if current["transport"].lower() != "usb":
        raise Stop("Kernel inventory no longer identifies target as USB.")

    if current["size"] < iso_size + CAPACITY_MARGIN:
        raise Stop("Target capacity is now insufficient.")

    if mountpoints(matches[0]) or has_holders(matches[0]):
        raise Stop("Target has become mounted or acquired an active holder.")

    if identity["major_minor"] in protected_devices():
        raise Stop("Target now backs mounted storage or active swap.")

    if _lsblk_flag(matches[0].get("ro")):
        raise Stop("Target has become read-only.")

    if _block_identity(alias) != identity["major_minor"]:
        raise Stop("USB alias changed during revalidation.")

    log("Persistent USB alias, major:minor, capacity and dependency checks: PASS")

def trusted_root_executable(path, label):
    resolved = os.path.realpath(path)

    try:
        info = os.stat(resolved)
    except OSError as error:
        raise Stop(
            "Cannot inspect {} executable: {}".format(
                label,
                error,
            )
        )

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or (info.st_mode & 0o022)
    ):
        raise Stop(
            "{} executable is not a trusted root-owned file: {}".format(
                label,
                resolved,
            )
        )

    if not os.access(resolved, os.X_OK):
        raise Stop(
            "{} executable is not executable: {}".format(
                label,
                resolved,
            )
        )

    return resolved


# USB_SYSFS_ANCESTRY_HARDENING_V1
def _usb_device_ancestor(sysfs_path, sys_devices_root=Path("/sys/devices")):
    """
    Return the nearest verified USB-device ancestor of a block-device sysfs
    path. Fail closed when the resolved block path is outside the sysfs device
    tree or when no ancestor exposes a complete, valid USB-device identity.

    The USB device directory must contain:
      - idVendor: exactly four hexadecimal characters;
      - idProduct: exactly four hexadecimal characters;
      - uevent: an exact DEVTYPE=usb_device line;
      - busnum and devnum: positive decimal USB bus/device numbers.

    A USB storage interface and its SCSI/block descendants are normally below
    the USB-device directory. Walking parents therefore verifies the transport
    relationship rather than relying on a substring in the pathname.

    sys_devices_root is injectable solely to permit isolated temporary-tree
    tests. Production callers use the default /sys/devices root.
    """

    try:
        devices_root = Path(sys_devices_root).resolve(strict=True)
        resolved = Path(sysfs_path).resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        raise Stop(
            "Cannot resolve block-device sysfs ancestry: " + str(error)
        )

    try:
        resolved.relative_to(devices_root)
    except ValueError:
        raise Stop(
            "Block-device sysfs path is outside the sysfs device tree."
        )

    # Walk from the block-device node toward /sys/devices. The first complete
    # USB-device identity is the nearest relevant transport ancestor.
    for candidate in (resolved, *resolved.parents):
        if candidate == devices_root:
            break

        try:
            vendor_path = candidate / "idVendor"
            product_path = candidate / "idProduct"
            uevent_path = candidate / "uevent"

            # Ordinary PCI, SCSI, and block directories do not expose the USB
            # vendor/product pair. Skip those directories and continue upward.
            if not vendor_path.is_file() and not product_path.is_file():
                continue

            # Once either USB identity attribute is present, a partial or
            # malformed identity is a hard failure. Do not fall back to a
            # more distant hub or parent and accidentally accept that instead.
            if (
                not vendor_path.is_file()
                or not product_path.is_file()
                or not uevent_path.is_file()
            ):
                raise Stop(
                    "Incomplete USB-device sysfs identity at "
                    + str(candidate)
                )

            vendor = vendor_path.read_text(
                encoding="ascii"
            ).strip().lower()

            product = product_path.read_text(
                encoding="ascii"
            ).strip().lower()

            uevent_lines = uevent_path.read_text(
                encoding="ascii"
            ).splitlines()

            if not re.fullmatch(r"[0-9a-f]{4}", vendor):
                raise Stop(
                    "Malformed USB idVendor at " + str(candidate)
                )

            if not re.fullmatch(r"[0-9a-f]{4}", product):
                raise Stop(
                    "Malformed USB idProduct at " + str(candidate)
                )

            if "DEVTYPE=usb_device" not in uevent_lines:
                raise Stop(
                    "USB sysfs ancestor lacks DEVTYPE=usb_device: "
                    + str(candidate)
                )

            # These attributes are part of the normal USB-device sysfs ABI.
            # Requiring positive numeric values makes the check more specific
            # than accepting a directory with copied vendor/product files.
            for attribute in ("busnum", "devnum"):
                attribute_path = candidate / attribute

                if not attribute_path.is_file():
                    raise Stop(
                        "USB sysfs identity lacks " + attribute
                    )

                value = attribute_path.read_text(
                    encoding="ascii"
                ).strip()

                if not re.fullmatch(r"[0-9]+", value):
                    raise Stop(
                        "Malformed USB sysfs " + attribute
                    )

                if int(value) <= 0:
                    raise Stop(
                        "USB sysfs " + attribute + " must be positive."
                    )

            return candidate

        except OSError as error:
            raise Stop(
                "Cannot read USB sysfs identity at "
                + str(candidate)
                + ": "
                + str(error)
            )

    raise Stop(
        "No verified USB-device ancestor exists in block-device sysfs ancestry."
    )


def device_helper(args):
    """
    Narrow privileged helper.

    WRITE:
      - Open ISO with O_NOFOLLOW.
      - Verify it is a regular file with the expected size.
      - Hash the open descriptor and compare the expected SHA-256.
      - Open the whole-disk target with O_WRONLY|O_EXCL.
      - Verify major:minor, kernel capacity and read-only state.
      - Duplicate the exclusive target descriptor onto stdout.
      - Execute GNU dd using the already-open ISO descriptor.

    READ:
      - Open the whole-disk target with O_RDONLY|O_EXCL.
      - Verify major:minor, kernel capacity and read-only state.
      - Duplicate the exclusive target descriptor onto stdin.
      - Execute GNU dd for exactly the ISO byte count.

    The helper does not write evidence files and does not run as the
    normal program's main process.
    """

    if os.geteuid() != 0:
        raise Stop(
            "Privileged helper must run through sudo."
        )

    if len(args) not in (6, 7):
        raise Stop(
            "Invalid helper argument count."
        )

    (
        mode,
        device,
        byte_count,
        expected_mm,
        dd_path,
        expected_hash,
    ) = args[:6]

    iso_path = args[6] if len(args) == 7 else None

    if mode not in ("write", "read"):
        raise Stop("Invalid helper mode.")

    # Reject invalid transfer lengths before opening either the ISO or target.
    # A zero or negative count is never a valid complete ISO transfer.
    try:
        byte_count = int(byte_count)
    except (TypeError, ValueError, OverflowError):
        raise Stop("Invalid helper byte count.")

    if byte_count <= 0:
        raise Stop("Helper byte count must be a positive integer.")

    if not re.fullmatch(
        r"[0-9]+:[0-9]+",
        expected_mm,
    ):
        raise Stop("Invalid expected major:minor.")

    if not re.fullmatch(
        r"[0-9a-f]{64}",
        expected_hash,
    ):
        raise Stop("Invalid expected ISO SHA-256.")

    if not os.path.isabs(dd_path) or not os.path.isfile(dd_path):
        raise Stop("GNU dd executable path is invalid.")

    trusted_root_executable(
        dd_path,
        "GNU dd",
    )

    # The helper is an independent security boundary. Do not trust the
    # unprivileged caller's claim that a /dev/sdX path is the intended USB.
    alias = Path(device)
    if (
        alias.parent != Path("/dev/disk/by-id")
        or not alias.name.startswith("usb-")
        or "-part" in alias.name
    ):
        raise Stop("Privileged helper accepts only whole-disk USB by-id aliases.")

    resolved_before = os.path.realpath(device)
    info = os.stat(resolved_before)

    if not stat.S_ISBLK(info.st_mode):
        raise Stop("USB by-id alias does not resolve to a block device.")

    info_mm = "{}:{}".format(os.major(info.st_rdev), os.minor(info.st_rdev))
    if info_mm != expected_mm:
        raise Stop("USB alias major:minor does not match expected identity.")

    sysfs_check = (Path("/sys/dev/block") / info_mm)
    if not sysfs_check.exists():
        raise Stop("USB block device is absent from sysfs.")

    # A pathname containing the characters "/usb" is not transport proof.
    # Resolve the block-device sysfs link and require a genuine USB-device
    # ancestor exposing the kernel's USB identity attributes.
    _usb_device_ancestor(sysfs_check)

    if not stat.S_ISBLK(info.st_mode):
        raise Stop("Target is not a block device.")

    actual_mm = "{}:{}".format(
        os.major(info.st_rdev),
        os.minor(info.st_rdev),
    )

    if actual_mm != expected_mm:
        raise Stop(
            "Target identity changed before exclusive open."
        )

    sysfs = Path("/sys/dev/block") / actual_mm

    if (
        not sysfs.exists()
        or (sysfs.resolve() / "partition").exists()
    ):
        raise Stop(
            "Refusing partition, missing device, or non-whole-disk target."
        )

    iso_fd = None

    if mode == "write":
        if iso_path is None:
            raise Stop(
                "Write helper requires an ISO path."
            )

        iso_fd = os.open(
            iso_path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )

        iso_stat = os.fstat(iso_fd)

        if (
            not stat.S_ISREG(iso_stat.st_mode)
            or iso_stat.st_size != byte_count
        ):
            os.close(iso_fd)

            raise Stop(
                "ISO source changed type or size."
            )

        digest = hashlib.sha256()

        while True:
            block = os.read(iso_fd, CHUNK)

            if not block:
                break

            digest.update(block)

        if digest.hexdigest() != expected_hash:
            os.close(iso_fd)

            raise Stop(
                "ISO SHA-256 changed immediately before writing."
            )

        os.lseek(iso_fd, 0, os.SEEK_SET)

        os.set_inheritable(iso_fd, True)

    flags = (
        os.O_WRONLY | os.O_EXCL
        if mode == "write"
        else os.O_RDONLY | os.O_EXCL
    )

    target_fd = os.open(device, flags)

    opened = os.fstat(target_fd)

    # Resolve the alias again after opening. This closes the check/open race:
    # the opened descriptor and the still-current alias must identify the
    # same expected whole-disk block device.
    try:
        resolved_after = os.path.realpath(device)
        alias_after = os.stat(device)
    except OSError as error:
        os.close(target_fd)
        raise Stop("USB alias disappeared during exclusive open: " + str(error))

    alias_after_mm = "{}:{}".format(
        os.major(alias_after.st_rdev), os.minor(alias_after.st_rdev)
    )
    if (
        resolved_after != resolved_before
        or not stat.S_ISBLK(alias_after.st_mode)
        or alias_after_mm != expected_mm
    ):
        os.close(target_fd)
        raise Stop("USB alias was retargeted during exclusive open.")

    opened_mm = "{}:{}".format(
        os.major(opened.st_rdev),
        os.minor(opened.st_rdev),
    )

    if (
        not stat.S_ISBLK(opened.st_mode)
        or opened_mm != expected_mm
    ):
        os.close(target_fd)

        raise Stop(
            "Exclusive block-device descriptor identity mismatch."
        )

    size_buffer = bytearray(
        struct.pack("Q", 0)
    )

    fcntl.ioctl(
        target_fd,
        BLKGETSIZE64,
        size_buffer,
        True,
    )

    actual_size = struct.unpack(
        "Q",
        size_buffer,
    )[0]

    if actual_size < byte_count + CAPACITY_MARGIN:
        os.close(target_fd)

        raise Stop(
            "Kernel-reported target capacity is insufficient."
        )

    read_only = array.array("i", [0])

    fcntl.ioctl(
        target_fd,
        BLKROGET,
        read_only,
        True,
    )

    if read_only[0]:
        os.close(target_fd)

        raise Stop(
            "Kernel reports target block device is read-only."
        )

    if mode == "write":
        os.dup2(
            target_fd,
            1,
            inheritable=True,
        )

        if target_fd != 1:
            os.close(target_fd)

        source = "/proc/self/fd/{}".format(iso_fd)

        os.execv(
            dd_path,
            [
                dd_path,
                "if=" + source,
                "bs=4M",
                "status=progress",
                "conv=fsync",
            ],
        )

    os.dup2(
        target_fd,
        0,
        inheritable=True,
    )

    if target_fd != 0:
        os.close(target_fd)

    os.execv(
        dd_path,
        [
            dd_path,
            "bs=4M",
            "iflag=count_bytes",
            "count=" + str(byte_count),
            "status=none",
        ],
    )


def write_device(identity, iso, iso_size, iso_hash):
    log("\n===== EXCLUSIVE RAW WRITE =====")

    helper = [
        "sudo",
        sys.executable,
        str(Path(__file__).resolve()),
        "--_device-helper",
        "write",
        identity["path"],
        str(iso_size),
        identity["major_minor"],
        shutil.which("dd"),
        iso_hash,
        str(iso),
    ]

    returncode = run_live(helper)

    if returncode != 0:
        raise Stop(
            "dd failed ({}); media must be treated as incomplete.".format(
                returncode
            )
        )

    returncode = run_live([
        "sudo",
        "blockdev",
        "--flushbufs",
        identity["path"],
    ])

    if returncode != 0:
        raise Stop(
            "blockdev --flushbufs failed ({}).".format(
                returncode
            )
        )

    returncode = run_live([
        "sudo",
        "sync",
    ])

    if returncode != 0:
        raise Stop(
            "sync failed ({}).".format(returncode)
        )

    log(
        "dd completed; block-device flush and sync completed."
    )



def readback_device(identity, iso_size, iso_hash):
    """
    Read exactly the ISO-sized range while supervising and reaping the
    privileged helper process group on interruption.
    """
    import signal

    log("\n===== EXCLUSIVE BYTE-FOR-BYTE READ-BACK =====")
    helper = [
        "sudo", sys.executable, str(Path(__file__).resolve()),
        "--_device-helper", "read", identity["path"], str(iso_size),
        identity["major_minor"], shutil.which("dd"), iso_hash,
    ]

    began = time.monotonic()
    stderr_file = WORK / ("readback-stderr-" + uuid.uuid4().hex + ".txt")
    digest = hashlib.sha256()
    received = 0

    with stderr_file.open("xb") as errors:
        process = subprocess.Popen(
            helper,
            stdin=None,
            stdout=subprocess.PIPE,
            stderr=errors,
            bufsize=0,
            start_new_session=True,
        )
        try:
            while True:
                block = process.stdout.read(CHUNK)
                if not block:
                    break
                digest.update(block)
                received += len(block)
                pct = min(100.0, received * 100.0 / iso_size)
                print(
                    "\rRead-back {:,}/{:,} bytes ({:.1f}%)".format(
                        received, iso_size, pct
                    ),
                    end="", flush=True,
                )
            returncode = process.wait()
        except BaseException:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGINT)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait()
            raise
        finally:
            if process.stdout:
                process.stdout.close()

    print()
    error_text = stderr_file.read_text(encoding="utf-8", errors="replace")
    record_command(
        helper, returncode, time.monotonic() - began, "", error_text
    )
    if error_text.strip():
        log(error_text.rstrip())
    if returncode != 0:
        raise Stop("Read-back helper failed with return code {}.".format(returncode))
    if received != iso_size:
        raise Stop(
            "Read-back byte count mismatch: {} != {}.".format(received, iso_size)
        )

    actual = digest.hexdigest()
    log("ISO SHA-256: " + iso_hash)
    log("USB SHA-256: " + actual)
    if actual != iso_hash:
        raise Stop("USB read-back SHA-256 mismatch; reject this media.")

    log("Full ISO-sized read-back SHA-256: PASS")
    return actual



def write_report(data):
    data["finished_utc"] = utc_now()
    data["elapsed_seconds"] = round(time.monotonic() - STARTED, 3)
    data["log"] = str(LOG)
    data["commands"] = COMMANDS
    data["artifacts"] = ARTIFACTS

    # O_EXCL prevents reuse of a stale temporary file; O_NOFOLLOW prevents
    # symlink traversal. Atomic replacement publishes only a complete JSON.
    temporary = REPORT.with_name(REPORT.name + "." + uuid.uuid4().hex + ".part")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temporary, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise Stop("Unsafe temporary report file.")
        with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as output:
            json.dump(data, output, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(fd)
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(fd)

    os.replace(temporary, REPORT)
    directory_fd = os.open(WORK, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def require_environment():
    if sys.platform != "linux":
        raise Stop("Linux is required.")

    if os.geteuid() == 0:
        raise Stop(
            "Run as the normal desktop user, not as root."
        )

    required = (
        "lsblk",
        "findmnt",
        "dd",
        "gpg",
        "gpgv",
        "blockdev",
        "sync",
        "sudo",
    )

    missing = [
        name for name in required
        if not shutil.which(name)
    ]

    if missing:
        raise Stop(
            "Missing required executables: "
            + ", ".join(missing)
        )

    if not hasattr(os, "O_NOFOLLOW"):
        raise Stop(
            "This Python/Linux environment lacks O_NOFOLLOW."
        )

    if not Path("/sys/dev/block").is_dir():
        raise Stop(
            "Linux sysfs block-device topology is unavailable."
        )

    trusted_root_executable(
        sys.executable,
        "Python interpreter",
    )

    trusted_root_executable(
        shutil.which("dd"),
        "GNU dd",
    )


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Download, authenticate, write and read-back verify "
            "Fedora Xfce USB media."
        )
    )

    parser.add_argument(
        "--audit-only",
        action="store_true",
        help=(
            "download/authenticate ISO and inventory devices, "
            "but never write"
        ),
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "perform authenticated download, complete storage inventory, "
            "USB target selection and final revalidation; never authenticate "
            "sudo, open a target for writing, execute dd, or write USB"
        ),
    )

    options = parser.parse_args()

    if options.audit_only and options.dry_run:
        raise Stop("--audit-only and --dry-run are mutually exclusive.")

    ensure_workdir()

    global CURRENT_REPORT
    report = {
        "started_utc": utc_now(),
        "status": "INCOMPLETE",
        "minimum_fedora_release": MIN_RELEASE,
        "audit_only": options.audit_only,
        "dry_run": options.dry_run,
        "verification": {},
    }
    CURRENT_REPORT = report

    log("=" * 76)
    log("FEDORA XFCE VERIFIED USB BUILDER — AUDITED VERSION")
    log("Working directory: " + str(WORK))
    log("Evidence log: " + str(LOG))
    log("=" * 76)

    require_environment()

    release_info = discover_release()

    release = release_info["release"]

    report["release"] = release
    report["iso_url"] = release_info["iso_url"]
    report["checksum_url"] = release_info["checksum_url"]

    keyfile = download_atomic(
        KEY_URL,
        WORK / "fedora.gpg",
    )

    checksum = download_atomic(
        release_info["checksum_url"],
        WORK / release_info["checksum_name"],
    )

    expected_fingerprint = published_fingerprint(release)

    report["expected_signing_fingerprint"] = expected_fingerprint

    verified = WORK / (
        release_info["checksum_name"] + ".verified"
    )

    checksum_text = verify_signed_checksum(
        checksum,
        keyfile,
        verified,
        expected_fingerprint,
    )

    expected_hash = checksum_for_iso(
        checksum_text,
        release_info["iso_name"],
    )

    report["expected_iso_sha256"] = expected_hash

    iso = WORK / release_info["iso_name"]

    if iso.exists():
        iso_size, iso_hash = verified_existing_iso(
            iso,
            expected_hash,
        )

    else:
        download_atomic(
            release_info["iso_url"],
            iso,
        )

        iso_hash, iso_size = sha256_file(iso)

        if iso_hash != expected_hash:
            raise Stop(
                "Downloaded ISO SHA-256 does not match signed CHECKSUM."
            )

        log("Downloaded ISO SHA-256 verification: PASS")

    report["iso_path"] = str(iso)
    report["iso_size_bytes"] = iso_size
    report["iso_sha256"] = iso_hash

    report["verification"]["fedora_openpgp_signature"] = "PASS"
    report["verification"]["iso_sha256"] = "PASS"

    candidates, protected = storage_inventory()

    report["protected_major_minor"] = sorted(protected)

    if options.audit_only:
        report["status"] = "AUDIT_ONLY_PASS"

        report["candidate_devices"] = [
            identity_for(item)
            for item in candidates
        ]

        write_report(report)

        log("\nAUDIT-ONLY PASS — NO DEVICE WAS WRITTEN.")
        log("Verified ISO: " + str(iso))
        log("JSON report: " + str(REPORT))

        return

    if not candidates:
        raise Stop(
            "No safe target candidates; audit stopped before sudo or write."
        )

    identity = choose_target(
        candidates,
        iso_size,
        dry_run=options.dry_run,
    )

    report["target"] = identity

    # USB_DRY_RUN_EXECUTION_BOUNDARY_V1
    #
    # This branch deliberately occurs before:
    #   - sudo -v
    #   - privileged helper invocation
    #   - target O_WRONLY open
    #   - dd write
    #   - blockdev flush
    #   - sync
    #   - target read-back
    #
    # revalidate() uses inventory, sysfs, aliases and dependency checks.
    # It does not open the target block device.
    if options.dry_run:
        log("\n===== DRY-RUN FINAL REVALIDATION =====")

        revalidate(
            identity,
            iso_size,
        )

        report["status"] = "DRY_RUN_PASS"
        report["dry_run_plan"] = {
            "target_alias": identity["alias"],
            "device_path": identity["device_path"],
            "major_minor": identity["major_minor"],
            "model": identity["model"],
            "serial": identity["serial"],
            "wwn": identity["wwn"],
            "target_capacity_bytes": identity["size"],
            "iso_path": str(iso),
            "iso_size_bytes": iso_size,
            "iso_sha256": iso_hash,
            "planned_write": {
                "program": "GNU dd",
                "input": str(iso),
                "block_size": "4M",
                "status": "progress",
                "conversion": "fsync",
            },
            "planned_readback": {
                "program": "GNU dd",
                "byte_count": iso_size,
                "block_size": "4M",
                "verification": "SHA-256 against authenticated ISO",
            },
            "executed": False,
        }
        report["verification"]["target_revalidation"] = "PASS"
        report["verification"]["write_execution"] = "NOT EXECUTED -- DRY RUN"
        report["verification"]["readback_execution"] = "NOT EXECUTED -- DRY RUN"

        write_report(report)

        log("\n" + "=" * 76)
        log("DRY-RUN PASS — ALL NON-DESTRUCTIVE WORKFLOW STEPS COMPLETED")
        log("Authenticated Fedora release: {}".format(release))
        log("Verified ISO: " + str(iso))
        log("ISO SHA-256: " + iso_hash)
        log("Selected USB alias: " + identity["alias"])
        log("Selected USB identity: " + identity["major_minor"])
        log("Target capacity: {:,} bytes".format(identity["size"]))
        log("Final target revalidation: PASS")
        log("sudo authentication: NOT REQUESTED")
        log("dd write: NOT EXECUTED")
        log("block-device flush: NOT EXECUTED")
        log("USB read-back: NOT EXECUTED")
        log("USB writes: NONE")
        log("Evidence log: " + str(LOG))
        log("JSON report: " + str(REPORT))
        log("=" * 76)

        return

    returncode = run_live([
        "sudo",
        "-v",
    ])

    if returncode != 0:
        raise Stop(
            "sudo authentication failed ({}).".format(
                returncode
            )
        )

    revalidate(
        identity,
        iso_size,
    )

    log(
        "\nClose file managers and applications using the USB."
    )

    log(
        "Do not disconnect the USB during write or read-back."
    )

    if input(
        "\nType exactly START VERIFIED USB WRITE: "
    ).strip() != "START VERIFIED USB WRITE":
        raise Stop(
            "Final operator authorization declined."
        )

    revalidate(
        identity,
        iso_size,
    )

    write_device(
        identity,
        iso,
        iso_size,
        iso_hash,
    )

    report["verification"]["dd_write"] = "PASS"

    readback_hash = readback_device(
        identity,
        iso_size,
        iso_hash,
    )

    report["usb_readback_sha256"] = readback_hash

    report["verification"]["usb_readback_sha256"] = "PASS"

    report["status"] = "SUCCESS"

    write_report(report)

    log("\n" + "=" * 76)
    log("SUCCESS — FEDORA XFCE USB WRITTEN AND READ-BACK VERIFIED")
    log("Release: Fedora Xfce {}".format(release))
    log(
        "Device: {} ({}, serial {})".format(
            identity["path"],
            identity["model"],
            identity["serial"],
        )
    )
    log("ISO SHA-256: " + iso_hash)
    log("USB SHA-256: " + readback_hash)
    log("Evidence log: " + str(LOG))
    log("JSON report: " + str(REPORT))
    log("Safely eject the device before disconnecting it.")
    log("No installation or reboot was initiated.")


def helper_entry(args):
    try:
        device_helper(args)

    except Exception as error:
        print(
            "PRIVILEGED HELPER FAILURE: " + str(error),
            file=sys.stderr,
            flush=True,
        )

        raise SystemExit(2)


if __name__ == "__main__":
    if (
        len(sys.argv) > 1
        and sys.argv[1] == "--_device-helper"
    ):
        helper_entry(sys.argv[2:])

    else:
        try:
            main()

        except KeyboardInterrupt:
            log(
                "\nINTERRUPTED. If writing had started, "
                "the USB is incomplete."
            )

            raise SystemExit(2)

        except Exception as error:
            log("\nFAILURE: " + str(error))

            log(
                "No further destructive operation will be attempted."
            )

            try:
                if WORK.is_dir() and not WORK.is_symlink():
                    failure = {
                        "status": "FAILED",
                        "failure": str(error),
                        "timestamp_utc": utc_now(),
                        "log": str(LOG),
                        "commands": COMMANDS,
                        "artifacts": ARTIFACTS,
                    }

                    with REPORT.open(
                        "w",
                        encoding="utf-8",
                    ) as output:
                        json.dump(
                            failure,
                            output,
                            indent=2,
                            sort_keys=True,
                        )

                        output.write("\n")

            except Exception as report_error:
                print(
                    "Could not write failure report: "
                    + str(report_error),
                    flush=True,
                )

            raise SystemExit(2)
