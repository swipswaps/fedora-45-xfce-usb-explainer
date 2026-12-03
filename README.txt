FEDORA 45 XFCE VERIFIED USB BUILDER AND DUAL-PLANE EXPLAINER
================================================================

OVERVIEW
This repository provides:
1. fedora_xfce_usb.py: Fail-closed Fedora 45 Xfce Live USB builder with
   OpenPGP CHECKSUM verification, mount checks, /dev/disk/by-id/usb-*
   resolution, O_EXCL locking, and dd handoff.
2. index.html: GitHub Pages explainer with wrapped code/hash boxes,
   interactive device classification checks, embedded Steps A-D with copy
   buttons and step-gate checkboxes (0/4 to 4/4), non-booting Thunar-mounted
   USB diagnostics, and automatic Docker backend detection on
   http://127.0.0.1:8745.
3. docker_backend_server.py, Dockerfile, and .dockerignore: Local Docker
   service on 127.0.0.1:8745 with CORS and Private Network Access headers,
   ISO inspection/hashing, USB device & boot-readiness diagnostics, and
   gated dd streaming/cancellation.
4. .github/workflows/pages.yml: GitHub Actions workflow using
   actions/configure-pages@v5, actions/upload-pages-artifact@v4, and
   actions/deploy-pages@v4.

NON-BOOTING THUNAR-MOUNTED USB ("Fedora Xfce-Live-45") DIAGNOSTICS
If a dd-written USB appears and mounts in Thunar as "Fedora Xfce-Live-45"
but fails to boot:
1. Unmount any Thunar auto-mounted partition before re-writing or auditing
   (for example udisksctl unmount -b /dev/sdb1 or umount).
2. Confirm the exact whole-disk device dynamically via lsblk and
   /dev/disk/by-id/usb-* (do not guess sdc vs sdb).
3. Ensure dd uses conv=fsync and run sync so all blocks hit physical flash.
4. In firmware/UEFI boot settings, select the USB drive's UEFI boot entry
   (or toggle CSM/Secure Boot if needed) rather than an internal drive.

MANUAL STEPS A-D (ALSO EMBEDDED IN index.html)
Step A:
  cd /home/owner/Documents/6b1054c5-5294-83ea-83ee-402242860c73/repo
  sudo systemctl start docker.service
  for i in 1 2 3 4 5 6 7 8 9 10 12; do sudo docker info >/dev/null && break; sleep 1; done
  sudo docker info --format 'ServerVersion={{.ServerVersion}} Driver={{.Driver}}'

Step B:
  sudo docker build -t fedora-usb-backend:local .
  sudo docker run --rm --privileged --network host \
    -v /home/owner/Documents/6b1054c5-5294-83ea-83ee-402242860c73/repo:/workspace \
    -v /dev:/dev \
    -e BIND_HOST=127.0.0.1 \
    -e PORT=8745 \
    -e WORKSPACE_DIR=/workspace \
    fedora-usb-backend:local

Step C:
  curl -sS -i -H "Access-Control-Request-Private-Network: true" -X OPTIONS http://127.0.0.1:8745/api/status
  curl -sS http://127.0.0.1:8745/api/status | python3 -m json.tool
  xdg-open "https://swipswaps.github.io/fedora-45-xfce-usb-explainer/"

Step D:
  lsblk -o NAME,PATH,SIZE,TRAN,MODEL,FSTYPE,LABEL,MOUNTPOINTS
  ls -l /dev/disk/by-id/usb-*

SAFETY WARNING
Writing an ISO image with dd overwrites all data on the target block device.
Always verify the target USB drive, unmount mounted partitions first, and
explicitly confirm before starting any write operation.
