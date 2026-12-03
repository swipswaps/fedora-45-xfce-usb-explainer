FEDORA 45 XFCE VERIFIED USB BUILDER AND DUAL-PLANE EXPLAINER
================================================================

OVERVIEW
This repository provides:
1. fedora_xfce_usb.py: Fail-closed Fedora 45 Xfce Live USB builder with
   OpenPGP CHECKSUM verification, lsblk/findmnt mount checks,
   /dev/disk/by-id/usb-* resolution, O_EXCL locking, and dd handoff.
2. index.html: Static GitHub Pages explainer with wrapped code/hash boxes,
   interactive device classification checks, embedded manual step-by-step
   commands with copy buttons and step verification checks, and automatic
   local Docker backend detection on http://127.0.0.1:8745.
3. docker_backend_server.py and Dockerfile: Local Docker/localhost service
   exposing /api/status, /api/logs, /api/iso/inspect, and /api/dd/start
   with CORS and Private Network Access headers.
4. .github/workflows/pages.yml: GitHub Actions workflow using
   actions/configure-pages@v5, actions/upload-pages-artifact@v4, and
   actions/deploy-pages@v4.

EMBEDDED MANUAL & GUIDED WORKFLOW (ALSO SHOWN IN index.html)
Step 1 - Start Docker daemon and verify daemon status:
  sudo systemctl start docker.service
  docker info --format 'ServerVersion={{.ServerVersion}} Driver={{.Driver}}'

Step 2 - Build and run local Docker backend on 127.0.0.1:8745:
  docker build -t fedora-usb-backend:local .
  docker run --rm --privileged --network host \
    -v /home/owner/Documents/6b1054c5-5294-83ea-83ee-402242860c73/repo:/workspace \
    -v /dev:/dev \
    -e BIND_HOST=127.0.0.1 \
    -e PORT=8745 \
    -e WORKSPACE_DIR=/workspace \
    fedora-usb-backend:local

Step 3 - Probe /api/status before opening the browser:
  curl -sS -i -H "Access-Control-Request-Private-Network: true" -X OPTIONS http://127.0.0.1:8745/api/status
  curl -sS http://127.0.0.1:8745/api/status

Step 4 - Launch GitHub Pages site via xdg-open:
  xdg-open "https://swipswaps.github.io/fedora-45-xfce-usb-explainer/"

Step 5 - Audit block devices and unmount mounted USB partitions before writing:
  lsblk -o NAME,PATH,SIZE,TRAN,MODEL,MOUNTPOINTS /dev/sda /dev/sdc
  udisksctl unmount -b /dev/sdc1

DESTRUCTIVE WRITE WARNING
Writing an ISO image with dd overwrites all data on the target block device.
Always verify the target USB drive, unmount active partitions first, and
explicitly confirm before starting any write operation.

VERIFIED REFERENCES
- Docker Engine & Dockerfile: https://docs.docker.com/reference/dockerfile/
- GitHub CLI gh repo create: https://cli.github.com/manual/gh_repo_create
- GitHub REST API Pages: https://docs.github.com/rest/pages
- Linux dd(1) & open(2): https://man7.org/linux/man-pages/man1/dd.1.html
- WICG Private Network Access: https://wicg.github.io/private-network-access/
