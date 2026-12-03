FEDORA 45 XFCE VERIFIED USB BUILDER AND DUAL-PLANE EXPLAINER
================================================================

OVERVIEW
This repository provides:
1. fedora_xfce_usb.py: Fail-closed Fedora 45 Xfce Live USB imaging tool with
   OpenPGP CHECKSUM verification, lsblk/findmnt mount checks,
   /dev/disk/by-id/usb-* resolution, O_EXCL locking, and dd handoff.
2. index.html: Static GitHub Pages explainer with wrapped code/hash boxes,
   interactive device classification checks, guided Fedora 45 or custom .iso
   workflow steps, and automatic local Docker backend detection.
3. docker_backend_server.py and Dockerfile: Optional local Docker backend
   bound to 127.0.0.1:8745 with CORS and Private Network Access support.
   It inspects local/remote .iso sources, computes SHA-256 hashes with live
   progress, audits block devices, and runs explicit user-confirmed dd jobs
   with full live status and log streaming.
4. .github/workflows/pages.yml: GitHub Actions workflow using
   actions/configure-pages@v5, actions/upload-pages-artifact@v4, and
   actions/deploy-pages@v4.

RUNNING THE DUAL-PLANE EXPLAINER
- Static GitHub Pages: Open the deployed GitHub Pages URL or serve locally
  with: python3 -m http.server 8080
- Optional Docker Backend (read-only audit + explicit guided dd):
  docker build -t fedora-usb-backend:local .
  docker run --rm --privileged --network host \
    -v /home/owner/Documents/6b1054c5-5294-83ea-83ee-402242860c73/repo:/workspace \
    -v /dev:/dev \
    fedora-usb-backend:local
  Note: --privileged and /dev mount are only needed when running guided dd
  writes inside the container; for read-only inspection alone, omit --privileged
  and /dev and mount only the workspace directory.

SAFETY WARNING
Writing an ISO image with dd overwrites all data on the target block device.
Always verify the target USB drive, unmount mounted partitions first (for
example: udisksctl unmount -b /dev/sdc1), and confirm before writing.

VERIFIED REFERENCES
- Docker Engine & Dockerfile: https://docs.docker.com/reference/dockerfile/
- GitHub CLI gh repo create: https://cli.github.com/manual/gh_repo_create
- GitHub REST API Pages: https://docs.github.com/rest/pages
- Linux dd(1) & open(2): https://man7.org/linux/man-pages/man1/dd.1.html
- WICG Private Network Access: https://wicg.github.io/private-network-access/
