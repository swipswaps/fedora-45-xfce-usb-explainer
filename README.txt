FEDORA 45 XFCE VERIFIED USB BUILDER AND GITHUB PAGES EXPLAINER
================================================================

OVERVIEW
This repository pairs a fail-closed Fedora 45 Xfce Live USB builder and test
suite with a dual-plane static GitHub Pages explainer and optional local
read-only audit server.

FILES IN THIS REPOSITORY
- fedora_xfce_usb.py: Verifies Fedora GPG signing keys and CHECKSUMs, audits
  block devices with lsblk and findmnt, enforces /dev/disk/by-id/usb-*
  resolution and O_EXCL locking, and hands off to dd only after checks pass.
- index.html: Self-contained static GitHub Pages explainer with interactive
  device-gate simulation and optional local audit bridge auto-detection.
- local_audit_server.py: Optional read-only HTTP bridge bound strictly to
  127.0.0.1:8745 that serves JSON audit logs with Private Network Access
  headers without performing any disk writes or privileged commands.
- requirements.txt: Documents standard-library Python runtime requirements.
- .github/workflows/pages.yml: GitHub Actions workflow using
  actions/configure-pages@v5, actions/upload-pages-artifact@v4, and
  actions/deploy-pages@v4 to publish the static site to GitHub Pages.

LOCAL USAGE
1. Preview the static explainer locally:
   python3 -m http.server 8080
2. Optionally run the read-only local JSON audit bridge in a second terminal:
   python3 local_audit_server.py
3. Run audit-only mode on the USB builder (never writes to disks):
   python3 fedora_xfce_usb.py --audit-only
4. Before any real USB write, unmount mounted partitions on the target USB
   drive and confirm the exact whole-disk /dev/disk/by-id/usb-* symlink.

VERIFIED REFERENCES
- GitHub CLI gh repo create: https://cli.github.com/manual/gh_repo_create
- GitHub REST API Pages: https://docs.github.com/rest/pages
- Fedora Security & Keys: https://fedoraproject.org/en/security/
- Linux open(2) man page: https://man7.org/linux/man-pages/man2/open.2.html
