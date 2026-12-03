FEDORA 45 XFCE VERIFIED USB BUILDER AND DUAL-PLANE EXPLAINER
================================================================

OVERVIEW
This repository provides:
1. fedora_xfce_usb.py — fail-closed Fedora 45 Xfce Live USB builder.
2. index.html — static GitHub Pages explainer with embedded manual steps,
   step gates, and automatic Docker backend detection.
3. docker_backend_server.py + Dockerfile — local Docker/localhost backend
   on 127.0.0.1:8745 with /api/status, /api/logs, /api/iso/inspect, /api/dd/start.
4. .github/workflows/pages.yml — actions/configure-pages@v5,
   actions/upload-pages-artifact@v4, actions/deploy-pages@v4.

DOCKER BACKEND (AUTOMATED BY THE BUILD SCRIPT)
The build script starts docker.service, builds fedora-usb-backend:local,
runs it detached with --network host, and probes /api/status before
opening the browser. Manual equivalent if the script is not used:

  sudo systemctl enable --now docker
  docker info
  docker build -t fedora-usb-backend:local .
  docker run -d --name fedora-usb-backend --network host --privileged \
    -v /home/owner/Documents/6b1054c5-5294-83ea-83ee-402242860c73/repo:/workspace \
    -v /dev:/dev \
    -e BIND_HOST=127.0.0.1 -e PORT=8745 -e WORKSPACE_DIR=/workspace \
    fedora-usb-backend:local
  curl -fsS http://127.0.0.1:8745/api/status | python3 -m json.tool

BROWSER LOCAL NETWORK ACCESS
Chrome 142+ requires targetAddressSpace: 'loopback' in fetch() when a
public HTTPS page talks to http://127.0.0.1. The explainer already sets
this. If the pill still says "Static", check chrome://settings/content/
localNetwork and allow loopback for the Pages origin.

SAFETY WARNING
dd overwrites the whole target block device. Unmount mounted partitions
first (e.g. udisksctl unmount -b /dev/sdc1) and confirm before writing.

REFERENCES
- Docker systemd: https://docs.docker.com/config/daemon/systemd/
- GitHub Pages API: https://docs.github.com/en/rest/pages/pages
- Chrome Local Network Access:
  https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access
- dd(1) & open(2): https://man7.org/linux/man-pages/man1/dd.1.html
