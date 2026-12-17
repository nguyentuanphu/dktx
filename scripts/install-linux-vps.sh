#!/usr/bin/env bash
set -euo pipefail

# Automated single-node Linux VPS installer for dktx Control Plane behind Tailscale HTTPS.
# Run inside the dktx project directory: sudo bash scripts/install-linux-vps.sh
# Automatically installs Node.js 24 LTS and Caddy (on Ubuntu/Debian/Oracle Linux) when missing,
# detects your Tailscale *.ts.net MagicDNS hostname & 100.64.x.y IP, configures systemd + private Caddy HTTPS.

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "Please run as root (e.g. sudo bash scripts/install-linux-vps.sh)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="${DKTX_INSTALL_DIR:-/opt/dktx}"
DATA_DIR="${DKTX_DATA_DIR:-/var/lib/dktx}"
ENV_DIR="/etc/dktx"
ENV_FILE="$ENV_DIR/dktx.env"
PORT="${PORT:-3001}"
SKIP_PKG_INSTALL="${DKTX_SKIP_PKG_INSTALL:-0}"

OS_ID=""
OS_LIKE=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-}"
  OS_LIKE="${ID_LIKE:-}"
fi

install_node24_if_needed() {
  local need_node=0
  if ! command -v node >/dev/null 2>&1; then
    need_node=1
  else
    local major
    major="$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)"
    if [ "$major" -lt 24 ]; then
      need_node=1
    fi
  fi

  if [ "$need_node" -eq 0 ]; then
    return 0
  fi
  if [ "$SKIP_PKG_INSTALL" = "1" ]; then
    echo "Node.js >= 24.0.0 is required and DKTX_SKIP_PKG_INSTALL=1 was set." >&2
    exit 1
  fi

  echo "Installing Node.js 24 LTS automatically..."
  if [ "$OS_ID" = "ubuntu" ] || [ "$OS_ID" = "debian" ] || echo "$OS_LIKE" | grep -qi "debian"; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y ca-certificates curl gnupg
    curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
    apt-get install -y nodejs
  elif [ "$OS_ID" = "ol" ] || [ "$OS_ID" = "rhel" ] || [ "$OS_ID" = "rocky" ] || [ "$OS_ID" = "almalinux" ] || echo "$OS_LIKE" | grep -qiE "rhel|fedora"; then
    curl -fsSL https://rpm.nodesource.com/setup_24.x | bash -
    dnf install -y nodejs
  else
    echo "Unsupported OS '$OS_ID' for automatic Node.js 24 install. Install Node.js >= 24 manually and re-run." >&2
    exit 1
  fi
}

install_caddy_if_needed() {
  if command -v caddy >/dev/null 2>&1 || [ "$SKIP_PKG_INSTALL" = "1" ]; then
    return 0
  fi

  echo "Installing Caddy (for automatic Tailscale *.ts.net HTTPS certificates)..."
  if [ "$OS_ID" = "ubuntu" ] || [ "$OS_ID" = "debian" ] || echo "$OS_LIKE" | grep -qi "debian"; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl || true
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -y
    apt-get install -y caddy
  elif [ "$OS_ID" = "ol" ] || [ "$OS_ID" = "rhel" ] || [ "$OS_ID" = "rocky" ] || [ "$OS_ID" = "almalinux" ]; then
    dnf install -y 'dnf-command(copr)' || true
    dnf copr enable -y @caddy/caddy || true
    dnf install -y caddy || echo "Optional Caddy install failed; configure nginx with 'tailscale cert' manually." >&2
  fi
}

install_node24_if_needed
install_caddy_if_needed

TS_DNS=""
TS_IP=""
if command -v tailscale >/dev/null 2>&1; then
  TS_JSON="$(tailscale status --json 2>/dev/null || true)"
  if [ -n "$TS_JSON" ]; then
    TS_DNS="$(printf '%s' "$TS_JSON" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const n=(d?.Self?.DNSName||'').replace(/\.$/,''); console.log(n);" 2>/dev/null || true)"
    TS_IP="$(printf '%s' "$TS_JSON" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const ips=d?.Self?.TailscaleIPs||[]; console.log(ips.find(ip=>/^\d+\.\d+\.\d+\.\d+$/.test(ip))||'');" 2>/dev/null || true)"
  fi
fi

TS_DNS="${DKTX_RP_ID:-$TS_DNS}"
if [ -z "$TS_DNS" ] || [ -z "$TS_IP" ]; then
  echo "Tailscale is not connected on this VPS yet (run 'sudo tailscale up' first and enable MagicDNS in Tailscale Admin Console)." >&2
  exit 1
fi

if ! id -u dktx >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin dktx
fi

if [ "$SOURCE_DIR" != "$INSTALL_DIR" ]; then
  mkdir -p "$INSTALL_DIR"
  tar -C "$SOURCE_DIR" --exclude='./node_modules' --exclude='./.git' --exclude='./data' -cf - . | tar -C "$INSTALL_DIR" -xf -
fi

cd "$INSTALL_DIR"
if [ -f "$INSTALL_DIR/apps/server/dist/src/index.js" ] && [ -f "$INSTALL_DIR/apps/web/dist/index.html" ] && [ ! -f "$INSTALL_DIR/apps/web/src/App.tsx" ]; then
  npm ci --omit=dev --no-audit --no-fund
else
  npm ci --no-audit --no-fund
  npm run build
fi

mkdir -p "$DATA_DIR" "$ENV_DIR"
chown -R dktx:dktx "$DATA_DIR" "$INSTALL_DIR"
chmod 700 "$DATA_DIR" "$ENV_DIR"

if [ ! -f "$ENV_FILE" ]; then
  cat >"$ENV_FILE" <<EOF
HOST=127.0.0.1
PORT=$PORT
NODE_ENV=production
DKTX_DATA_DIR=$DATA_DIR
DKTX_MASTER_KEY_PATH=$DATA_DIR/master.key
DKTX_RP_ID=$TS_DNS
DKTX_RP_ORIGIN=https://$TS_DNS
DKTX_COOKIE_SECURE=true
EOF
  chmod 600 "$ENV_FILE"
fi

cat >/etc/systemd/system/dktx.service <<EOF
[Unit]
Description=dktx Multi-Account OCI & Private Fleet Control Plane
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
User=dktx
Group=dktx
WorkingDirectory=$INSTALL_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$(command -v node) $INSTALL_DIR/apps/server/dist/src/index.js
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now dktx.service

if command -v caddy >/dev/null 2>&1; then
  mkdir -p /etc/caddy
  if id -u caddy >/dev/null 2>&1; then
    tailscale set --operator=caddy 2>/dev/null || true
  fi
  CADDY_SNIPPET="/etc/caddy/dktx.caddy"
  cat >"$CADDY_SNIPPET" <<EOF
https://$TS_DNS {
  bind $TS_IP

  header {
    Strict-Transport-Security "max-age=31536000; includeSubDomains"
    X-Content-Type-Options "nosniff"
    X-Frame-Options "DENY"
    Referrer-Policy "no-referrer"
  }

  reverse_proxy 127.0.0.1:$PORT
}
EOF
  touch /etc/caddy/Caddyfile
  if ! grep -q "import /etc/caddy/dktx.caddy" /etc/caddy/Caddyfile 2>/dev/null; then
    printf '\nimport /etc/caddy/dktx.caddy\n' >> /etc/caddy/Caddyfile
  fi
  systemctl enable --now caddy || true
  systemctl reload caddy || systemctl restart caddy || true
fi

sleep 1
curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null
echo ""
echo "=== dktx installed and running ==="
echo "Local backend: http://127.0.0.1:$PORT"
echo "Tailscale URL: https://$TS_DNS (bound strictly to Tailscale IP $TS_IP)"
