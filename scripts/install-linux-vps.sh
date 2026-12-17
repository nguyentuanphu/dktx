#!/usr/bin/env bash
set -euo pipefail

# Automated single-node Linux VPS installer for dktx Control Plane behind Tailscale HTTPS.
# Run inside the dktx project directory: sudo bash scripts/install-linux-vps.sh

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

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js >= 24 is required. Install Node.js 24 LTS first, then re-run this script." >&2
  exit 1
fi

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]")"
if [ "$NODE_MAJOR" -lt 24 ]; then
  echo "Detected Node.js v$(node -v). dktx requires Node.js >= 24.0.0." >&2
  exit 1
fi

TS_DNS=""
TS_IP=""
if command -v tailscale >/dev/null 2>&1; then
  TS_JSON="$(tailscale status --json 2>/dev/null || true)"
  if [ -n "$TS_JSON" ]; then
    TS_DNS="$(printf '%s' "$TS_JSON" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const n=(d?.Self?.DNSName||'').replace(/\.$/,''); console.log(n);" 2>/dev/null || true)"
    TS_IP="$(printf '%s' "$TS_JSON" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const ips=d?.Self?.TailscaleIPs||[]; console.log(ips.find(ip=>ip.includes('.'))||'');" 2>/dev/null || true)"
  fi
fi

TS_DNS="${DKTX_RP_ID:-$TS_DNS}"
if [ -z "$TS_DNS" ] || [ -z "$TS_IP" ]; then
  echo "Tailscale is not connected on this VPS yet (run 'sudo tailscale up' first), or supply DKTX_RP_ID=<host>.<tailnet>.ts.net." >&2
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
npm ci
npm run build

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
  if ! grep -q "import /etc/caddy/dktx.caddy" /etc/caddy/Caddyfile 2>/dev/null; then
    printf '\nimport /etc/caddy/dktx.caddy\n' >> /etc/caddy/Caddyfile
  fi
  systemctl reload caddy || systemctl restart caddy || true
fi

sleep 1
curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null
echo ""
echo "=== dktx installed and running ==="
echo "Local backend: http://127.0.0.1:$PORT"
echo "Tailscale URL: https://$TS_DNS (bound only to Tailscale IP $TS_IP if Caddy is running)"
