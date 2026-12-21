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
KEYS_DIR="$ENV_DIR/keys"
MASTER_KEY_FILE="$KEYS_DIR/master.key"
SETUP_TOKEN_FILE="$KEYS_DIR/bootstrap.token"
ENV_FILE="$ENV_DIR/dktx.env"
CADDY_CERT_DIR="/etc/caddy/certs"
PINNED_NODE_VERSION="v24.24.0"
PINNED_NODE_SHA256_X64="e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17"
PINNED_NODE_SHA256_ARM64="1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31"
export PATH="/usr/local/bin:$PATH"
PORT="${PORT:-3001}"
SKIP_PKG_INSTALL="${DKTX_SKIP_PKG_INSTALL:-0}"
FORCE_PINNED_NODE="${DKTX_FORCE_PINNED_NODE:-0}"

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

  echo "Installing Node.js 24 LTS without unverified pipe-to-shell scripts..."
  if [ "$OS_ID" = "ubuntu" ] || [ "$OS_ID" = "debian" ] || echo "$OS_LIKE" | grep -qi "debian"; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y ca-certificates curl xz-utils tar
    if [ "$FORCE_PINNED_NODE" != "1" ]; then
      local distro_ver
      distro_ver="$(apt-cache policy nodejs 2>/dev/null | awk '/Candidate:/ {print $2; exit}' | sed 's/^[0-9]*://' | cut -d. -f1 || true)"
      if [ -n "$distro_ver" ] && [ "$distro_ver" -ge 24 ] 2>/dev/null; then
        apt-get install -y nodejs
        return 0
      fi
    fi
  elif [ "$OS_ID" = "ol" ] || [ "$OS_ID" = "rhel" ] || [ "$OS_ID" = "rocky" ] || [ "$OS_ID" = "almalinux" ] || echo "$OS_LIKE" | grep -qiE "rhel|fedora"; then
    local rpm_pkgs="ca-certificates xz tar shadow-utils"
    if ! command -v curl >/dev/null 2>&1; then
      rpm_pkgs="$rpm_pkgs curl-minimal"
    fi
    # shellcheck disable=SC2086
    dnf install -y $rpm_pkgs
    if [ "$FORCE_PINNED_NODE" != "1" ]; then
      local rpm_ver
      rpm_ver="$(dnf -q list available nodejs 2>/dev/null | awk 'NR>1 && $1 ~ /^nodejs\./ {print $2; exit}' | cut -d: -f2 | cut -d. -f1 || true)"
      if [ -n "$rpm_ver" ] && [ "$rpm_ver" -ge 24 ] 2>/dev/null; then
        dnf install -y nodejs
        return 0
      fi
    fi
  else
    echo "Unsupported OS '$OS_ID' for automatic Node.js 24 package checks. Install Node.js >= 24 manually and re-run." >&2
    exit 1
  fi

  local machine node_arch expected_sha256 tarball tmp_node node_base
  machine="$(uname -m)"
  case "$machine" in
    x86_64|amd64)
      node_arch="x64"
      expected_sha256="$PINNED_NODE_SHA256_X64"
      ;;
    aarch64|arm64)
      node_arch="arm64"
      expected_sha256="$PINNED_NODE_SHA256_ARM64"
      ;;
    *)
      echo "Unsupported CPU architecture '$machine' for pinned Node.js ${PINNED_NODE_VERSION}." >&2
      exit 1
      ;;
  esac

  tarball="node-${PINNED_NODE_VERSION}-linux-${node_arch}.tar.xz"
  tmp_node="$(mktemp -d)"
  trap 'rm -rf "$tmp_node"' RETURN
  curl -fsSL "https://nodejs.org/dist/${PINNED_NODE_VERSION}/${tarball}" -o "$tmp_node/$tarball"
  printf '%s  %s/%s\n' "$expected_sha256" "$tmp_node" "$tarball" | sha256sum -c -
  mkdir -p /usr/local/lib/nodejs
  tar -C /usr/local/lib/nodejs -xJf "$tmp_node/$tarball"
  node_base="/usr/local/lib/nodejs/node-${PINNED_NODE_VERSION}-linux-${node_arch}"
  ln -sf "$node_base/bin/node" /usr/local/bin/node
  ln -sf "$node_base/bin/npm" /usr/local/bin/npm
  ln -sf "$node_base/bin/npx" /usr/local/bin/npx
  if [ -x "$node_base/bin/corepack" ]; then
    ln -sf "$node_base/bin/corepack" /usr/local/bin/corepack
  fi
  export PATH="/usr/local/bin:$PATH"
  hash -r
}

install_caddy_if_needed() {
  if command -v caddy >/dev/null 2>&1 || [ "$SKIP_PKG_INSTALL" = "1" ]; then
    return 0
  fi

  echo "Installing Caddy (for automatic Tailscale *.ts.net HTTPS certificates)..."
  if [ "$OS_ID" = "ubuntu" ] || [ "$OS_ID" = "debian" ] || echo "$OS_LIKE" | grep -qi "debian"; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl gnupg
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
  rm -rf "$INSTALL_DIR/packages/shared/dist" "$INSTALL_DIR/apps/server/dist" "$INSTALL_DIR/apps/web/dist" "$INSTALL_DIR/node_modules"
  if [ -f "$SOURCE_DIR/apps/server/dist/src/index.js" ] && [ -f "$SOURCE_DIR/apps/web/dist/index.html" ] && [ -d "$SOURCE_DIR/node_modules/@dktx/shared" ]; then
    tar -C "$SOURCE_DIR" --exclude='./.git' --exclude='./data' -cf - . | tar -C "$INSTALL_DIR" -xf -
  else
    tar -C "$SOURCE_DIR" --exclude='./node_modules' --exclude='./.git' --exclude='./data' -cf - . | tar -C "$INSTALL_DIR" -xf -
  fi
fi

cd "$INSTALL_DIR"
if [ -f "$INSTALL_DIR/apps/server/dist/src/index.js" ] && [ -f "$INSTALL_DIR/apps/web/dist/index.html" ] && [ -d "$INSTALL_DIR/node_modules/@dktx/shared" ]; then
  echo "Using prebuilt artifacts and bundled production node_modules (skipping npm ci)."
elif [ -f "$INSTALL_DIR/apps/server/dist/src/index.js" ] && [ -f "$INSTALL_DIR/apps/web/dist/index.html" ] && [ ! -f "$INSTALL_DIR/apps/web/src/App.tsx" ]; then
  npm ci --omit=dev --no-audit --no-fund
else
  npm ci --no-audit --no-fund
  npm run build
fi

# Keep master.key in $KEYS_DIR (kept apart from $DATA_DIR) so backing up or copying
# the data folder alone does not include the encrypted vault key.
# /etc/dktx ($ENV_DIR) is 0750 root:dktx so User=dktx can traverse into $KEYS_DIR (0700 dktx:dktx)
# while dktx.env stays 0600 root:root.
mkdir -p "$DATA_DIR" "$ENV_DIR" "$KEYS_DIR"
chown root:dktx "$ENV_DIR"
chmod 750 "$ENV_DIR"
chown -R dktx:dktx "$DATA_DIR" "$INSTALL_DIR" "$KEYS_DIR"
chmod 700 "$DATA_DIR" "$KEYS_DIR"

if [ ! -f "$MASTER_KEY_FILE" ]; then
  (
    umask 077
    node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64') + '\n')" >"$MASTER_KEY_FILE"
  )
fi
chown dktx:dktx "$MASTER_KEY_FILE"
chmod 600 "$MASTER_KEY_FILE"

if [ ! -f "$ENV_FILE" ]; then
  cat >"$ENV_FILE" <<EOF
HOST=127.0.0.1
PORT=$PORT
NODE_ENV=production
DKTX_DATA_DIR=$DATA_DIR
DKTX_MASTER_KEY_PATH=$MASTER_KEY_FILE
DKTX_SETUP_TOKEN_PATH=$SETUP_TOKEN_FILE
DKTX_RP_ID=$TS_DNS
DKTX_RP_ORIGIN=https://$TS_DNS
DKTX_COOKIE_SECURE=true
EOF
  chown root:root "$ENV_FILE"
  chmod 600 "$ENV_FILE"
fi

NODE_BIN="$(command -v node)"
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
ExecStart=$NODE_BIN $INSTALL_DIR/apps/server/dist/src/index.js
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=$DATA_DIR $KEYS_DIR

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable dktx.service
systemctl restart dktx.service

if command -v caddy >/dev/null 2>&1; then
  mkdir -p /etc/caddy "$CADDY_CERT_DIR"
  if getent group caddy >/dev/null 2>&1; then
    chown root:caddy "$CADDY_CERT_DIR"
  fi
  chmod 750 "$CADDY_CERT_DIR"

  CADDY_CERT_FILE="$CADDY_CERT_DIR/$TS_DNS.crt"
  CADDY_KEY_FILE="$CADDY_CERT_DIR/$TS_DNS.key"
  tailscale cert --cert-file "$CADDY_CERT_FILE" --key-file "$CADDY_KEY_FILE" "$TS_DNS"
  if getent group caddy >/dev/null 2>&1; then
    chown root:caddy "$CADDY_CERT_FILE" "$CADDY_KEY_FILE"
  fi
  chmod 644 "$CADDY_CERT_FILE"
  chmod 640 "$CADDY_KEY_FILE"

  cat >/etc/systemd/system/dktx-tailscale-cert.service <<EOF
[Unit]
Description=Renew Tailscale TLS certificate for Caddy (without granting Tailscale operator privileges)
After=tailscaled.service

[Service]
Type=oneshot
ExecStart=/usr/bin/tailscale cert --cert-file $CADDY_CERT_FILE --key-file $CADDY_KEY_FILE $TS_DNS
ExecStartPost=/bin/chmod 644 $CADDY_CERT_FILE
ExecStartPost=/bin/chmod 640 $CADDY_KEY_FILE
ExecStartPost=/bin/sh -c 'if getent group caddy >/dev/null 2>&1; then chown root:caddy $CADDY_CERT_FILE $CADDY_KEY_FILE; fi'
ExecStartPost=/bin/systemctl reload caddy
EOF

  cat >/etc/systemd/system/dktx-tailscale-cert.timer <<EOF
[Unit]
Description=Daily renewal check for dktx Tailscale TLS certificate

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  systemctl enable --now dktx-tailscale-cert.timer || true

  CADDY_SNIPPET="/etc/caddy/dktx.caddy"
  cat >"$CADDY_SNIPPET" <<EOF
https://$TS_DNS {
  bind $TS_IP
  tls $CADDY_CERT_FILE $CADDY_KEY_FILE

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

for _attempt in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null
curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null
echo ""
echo "=== dktx installed and running ==="
echo "Local backend: http://127.0.0.1:$PORT"
echo "Tailscale URL: https://$TS_DNS (bound strictly to Tailscale IP $TS_IP)"
if [ -f "$SETUP_TOKEN_FILE" ]; then
  echo "First-run setup token created (0600): sudo cat $SETUP_TOKEN_FILE"
fi
