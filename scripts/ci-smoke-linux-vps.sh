#!/usr/bin/env bash
set -euo pipefail

# CI smoke harness for HVR prebuilt Linux Control Plane tarball & install-linux-vps.sh on ARM64.
# Modes:
#   --mode vm --tarball dist/release/HVR-linux-control-plane.tar.gz
#   --mode container --image ubuntu:22.04 --tarball dist/release/HVR-linux-control-plane.tar.gz

MODE=""
IMAGE=""
TARBALL=""
_SMOKE_WORK_DIR=""
_SMOKE_BACKUP_NODE=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    --image)
      IMAGE="${2:-}"
      shift 2
      ;;
    --tarball)
      TARBALL="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$MODE" ] || [ -z "$TARBALL" ] || [ ! -f "$TARBALL" ]; then
  echo "Usage: $0 --mode <vm|container> [--image <docker-image>] --tarball <path-to-tar.gz>" >&2
  exit 2
fi

ARCH="$(uname -m)"
if [ "$ARCH" != "aarch64" ] && [ "$ARCH" != "arm64" ]; then
  echo "Expected ARM64 host (aarch64/arm64), found '$ARCH'." >&2
  exit 1
fi

if grep -q $'\r' "$(dirname "${BASH_SOURCE[0]}")/install-linux-vps.sh"; then
  echo "ERROR: repo scripts/install-linux-vps.sh contains CRLF line endings." >&2
  exit 1
fi

cleanup_vm() {
  sudo systemctl stop dktx.service caddy.service dktx-tailscale-cert.timer >/dev/null 2>&1 || true
  sudo systemctl disable dktx.service dktx-tailscale-cert.timer >/dev/null 2>&1 || true
  sudo rm -f /etc/systemd/system/dktx.service /etc/systemd/system/dktx-tailscale-cert.service /etc/systemd/system/dktx-tailscale-cert.timer
  sudo systemctl daemon-reload >/dev/null 2>&1 || true
  if [ -f /etc/caddy/Caddyfile ]; then
    sudo sed -i '\|import /etc/caddy/dktx.caddy|d' /etc/caddy/Caddyfile || true
  fi
  sudo rm -rf /opt/dktx /var/lib/dktx /etc/dktx /etc/caddy/dktx.caddy /etc/caddy/certs /usr/local/bin/tailscale
  if [ -n "$_SMOKE_BACKUP_NODE" ] && [ -e "$_SMOKE_BACKUP_NODE" ]; then
    sudo mv "$_SMOKE_BACKUP_NODE" /usr/local/bin/node
  fi
  if [ -n "$_SMOKE_WORK_DIR" ]; then
    rm -rf "$_SMOKE_WORK_DIR"
  fi
}

cleanup_container() {
  if [ -n "$_SMOKE_WORK_DIR" ]; then
    rm -rf "$_SMOKE_WORK_DIR"
  fi
}

run_vm_smoke() {
  local cert_dir src_dir log_file
  _SMOKE_WORK_DIR="$(mktemp -d /tmp/hvr-vm-smoke-XXXXXX)"
  cert_dir="$_SMOKE_WORK_DIR/certs"
  src_dir="$_SMOKE_WORK_DIR/src"
  log_file="$_SMOKE_WORK_DIR/install.log"
  mkdir -p "$cert_dir" "$src_dir"
  trap cleanup_vm EXIT

  tar -xzf "$TARBALL" -C "$src_dir"
  if grep -q $'\r' "$src_dir/scripts/install-linux-vps.sh"; then
    echo "ERROR: unpacked tarball scripts/install-linux-vps.sh contains CRLF line endings." >&2
    exit 1
  fi

  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$cert_dir/smoke.key" \
    -out "$cert_dir/smoke.crt" \
    -days 1 \
    -subj "/CN=smoke-arm64.tailnet.ts.net" \
    -addext "subjectAltName=DNS:smoke-arm64.tailnet.ts.net" >/dev/null 2>&1

  if [ -e /usr/local/bin/node ]; then
    _SMOKE_BACKUP_NODE="/tmp/hvr-orig-node-$$"
    sudo mv /usr/local/bin/node "$_SMOKE_BACKUP_NODE"
  fi

  sudo tee /usr/local/bin/tailscale >/dev/null <<EOF
#!/usr/bin/env bash
set -euo pipefail
case "\${1:-}" in
  status)
    printf '{"Self":{"DNSName":"smoke-arm64.tailnet.ts.net.","TailscaleIPs":["127.0.0.1"]}}\n'
    ;;
  cert)
    cert_out=""
    key_out=""
    shift
    while [ "\$#" -gt 0 ]; do
      case "\$1" in
        --cert-file) cert_out="\$2"; shift 2 ;;
        --key-file) key_out="\$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    cp "$cert_dir/smoke.crt" "\$cert_out"
    cp "$cert_dir/smoke.key" "\$key_out"
    ;;
  *)
    echo "stub tailscale: unsupported subcommand '\${1:-}'" >&2
    exit 1
    ;;
esac
EOF
  sudo chmod +x /usr/local/bin/tailscale

  echo "=== [VM Smoke] Running install-linux-vps.sh on $(uname -m) (Ubuntu 24.04 ARM64 + real systemd) ==="
  sudo env PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" DKTX_FORCE_PINNED_NODE=1 bash "$src_dir/scripts/install-linux-vps.sh" | tee "$log_file"

  grep -q "Using prebuilt artifacts and bundled production node_modules (skipping npm ci)." "$log_file"
  local node_info
  node_info="$(/usr/local/bin/node -p "process.arch + ':' + process.version")"
  echo "Installed Node on VM: $node_info"
  [ "$node_info" = "arm64:v24.24.0" ]

  caddy version
  [ "$(sudo systemctl is-active dktx.service)" = "active" ]
  [ "$(sudo systemctl is-active caddy.service)" = "active" ]

  local key_stat token_stat env_dir_stat env_file_stat cert_dir_stat
  key_stat="$(sudo stat -c '%a %U:%G' /etc/dktx/keys/master.key)"
  token_stat="$(sudo stat -c '%a %U:%G' /etc/dktx/keys/bootstrap.token)"
  env_dir_stat="$(sudo stat -c '%a %U:%G' /etc/dktx)"
  env_file_stat="$(sudo stat -c '%a %U:%G' /etc/dktx/dktx.env)"
  cert_dir_stat="$(sudo stat -c '%a' /etc/caddy/certs)"
  echo "Permissions: env_dir=($env_dir_stat) env_file=($env_file_stat) key=($key_stat) token=($token_stat) certs=($cert_dir_stat)"
  [ "$key_stat" = "600 dktx:dktx" ]
  [ "$token_stat" = "600 dktx:dktx" ]
  [ "$env_dir_stat" = "750 root:dktx" ]
  [ "$env_file_stat" = "600 root:root" ]
  [ "$cert_dir_stat" = "750" ]
  sudo test ! -e /var/lib/dktx/master.key
  sudo test -r /etc/caddy/certs/smoke-arm64.tailnet.ts.net.crt

  # Use runner-owned $cert_dir/smoke.crt because /etc/caddy/certs is locked down 0750 root:caddy
  local h1 h2 h3
  h1="$(curl -fsS http://127.0.0.1:3001/health)"
  h2="$(curl -fsS http://127.0.0.1:3001/api/health)"
  h3="$(curl -fsS --resolve smoke-arm64.tailnet.ts.net:443:127.0.0.1 --cacert "$cert_dir/smoke.crt" https://smoke-arm64.tailnet.ts.net/health)"
  echo "Health /health: $h1"
  echo "Health /api/health: $h2"
  echo "HTTPS Caddy /health: $h3"
  printf '%s' "$h1" | grep -q '"ok":true'
  printf '%s' "$h2" | grep -q '"ok":true'
  printf '%s' "$h3" | grep -q '"ok":true'

  local web_status
  web_status="$(curl -sS -o /dev/null -w '%{http_code}' --resolve smoke-arm64.tailnet.ts.net:443:127.0.0.1 --cacert "$cert_dir/smoke.crt" https://smoke-arm64.tailnet.ts.net/)"
  echo "HTTPS Caddy GET / status: $web_status"
  [ "$web_status" = "200" ]
  echo "=== [VM Smoke] PASSED ==="
}

run_container_smoke() {
  if [ -z "$IMAGE" ]; then
    echo "--image is required for --mode container" >&2
    exit 2
  fi

  local cert_dir src_dir
  _SMOKE_WORK_DIR="$(mktemp -d /tmp/hvr-ctr-smoke-XXXXXX)"
  cert_dir="$_SMOKE_WORK_DIR/certs"
  src_dir="$_SMOKE_WORK_DIR/src"
  mkdir -p "$cert_dir" "$src_dir"
  trap cleanup_container EXIT

  tar -xzf "$TARBALL" -C "$src_dir"
  if grep -q $'\r' "$src_dir/scripts/install-linux-vps.sh"; then
    echo "ERROR: unpacked tarball scripts/install-linux-vps.sh contains CRLF line endings." >&2
    exit 1
  fi

  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$cert_dir/smoke.key" \
    -out "$cert_dir/smoke.crt" \
    -days 1 \
    -subj "/CN=smoke-arm64.tailnet.ts.net" \
    -addext "subjectAltName=DNS:smoke-arm64.tailnet.ts.net" >/dev/null 2>&1

  echo "=== [Container Smoke] Testing $IMAGE (linux/arm64) ==="
  docker run --rm -i \
    --platform linux/arm64 \
    -e PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    -e DKTX_FORCE_PINNED_NODE=1 \
    -e SMOKE_IMAGE="$IMAGE" \
    -v "$src_dir:/src:ro" \
    -v "$cert_dir:/certs:ro" \
    "$IMAGE" \
    bash -s <<'CTR_EOF'
set -euo pipefail
mkdir -p /usr/local/bin

cat >/usr/local/bin/tailscale <<'TS_EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  status)
    printf '{"Self":{"DNSName":"smoke-arm64.tailnet.ts.net.","TailscaleIPs":["127.0.0.1"]}}\n'
    ;;
  cert)
    cert_out=""
    key_out=""
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --cert-file) cert_out="$2"; shift 2 ;;
        --key-file) key_out="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    cp /certs/smoke.crt "$cert_out"
    cp /certs/smoke.key "$key_out"
    ;;
  *)
    exit 1
    ;;
esac
TS_EOF
chmod +x /usr/local/bin/tailscale

# Ephemeral container shim for systemctl: runs /opt/dktx as User=dktx using installed Node 24
# and validates Caddyfile without requiring PID 1 systemd inside Docker.
cat >/usr/local/bin/systemctl <<'CTL_EOF'
#!/usr/bin/env bash
set -euo pipefail
cmd="${1:-}"
shift || true
case "$cmd" in
  daemon-reload)
    exit 0
    ;;
  enable|restart|reload)
    for arg in "$@"; do
      case "$arg" in
        --now) ;;
        dktx|dktx.service)
          if [ -f /tmp/dktx-smoke.pid ]; then
            kill "$(cat /tmp/dktx-smoke.pid)" >/dev/null 2>&1 || true
          fi
          /usr/local/bin/node -e '
            const fs = require("node:fs");
            const { spawn } = require("node:child_process");
            const env = { ...process.env };
            for (const line of fs.readFileSync("/etc/dktx/dktx.env", "utf8").split(/\r?\n/)) {
              const i = line.indexOf("=");
              if (i > 0) env[line.slice(0, i)] = line.slice(i + 1);
            }
            const pwLine = fs.readFileSync("/etc/passwd", "utf8").split(/\r?\n/).find(l => l.startsWith("dktx:"));
            const [, , uidStr, gidStr] = pwLine.split(":");
            const out = fs.openSync("/tmp/dktx-service.log", "a");
            const child = spawn("/usr/local/bin/node", ["/opt/dktx/apps/server/dist/src/index.js"], {
              cwd: "/opt/dktx",
              env,
              uid: Number(uidStr),
              gid: Number(gidStr),
              detached: true,
              stdio: ["ignore", out, out]
            });
            child.unref();
            fs.writeFileSync("/tmp/dktx-smoke.pid", String(child.pid));
          '
          ;;
        caddy|caddy.service)
          if command -v caddy >/dev/null 2>&1 && [ -f /etc/caddy/Caddyfile ]; then
            caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
          fi
          ;;
      esac
    done
    ;;
esac
CTL_EOF
chmod +x /usr/local/bin/systemctl

bash /src/scripts/install-linux-vps.sh | tee /tmp/ctr-install.log
grep -q "Using prebuilt artifacts and bundled production node_modules (skipping npm ci)." /tmp/ctr-install.log

node_info="$(/usr/local/bin/node -p "process.arch + ':' + process.version")"
echo "Container $SMOKE_IMAGE Node: $node_info"
[ "$node_info" = "arm64:v24.24.0" ]

if echo "$SMOKE_IMAGE" | grep -qE "ubuntu|debian"; then
  caddy version
  caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
elif command -v caddy >/dev/null 2>&1; then
  caddy version
fi

[ "$(stat -c '%a' /etc/dktx/keys/master.key)" = "600" ]
[ "$(stat -c '%a' /etc/dktx/keys/bootstrap.token)" = "600" ]
[ "$(stat -c '%a' /etc/dktx/dktx.env)" = "600" ]
[ "$(stat -c '%U:%G' /etc/dktx/dktx.env)" = "root:root" ]
[ "$(stat -c '%a' /etc/dktx)" = "750" ]

h1="$(curl -fsS http://127.0.0.1:3001/health)"
h2="$(curl -fsS http://127.0.0.1:3001/api/health)"
echo "Container $SMOKE_IMAGE /health: $h1"
printf '%s' "$h1" | grep -q '"ok":true'
printf '%s' "$h2" | grep -q '"ok":true'

if [ -f /tmp/dktx-smoke.pid ]; then
  kill "$(cat /tmp/dktx-smoke.pid)" >/dev/null 2>&1 || true
fi
echo "=== [Container Smoke] $SMOKE_IMAGE PASSED ==="
CTR_EOF
}

case "$MODE" in
  vm)
    run_vm_smoke
    ;;
  container)
    run_container_smoke
    ;;
  *)
    echo "Invalid --mode '$MODE'. Use 'vm' or 'container'." >&2
    exit 2
    ;;
esac
