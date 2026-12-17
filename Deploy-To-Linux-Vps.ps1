param(
  [string]$VpsHost = '',
  [string]$SshUser = 'ubuntu',
  [int]$SshPort = 22
)

$ErrorActionPreference = 'Stop'
$RepoRoot = $PSScriptRoot
Set-Location $RepoRoot

Write-Host '=== dktx One-Click Deploy: Windows PC -> Linux Oracle VPS (Tailscale Mesh Only) ===' -ForegroundColor Cyan
Write-Host 'Uses your local PC OpenSSH (keys stay on your PC; zero SSH keys uploaded to any server).' -ForegroundColor Gray
Write-Host ''

foreach ($tool in @('tar', 'ssh', 'scp')) {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
    throw "Required Windows tool '$tool' not found on PATH. Enable OpenSSH Client in Windows Features."
  }
}

if ([string]::IsNullOrWhiteSpace($VpsHost)) {
  $VpsHost = (Read-Host 'Enter your Linux VPS Tailscale hostname (*.ts.net) or Tailscale IP (100.x.y.z)').Trim()
}
if ([string]::IsNullOrWhiteSpace($VpsHost)) {
  throw 'Target Tailscale host is required.'
}

$inputUser = (Read-Host "SSH username on Linux VPS [$SshUser]").Trim()
if (-not [string]::IsNullOrWhiteSpace($inputUser)) {
  $SshUser = $inputUser
}

function Test-PrivateMeshHost([string]$hostText) {
  $h = $hostText.Trim().ToLowerInvariant()
  if ($h.EndsWith('.ts.net') -and $h.Length -gt 7 -and $h -match '^[a-z0-9.-]+$') {
    return $true
  }
  $ip = $null
  if ([System.Net.IPAddress]::TryParse($h, [ref]$ip) -and $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
    $b = $ip.GetAddressBytes()
    # Tailscale 100.64.0.0/10
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $true }
    # RFC1918 WireGuard subnets
    if ($b[0] -eq 10) { return $true }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $true }
  }
  return $false
}

if (-not (Test-PrivateMeshHost $VpsHost)) {
  throw "Refusing to deploy to non-private host '$VpsHost'. Connect via Tailscale (*.ts.net or 100.64-127.x.y) or RFC1918 private mesh only."
}

$bundlePath = Join-Path $env:TEMP ("dktx-deploy-" + [guid]::NewGuid().ToString() + '.tar.gz')
try {
  Write-Host 'Packing dktx source bundle cleanly (excluding node_modules, .git, secrets, local data)...' -ForegroundColor Yellow
  & tar --exclude='./node_modules' --exclude='./*/node_modules' --exclude='./*/*/node_modules' --exclude='./.git' --exclude='./data' --exclude='./dist' --exclude='./dist-test' --exclude='*.sqlite*' --exclude='.env' -czf $bundlePath .
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  $expectedSha = (Get-FileHash -Path $bundlePath -Algorithm SHA256).Hash.ToLowerInvariant()
  $remoteTarget = "$SshUser@$VpsHost"

  Write-Host "Creating private remote staging directory on $remoteTarget..." -ForegroundColor Yellow
  $remoteStageDir = (& ssh -p $SshPort $remoteTarget 'mktemp -d /tmp/dktx-deploy-XXXXXX').Trim()
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($remoteStageDir) -or $remoteStageDir -notmatch '^/tmp/dktx-deploy-[A-Za-z0-9]+$') {
    throw "Failed to create secure remote staging directory via mktemp -d (got '$remoteStageDir')."
  }

  $remoteArchive = "$remoteStageDir/dktx-deploy.tar.gz"
  Write-Host "Uploading bundle to $remoteTarget ($remoteStageDir) over Tailscale SSH..." -ForegroundColor Yellow
  & scp -P $SshPort $bundlePath "${remoteTarget}:${remoteArchive}"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  Write-Host "Verifying SHA-256 and unpacking as service user 'dktx' on $VpsHost..." -ForegroundColor Green
  $remoteCmd = @(
    "set -euo pipefail",
    "trap 'rm -rf ""$remoteStageDir""' EXIT",
    "printf '%s  %s\n' '$expectedSha' '$remoteArchive' | sha256sum -c -",
    "chmod 0755 '$remoteStageDir'",
    "chmod 0644 '$remoteArchive'",
    "if ! id -u dktx >/dev/null 2>&1; then sudo useradd --system --no-create-home --shell /usr/sbin/nologin dktx; fi",
    "sudo mkdir -p /opt/dktx",
    "sudo chown -R dktx:dktx /opt/dktx",
    "sudo -u dktx tar -C /opt/dktx -xzf '$remoteArchive' --no-same-owner --no-same-permissions",
    "rm -rf '$remoteStageDir'",
    "sudo bash /opt/dktx/scripts/install-linux-vps.sh"
  ) -join '; '
  & ssh -t -p $SshPort $remoteTarget $remoteCmd
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  Write-Host ''
  Write-Host '=== Deployment Finished! ===' -ForegroundColor Cyan
  Write-Host 'Open the printed https://*.ts.net URL in your browser (PC or phone connected to Tailscale).' -ForegroundColor Green
} finally {
  Remove-Item -Path $bundlePath -Force -ErrorAction SilentlyContinue
}
