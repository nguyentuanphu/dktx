param(
  [string]$VpsHost = '',
  [string]$SshUser = 'ubuntu',
  [int]$SshPort = 22,
  [string]$PrebuiltTarball = '',
  [string]$ExpectedSha256 = '',
  [string]$ReleaseMetaPath = '',
  [switch]$SourceOnly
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
if ($SshUser -notmatch '^[a-z_][a-z0-9._-]{0,31}$') {
  throw "Invalid Linux SSH username '$SshUser'."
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
$stageOut = ''
$deleteBundleOnExit = $true
$isPrebuiltTarball = $false
try {
  $localReleaseTar = Join-Path $RepoRoot 'dist\release\HVR-linux-control-plane.tar.gz'
  $siblingReleaseTar = Join-Path $RepoRoot 'HVR-linux-control-plane.tar.gz'
  $isPackagedReleaseDir = (
    (Test-Path (Join-Path $RepoRoot 'apps\server\dist\src\index.js')) -and
    (Test-Path (Join-Path $RepoRoot 'apps\web\dist\index.html')) -and
    (Test-Path (Join-Path $RepoRoot 'node_modules\@dktx\shared')) -and
    -not (Test-Path (Join-Path $RepoRoot 'apps\web\src\App.tsx'))
  )
  $isBuiltDevCheckout = (
    (Test-Path (Join-Path $RepoRoot 'apps\server\dist\src\index.js')) -and
    (Test-Path (Join-Path $RepoRoot 'apps\web\dist\index.html')) -and
    (Test-Path (Join-Path $RepoRoot 'scripts\package-hvr-release.mjs'))
  )

  if ($SourceOnly -and -not [string]::IsNullOrWhiteSpace($PrebuiltTarball)) {
    throw 'Specify either -SourceOnly or -PrebuiltTarball, not both.'
  }

  if (-not [string]::IsNullOrWhiteSpace($PrebuiltTarball)) {
    if (-not (Test-Path -LiteralPath $PrebuiltTarball -PathType Leaf)) {
      throw "Specified -PrebuiltTarball not found: $PrebuiltTarball"
    }
    $bundlePath = (Resolve-Path -LiteralPath $PrebuiltTarball).Path
    $deleteBundleOnExit = $false
    $isPrebuiltTarball = $true
    Write-Host "Using specified prebuilt tarball '$bundlePath' (skipping npm ci on VPS)..." -ForegroundColor Yellow
  } elseif (-not $SourceOnly -and (Test-Path -LiteralPath $siblingReleaseTar -PathType Leaf)) {
    $bundlePath = $siblingReleaseTar
    $deleteBundleOnExit = $false
    $isPrebuiltTarball = $true
    Write-Host 'Using sibling prebuilt HVR-linux-control-plane.tar.gz (skipping npm ci on VPS)...' -ForegroundColor Yellow
  } elseif (-not $SourceOnly -and $isPackagedReleaseDir) {
    Write-Host 'Packing prebuilt HVR Control Plane & bundled production node_modules (skipping npm ci on VPS)...' -ForegroundColor Yellow
    & tar --exclude='./.git' --exclude='./data' --exclude='*.sqlite*' --exclude='.env' --exclude='./HVR.exe' --exclude='./WebView2Loader.dll' --exclude='./Start-Dktx-Local.*' -czf $bundlePath .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } elseif (-not $SourceOnly -and $isBuiltDevCheckout -and (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Host 'Staging lean prebuilt HVR-linux-control-plane.tar.gz locally (skipping npm ci on VPS)...' -ForegroundColor Yellow
    $stageOut = Join-Path $env:TEMP ("dktx-linux-stage-" + [guid]::NewGuid().ToString())
    & node (Join-Path $RepoRoot 'scripts\package-hvr-release.mjs') --linux-only --out $stageOut
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Copy-Item -LiteralPath (Join-Path $stageOut 'HVR-linux-control-plane.tar.gz') -Destination $bundlePath -Force
  } elseif (-not $SourceOnly -and (Test-Path -LiteralPath $localReleaseTar -PathType Leaf)) {
    $bundlePath = $localReleaseTar
    $deleteBundleOnExit = $false
    $isPrebuiltTarball = $true
    Write-Host 'Using existing dist/release/HVR-linux-control-plane.tar.gz (skipping npm ci on VPS)...' -ForegroundColor Yellow
  } else {
    Write-Host 'Packing dktx source bundle cleanly (excluding node_modules, .git, secrets, local data)...' -ForegroundColor Yellow
    & tar --exclude='./node_modules' --exclude='./*/node_modules' --exclude='./*/*/node_modules' --exclude='./.git' --exclude='./data' --exclude='./dist' --exclude='./dist-test' --exclude='*.sqlite*' --exclude='.env' -czf $bundlePath .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }

  $expectedSha = (Get-FileHash -LiteralPath $bundlePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($isPrebuiltTarball) {
    $tarInfo = Get-Item -LiteralPath $bundlePath
    $verifiedExpectedHex = ''
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
      $verifiedExpectedHex = $ExpectedSha256.Trim().ToLowerInvariant()
      if ($verifiedExpectedHex -notmatch '^[0-9a-f]{64}$') {
        throw 'ExpectedSha256 must be a valid 64-character hex SHA-256 digest.'
      }
    } else {
      $metaCandidate = if (-not [string]::IsNullOrWhiteSpace($ReleaseMetaPath)) {
        if (-not (Test-Path -LiteralPath $ReleaseMetaPath -PathType Leaf)) {
          throw "Specified -ReleaseMetaPath not found: $ReleaseMetaPath"
        }
        (Resolve-Path -LiteralPath $ReleaseMetaPath).Path
      } else {
        Join-Path (Split-Path -Parent $bundlePath) 'release-meta.json'
      }
      if (Test-Path -LiteralPath $metaCandidate -PathType Leaf) {
        $metaDoc = Get-Content -LiteralPath $metaCandidate -Raw | ConvertFrom-Json
        $metaLinux = $metaDoc.assets.linuxTar
        $metaSha = $metaLinux.sha256
        if ($metaSha -is [string] -and $metaSha.Trim() -match '^[0-9a-fA-F]{64}$') {
          if ($metaLinux.file -is [string] -and $metaLinux.file.Trim().Length -gt 0 -and $metaLinux.file.Trim() -ne $tarInfo.Name) {
            throw "release-meta.json linuxTar filename mismatch: expected '$($metaLinux.file)', got '$($tarInfo.Name)'."
          }
          if ($null -ne $metaLinux.size -and ([long]$metaLinux.size) -ne $tarInfo.Length) {
            throw "Prebuilt tarball byte length ($($tarInfo.Length)) does not match release-meta.json ($($metaLinux.size))."
          }
          $verifiedExpectedHex = $metaSha.Trim().ToLowerInvariant()
          Write-Host "Comparing prebuilt tarball against release-meta.json ($metaCandidate)..." -ForegroundColor Gray
        } else {
          throw "release-meta.json at '$metaCandidate' is missing a valid assets.linuxTar.sha256 digest."
        }
      } else {
        $rawPrompt = Read-Host "Enter expected 64-char SHA-256 of '$($tarInfo.Name)' from release-meta.json or release notes to confirm upload"
        $promptSha = if ($null -eq $rawPrompt) { '' } else { $rawPrompt.Trim().ToLowerInvariant() }
        if ($promptSha -notmatch '^[0-9a-f]{64}$') {
          throw 'Upload aborted: a valid 64-character hex SHA-256 confirmation is required when release-meta.json is absent.'
        }
        $verifiedExpectedHex = $promptSha
      }
    }
    if ($expectedSha -ne $verifiedExpectedHex) {
      throw "Prebuilt tarball SHA-256 mismatch! Expected $verifiedExpectedHex, got $expectedSha. Upload aborted."
    }
    Write-Host "Prebuilt tarball SHA-256 verified ($expectedSha)." -ForegroundColor Green
  }
  $remoteTarget = "$SshUser@$VpsHost"

  Write-Host "Creating private remote staging directory on $remoteTarget..." -ForegroundColor Yellow
  $remoteStageDir = (& ssh -p $SshPort $remoteTarget 'mktemp -d /tmp/dktx-deploy-XXXXXX').Trim()
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($remoteStageDir) -or $remoteStageDir -notmatch '^/tmp/dktx-deploy-[A-Za-z0-9]+$') {
    throw "Failed to create secure remote staging directory via mktemp -d (got '$remoteStageDir')."
  }

  $remoteArchive = "$remoteStageDir/dktx-deploy.tar.gz"
  Write-Host "Uploading bundle to $remoteTarget ($remoteStageDir) over Tailscale SSH..." -ForegroundColor Yellow
  & scp -P $SshPort $bundlePath "${remoteTarget}:${remoteArchive}"
  if ($LASTEXITCODE -ne 0) {
    $scpCode = $LASTEXITCODE
    & ssh -p $SshPort $remoteTarget "rm -rf '$remoteStageDir'" 2>$null
    exit $scpCode
  }

  Write-Host "Verifying SHA-256 and unpacking as service user 'dktx' on $VpsHost..." -ForegroundColor Green
  $remoteCmd = @(
    "set -euo pipefail",
    "trap 'rm -rf ""$remoteStageDir""' EXIT",
    "printf '%s  %s\n' '$expectedSha' '$remoteArchive' | sha256sum -c -",
    "chmod 0755 '$remoteStageDir'",
    "chmod 0644 '$remoteArchive'",
    "if ! id -u dktx >/dev/null 2>&1; then sudo useradd --system --no-create-home --shell /usr/sbin/nologin dktx; fi",
    "sudo mkdir -p /opt/dktx",
    "sudo rm -rf /opt/dktx/packages/shared/dist /opt/dktx/apps/server/dist /opt/dktx/apps/web/dist /opt/dktx/node_modules",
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
  if ($deleteBundleOnExit) {
    Remove-Item -Path $bundlePath -Force -ErrorAction SilentlyContinue
  }
  if (-not [string]::IsNullOrWhiteSpace($stageOut)) {
    Remove-Item -Path $stageOut -Recurse -Force -ErrorAction SilentlyContinue
  }
}
