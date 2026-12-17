param(
  [int]$Port = 3001,
  [string]$DataDir = 'C:\ProgramData\dktx'
)

$ErrorActionPreference = 'Stop'

# Automated single-node Windows Server VPS setup for dktx Control Plane behind Tailscale HTTPS.
# Run in an elevated PowerShell prompt inside the dktx project directory.

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this script in an Administrator PowerShell window.'
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) { throw 'Node.js >= 24.0.0 is required.' }
$nodeMajor = [int](& node -p "process.versions.node.split('.')[0]")
if ($nodeMajor -lt 24) { throw "Node.js >= 24.0.0 is required (found $(& node -v))." }

if (-not (Get-Command tailscale -ErrorAction SilentlyContinue)) {
  throw 'Tailscale CLI was not found. Install and sign into Tailscale first.'
}
$tsJson = & tailscale status --json | ConvertFrom-Json
$tsDns = ($tsJson.Self.DNSName -as [string]).TrimEnd('.')
$tsIp = @($tsJson.Self.TailscaleIPs | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })[0]
if (-not $tsDns -or -not $tsIp) {
  throw 'Tailscale is not connected or MagicDNS *.ts.net is not enabled in Tailscale Admin Console.'
}

Write-Host 'Installing dependencies and building dktx...' -ForegroundColor Yellow
& npm ci
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& npm run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$KeyDir = "${DataDir}-keys"
New-Item -ItemType Directory -Force -Path $DataDir, $KeyDir | Out-Null
& icacls $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
& icacls $KeyDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

# Keep master.key in $KeyDir (kept apart from $DataDir) so backing up $DataDir alone does not include master.key.
[Environment]::SetEnvironmentVariable('HOST', '127.0.0.1', 'Machine')
[Environment]::SetEnvironmentVariable('PORT', "$Port", 'Machine')
[Environment]::SetEnvironmentVariable('NODE_ENV', 'production', 'Machine')
[Environment]::SetEnvironmentVariable('DKTX_DATA_DIR', $DataDir, 'Machine')
[Environment]::SetEnvironmentVariable('DKTX_MASTER_KEY_PATH', (Join-Path $KeyDir 'master.key'), 'Machine')
[Environment]::SetEnvironmentVariable('DKTX_SETUP_TOKEN_PATH', (Join-Path $KeyDir 'bootstrap.token'), 'Machine')
[Environment]::SetEnvironmentVariable('DKTX_RP_ID', $tsDns, 'Machine')
[Environment]::SetEnvironmentVariable('DKTX_RP_ORIGIN', "https://$tsDns", 'Machine')
[Environment]::SetEnvironmentVariable('DKTX_COOKIE_SECURE', 'true', 'Machine')

$caddySnippetPath = Join-Path $DataDir 'dktx.Caddyfile'
@"
https://$tsDns {
  bind $tsIp

  header {
    Strict-Transport-Security "max-age=31536000; includeSubDomains"
    X-Content-Type-Options "nosniff"
    X-Frame-Options "DENY"
    Referrer-Policy "no-referrer"
  }

  reverse_proxy 127.0.0.1:$Port
}
"@ | Set-Content -Path $caddySnippetPath -Encoding UTF8

# Scope Windows Firewall inbound 443 to Tailscale CGNAT subnet 100.64.0.0/10 only
$ruleName = 'dktx Private Tailscale HTTPS (443)'
Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 443 -RemoteAddress '100.64.0.0/10' -Action Allow | Out-Null

# Register Windows Startup Task running node as SYSTEM
$nodeExe = $nodeCmd.Source
$serverEntry = Join-Path $RepoRoot 'apps\server\dist\src\index.js'
$action = New-ScheduledTaskAction -Execute $nodeExe -Argument "`"$serverEntry`"" -WorkingDirectory $RepoRoot
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName 'dktx Control Plane' -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'dktx Control Plane'

Write-Host ''
Write-Host '=== dktx Windows VPS setup complete ===' -ForegroundColor Green
Write-Host "Control Plane running on 127.0.0.1:$Port (auto-starts at boot)."
Write-Host "Tailscale Caddy config written to: $caddySnippetPath (bound to $tsIp)"
Write-Host "Private URL (once Caddy loads $caddySnippetPath): https://$tsDns"
