param(
  [switch]$Rebuild,
  [switch]$NoHelper,
  [int]$Port = 3410
)

$ErrorActionPreference = 'Stop'
$RepoRoot = $PSScriptRoot
Set-Location $RepoRoot

Write-Host '=== HNMO VPS Remote (HVR) Launcher ===' -ForegroundColor Cyan

# 1. Verify Node.js >= 24
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
  Write-Host 'ERROR: Node.js 24+ is required. Download the LTS installer from https://nodejs.org/' -ForegroundColor Red
  exit 1
}
$nodeVerRaw = (& node -v).Trim()
$major = 0
if ($nodeVerRaw -match '^v(\d+)\.') {
  $major = [int]$Matches[1]
}
if ($major -lt 24) {
  Write-Host "ERROR: Node.js $nodeVerRaw found, but HNMO VPS Remote (HVR) requires Node.js v24+ (for built-in SQLite)." -ForegroundColor Red
  exit 1
}

# 2. Install npm packages automatically if missing
if (-not (Test-Path (Join-Path $RepoRoot 'node_modules'))) {
  Write-Host 'First run detected: installing Node workspace dependencies (npm ci)...' -ForegroundColor Yellow
  & npm ci
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 3. Build server & PWA automatically if dist missing or -Rebuild passed
$serverEntry = Join-Path $RepoRoot 'apps\server\dist\src\index.js'
$webEntry = Join-Path $RepoRoot 'apps\web\dist\index.html'
if ($Rebuild -or -not (Test-Path $serverEntry) -or -not (Test-Path $webEntry)) {
  Write-Host 'Building HVR Control Plane and PWA interface (npm run build)...' -ForegroundColor Yellow
  & npm run build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 4. Preferred headless Windows mode: launch HVR.exe (supervises backend silently with zero CMD windows)
$hvrExe = Join-Path $RepoRoot 'dist\HVR\HVR.exe'
$rootHvrExe = Join-Path $RepoRoot 'HVR.exe'
if (-not (Test-Path $hvrExe) -and (Test-Path $rootHvrExe)) {
  $hvrExe = $rootHvrExe
}

if (-not $NoHelper) {
  if ((-not (Test-Path $hvrExe) -or $Rebuild) -and (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Write-Host 'Building single-file HVR.exe (npm run helper:publish)...' -ForegroundColor Yellow
    & npm run helper:publish
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $hvrExe = Join-Path $RepoRoot 'dist\HVR\HVR.exe'
  }

  if (Test-Path $hvrExe) {
    Write-Host "Starting HVR.exe in the Windows System Tray ($hvrExe)..." -ForegroundColor Green
    Write-Host 'You can launch HVR.exe directly next time with zero terminal windows.' -ForegroundColor Gray
    Start-Process -FilePath $hvrExe | Out-Null
    Start-Sleep -Seconds 2
    exit 0
  }
}

# 5. Fallback (when -NoHelper is set or .NET 10 SDK is absent): run Node Control Plane in foreground
$env:HOST = '127.0.0.1'
$env:PORT = "$Port"
$env:DKTX_RP_ID = 'localhost'
$env:DKTX_RP_ORIGIN = "http://localhost:$Port"
$env:DKTX_COOKIE_SECURE = 'false'

$targetUrl = "http://localhost:$Port"
Write-Host "Starting HVR Control Plane ($targetUrl)..." -ForegroundColor Green
$serverProcess = Start-Process -FilePath 'node' -ArgumentList @($serverEntry) -NoNewWindow -PassThru

try {
  $ready = $false
  for ($i = 0; $i -lt 40; $i++) {
    if ($serverProcess.HasExited) { break }
    try {
      $res = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/health" -TimeoutSec 2
      if ($res.ok -eq $true) {
        $ready = $true
        break
      }
    } catch {
      Start-Sleep -Milliseconds 300
    }
  }

  if ($ready) {
    Write-Host "HVR is ready! Opening $targetUrl in your browser..." -ForegroundColor Cyan
    Start-Process $targetUrl | Out-Null
    Write-Host 'Keep this window open when running in -NoHelper mode. Press Ctrl+C to stop.' -ForegroundColor Gray
  }

  Wait-Process -Id $serverProcess.Id
} finally {
  if ($serverProcess -and -not $serverProcess.HasExited) {
    Stop-Process -Id $serverProcess.Id -Force -ErrorAction SilentlyContinue
  }
}
