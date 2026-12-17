param(
  [switch]$Rebuild,
  [switch]$NoHelper,
  [int]$Port = 3410
)

$ErrorActionPreference = 'Stop'
$RepoRoot = $PSScriptRoot
Set-Location $RepoRoot

Write-Host '=== dktx One-Click Local Launcher ===' -ForegroundColor Cyan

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
  Write-Host "ERROR: Node.js $nodeVerRaw found, but dktx requires Node.js v24+ (for built-in SQLite)." -ForegroundColor Red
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
  Write-Host 'Building dktx backend and PWA interface (npm run build)...' -ForegroundColor Yellow
  & npm run build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 4. Optionally start Windows Helper Tray in background if not already listening
$helperProcess = $null
if (-not $NoHelper) {
  $helperRunning = $false
  try {
    $tcp = [System.Net.Sockets.TcpClient]::new()
    $iar = $tcp.BeginConnect('127.0.0.1', 47390, $null, $null)
    if ($iar.AsyncWaitHandle.WaitOne(250, $false)) {
      $tcp.EndConnect($iar)
      $helperRunning = $true
    }
    $tcp.Close()
  } catch { }

  if (-not $helperRunning) {
    $publishedExe = Join-Path $RepoRoot 'dist\windows-helper\Dktx.Helper.Tray.exe'
    if (Test-Path $publishedExe) {
      Write-Host 'Starting Windows Helper Tray (Dktx.Helper.Tray.exe)...' -ForegroundColor Gray
      $helperProcess = Start-Process -FilePath $publishedExe -PassThru
    } elseif (Get-Command dotnet -ErrorAction SilentlyContinue) {
      Write-Host 'Starting Windows Helper Tray via .NET SDK (background)...' -ForegroundColor Gray
      $helperProj = Join-Path $RepoRoot 'apps\windows-helper\src\Dktx.Helper.Tray\Dktx.Helper.Tray.csproj'
      $helperProcess = Start-Process -FilePath 'dotnet' -ArgumentList @('run', '--project', $helperProj) -PassThru -WindowStyle Hidden
    }
  }
}

# 5. Start Control Plane + auto-open browser at http://localhost:<Port>
$env:HOST = '127.0.0.1'
$env:PORT = "$Port"
$env:DKTX_RP_ID = 'localhost'
$env:DKTX_RP_ORIGIN = "http://localhost:$Port"
$env:DKTX_COOKIE_SECURE = 'false'

$targetUrl = "http://localhost:$Port"
Write-Host "Starting dktx Control Plane ($targetUrl)..." -ForegroundColor Green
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
    Write-Host "dktx is ready! Opening $targetUrl in your browser..." -ForegroundColor Cyan
    Start-Process $targetUrl | Out-Null
    Write-Host 'Keep this window open while testing. Press Ctrl+C to stop dktx.' -ForegroundColor Gray
  }

  Wait-Process -Id $serverProcess.Id
} finally {
  if ($serverProcess -and -not $serverProcess.HasExited) {
    Stop-Process -Id $serverProcess.Id -Force -ErrorAction SilentlyContinue
  }
}
