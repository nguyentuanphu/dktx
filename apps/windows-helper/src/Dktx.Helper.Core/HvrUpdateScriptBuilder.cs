namespace Dktx.Helper.Core;

/// <summary>
/// Builds the detached PowerShell script used by <c>HVR.exe</c> to atomically apply a verified
/// release after the tray binary and local Control Plane release their file locks.
/// </summary>
public static class HvrUpdateScriptBuilder
{
    public static string BuildAtomicUpdaterScript(
        int waitPid,
        string stagedDir,
        string targetExe,
        string? workspaceDir)
    {
        if (waitPid <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(waitPid));
        }

        if (string.IsNullOrWhiteSpace(stagedDir))
        {
            throw new ArgumentException("Staged directory is required.", nameof(stagedDir));
        }

        if (string.IsNullOrWhiteSpace(targetExe))
        {
            throw new ArgumentException("Target executable path is required.", nameof(targetExe));
        }

        static string QuotePs(string raw) => "'" + raw.Replace("'", "''") + "'";
        var hasWorkspace = !string.IsNullOrWhiteSpace(workspaceDir);
        var workspaceLiteral = hasWorkspace ? QuotePs(workspaceDir!.Trim()) : "''";

        return $@"
$ErrorActionPreference = 'Stop'
$waitPid = {waitPid}
for ($i = 0; $i -lt 60; $i++) {{
  if (-not (Get-Process -Id $waitPid -ErrorAction SilentlyContinue)) {{ break }}
  Start-Sleep -Milliseconds 500
}}
Start-Sleep -Milliseconds 400
$staged = {QuotePs(stagedDir)}
$exeDst = {QuotePs(targetExe)}
$wsDst = {workspaceLiteral}
Copy-Item -Path (Join-Path $staged 'HVR.exe') -Destination $exeDst -Force
if (-not [string]::IsNullOrWhiteSpace($wsDst) -and (Test-Path (Join-Path $wsDst 'apps\server\package.json'))) {{
  $prevLock = Join-Path $wsDst 'package-lock.json'
  $prevHash = if (Test-Path $prevLock) {{ (Get-FileHash -Path $prevLock -Algorithm SHA256).Hash }} else {{ '' }}
  foreach ($rel in @('version.json', 'VERSION', 'package.json', 'package-lock.json', 'README.md', 'Start-Dktx-Local.cmd', 'Start-Dktx-Local.ps1', 'Deploy-To-Linux-Vps.cmd', 'Deploy-To-Linux-Vps.ps1')) {{
    $srcFile = Join-Path $staged $rel
    if (Test-Path $srcFile) {{
      Copy-Item -Path $srcFile -Destination (Join-Path $wsDst $rel) -Force
    }}
  }}
  foreach ($relDir in @('packages\shared\dist', 'apps\server\dist', 'apps\web\dist')) {{
    $srcDir = Join-Path $staged $relDir
    if (Test-Path $srcDir) {{
      $dstDir = Join-Path $wsDst $relDir
      if (Test-Path $dstDir) {{
        Remove-Item -Path $dstDir -Recurse -Force
      }}
      New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
      Copy-Item -Path (Join-Path $srcDir '*') -Destination $dstDir -Recurse -Force
    }}
  }}
  foreach ($relDir in @('scripts', 'docs')) {{
    $srcDir = Join-Path $staged $relDir
    if (Test-Path $srcDir) {{
      $dstDir = Join-Path $wsDst $relDir
      New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
      Copy-Item -Path (Join-Path $srcDir '*') -Destination $dstDir -Recurse -Force
    }}
  }}
  $newHash = if (Test-Path $prevLock) {{ (Get-FileHash -Path $prevLock -Algorithm SHA256).Hash }} else {{ '' }}
  if ((-not (Test-Path (Join-Path $wsDst 'node_modules')) -or ($prevHash -ne $newHash)) -and (Get-Command npm -ErrorAction SilentlyContinue)) {{
    $isSourceRepo = Test-Path (Join-Path $wsDst 'apps\web\src\App.tsx')
    $npmArgs = if ($isSourceRepo) {{ 'ci --no-audit --no-fund' }} else {{ 'ci --omit=dev --no-audit --no-fund' }}
    Push-Location $wsDst
    $prevPref = $ErrorActionPreference
    try {{
      $ErrorActionPreference = 'Continue'
      & cmd.exe /d /s /c ""npm $npmArgs"" | Out-Null
    }} catch {{
      # Fall back silently; LocalServerManager will retry dependency install on startup if needed.
    }} finally {{
      $ErrorActionPreference = $prevPref
      Pop-Location
    }}
  }}
}}
Start-Process -FilePath $exeDst | Out-Null
Remove-Item -Path $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
";
    }
}
