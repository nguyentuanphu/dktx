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
        var normalizedWorkspace = hasWorkspace
            ? Path.TrimEndingDirectorySeparator(workspaceDir!.Trim())
            : string.Empty;
        var workspaceLiteral = hasWorkspace ? QuotePs(normalizedWorkspace) : "''";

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
$exeDir = Split-Path -Parent $exeDst
Copy-Item -LiteralPath (Join-Path $staged 'HVR.exe') -Destination $exeDst -Force
$stagedLoader = Join-Path $staged 'WebView2Loader.dll'
$loaderDst = Join-Path $exeDir 'WebView2Loader.dll'
$isHelperBundleLayout = (Test-Path -LiteralPath (Join-Path $exeDir 'apps\server\package.json')) -and (
  (Test-Path -LiteralPath (Join-Path $exeDir 'version.json')) -or
  (Test-Path -LiteralPath (Join-Path $exeDir 'Start-Dktx-Local.cmd'))
)
if (-not $isHelperBundleLayout -and -not [string]::IsNullOrWhiteSpace($wsDst) -and (Test-Path -LiteralPath (Join-Path $wsDst 'apps\server\package.json'))) {{
  $wsDistDir = Split-Path -Parent $exeDir
  if ((Split-Path -Leaf $exeDir) -like 'HVR*' -and $wsDistDir -and ((Split-Path -Leaf $wsDistDir) -eq 'dist') -and ((Split-Path -Parent $wsDistDir) -eq $wsDst)) {{
    $isHelperBundleLayout = $true
  }}
}}
if (Test-Path -LiteralPath $stagedLoader) {{
  for ($attempt = 0; $attempt -lt 5; $attempt++) {{
    try {{
      Copy-Item -LiteralPath $stagedLoader -Destination $loaderDst -Force -ErrorAction Stop
      break
    }} catch {{
      if ($attempt -ge 4) {{
        Write-Warning ""Failed to update WebView2Loader.dll: $($_.Exception.Message)"" -WarningAction Continue
      }} else {{
        Start-Sleep -Milliseconds 200
      }}
    }}
  }}
}} elseif ($isHelperBundleLayout -and (Test-Path -LiteralPath $loaderDst)) {{
  for ($attempt = 0; $attempt -lt 5; $attempt++) {{
    try {{
      Remove-Item -LiteralPath $loaderDst -Force -ErrorAction Stop
      break
    }} catch {{
      if ($attempt -ge 4) {{
        Write-Warning ""Failed to remove stale WebView2Loader.dll: $($_.Exception.Message)"" -WarningAction Continue
      }} else {{
        Start-Sleep -Milliseconds 200
      }}
    }}
  }}
}}
function Get-Sha256Hex($p) {{
  $resolved = (Resolve-Path -LiteralPath $p).ProviderPath
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {{
    $fs = [System.IO.File]::OpenRead($resolved)
    try {{
      return ([System.BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '').ToLowerInvariant()
    }} finally {{
      $fs.Dispose()
    }}
  }} finally {{
    $sha.Dispose()
  }}
}}
if (-not [string]::IsNullOrWhiteSpace($wsDst) -and (Test-Path -LiteralPath (Join-Path $wsDst 'apps\server\package.json'))) {{
  $stagedLock = Join-Path $staged 'package-lock.json'
  $dstLock = Join-Path $wsDst 'package-lock.json'
  $stagedNodeModules = Join-Path $staged 'node_modules'
  if (-not (Test-Path -LiteralPath $stagedNodeModules)) {{
    $prevHash = if (Test-Path -LiteralPath $dstLock) {{ Get-Sha256Hex $dstLock }} else {{ '' }}
    $newHash = if (Test-Path -LiteralPath $stagedLock) {{ Get-Sha256Hex $stagedLock }} else {{ '' }}
    if ([string]::IsNullOrWhiteSpace($prevHash) -or $prevHash -ne $newHash -or -not (Test-Path -LiteralPath (Join-Path $wsDst 'node_modules'))) {{
      throw 'Updated bundle does not contain pre-packaged node_modules and lockfile differs; refusing unverified package install.'
    }}
  }}
  foreach ($rel in @('version.json', 'VERSION', 'package.json', 'package-lock.json', 'README.md', 'Start-Dktx-Local.cmd', 'Start-Dktx-Local.ps1', 'Deploy-To-Linux-Vps.cmd', 'Deploy-To-Linux-Vps.ps1')) {{
    $srcFile = Join-Path $staged $rel
    if (Test-Path -LiteralPath $srcFile) {{
      Copy-Item -LiteralPath $srcFile -Destination (Join-Path $wsDst $rel) -Force
    }}
  }}
  foreach ($relDir in @('packages\shared\dist', 'apps\server\dist', 'apps\web\dist')) {{
    $srcDir = Join-Path $staged $relDir
    if (Test-Path -LiteralPath $srcDir) {{
      $dstDir = Join-Path $wsDst $relDir
      if (Test-Path -LiteralPath $dstDir) {{
        Remove-Item -LiteralPath $dstDir -Recurse -Force
      }}
      New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
      Copy-Item -Path (Join-Path $srcDir '*') -Destination $dstDir -Recurse -Force
    }}
  }}
  foreach ($relDir in @('scripts', 'docs')) {{
    $srcDir = Join-Path $staged $relDir
    if (Test-Path -LiteralPath $srcDir) {{
      $dstDir = Join-Path $wsDst $relDir
      New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
      Copy-Item -Path (Join-Path $srcDir '*') -Destination $dstDir -Recurse -Force
    }}
  }}
  if (Test-Path -LiteralPath $stagedNodeModules) {{
    $dstNodeModules = Join-Path $wsDst 'node_modules'
    if (Test-Path -LiteralPath $dstNodeModules) {{
      Remove-Item -LiteralPath $dstNodeModules -Recurse -Force
    }}
    Copy-Item -LiteralPath $stagedNodeModules -Destination $dstNodeModules -Recurse -Force
  }}
}}
Start-Process -FilePath $exeDst | Out-Null
Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
";
    }
}
