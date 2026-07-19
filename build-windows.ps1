# Convenience wrapper — run the Windows build from the repo root.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildScript = Join-Path $Root "windows\build.ps1"

if (-not (Test-Path $BuildScript)) {
    Write-Error "Windows build script not found: $BuildScript"
}

& $BuildScript @args
exit $LASTEXITCODE
