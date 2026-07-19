# EnigmaVault Windows x64 build script
# Usage (from the windows folder):
#   .\build.ps1              # Debug app (Windows only) + tests
#   .\build.ps1 -Publish     # Release self-contained win-x64 .exe + tests
#   .\build.ps1 -SkipTests   # skip xUnit
#   .\build.ps1 -Publish -Installer
#   .\build.ps1 -CoreOnly    # Core + tests only (works on macOS/Linux too)
param(
    [switch]$Publish,
    [switch]$SkipTests,
    [switch]$Installer,
    [switch]$CoreOnly
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

function Test-IsWindowsHost {
    if ($env:OS -eq "Windows_NT") { return $true }
    try {
        return [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
            [System.Runtime.InteropServices.OSPlatform]::Windows)
    } catch {
        return $false
    }
}

$onWindows = Test-IsWindowsHost
if ($CoreOnly -or -not $onWindows) {
    if (-not $onWindows -and -not $CoreOnly) {
        Write-Host @"
This host is not Windows. The WPF UI (EnigmaVault.csproj / net8.0-windows) can only be built on Windows.

Building Core library + tests only. On a Windows PC run:
  cd windows
  .\build.ps1 -Publish
"@
    }
    $CoreOnly = $true
}

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Write-Error @"
.NET SDK not found. Install .NET 8 SDK (or newer) from:
  https://dotnet.microsoft.com/download/dotnet/8.0

Then from the windows folder:
  .\build.ps1 -Publish
"@
}

$dotnetVersion = (dotnet --version 2>$null).Trim()
Write-Host "Using .NET SDK $dotnetVersion (need 8.0+ to target net8.0)"

# Pin is soft via global.json rollForward=latestMajor; still warn if clearly too old.
if ($dotnetVersion -match '^(\d+)\.') {
    $major = [int]$Matches[1]
    if ($major -lt 8) {
        Write-Error "EnigmaVault requires .NET SDK 8 or newer (found: $dotnetVersion)."
    }
}

if ($onWindows) {
    $running = Get-Process -Name "EnigmaVault" -ErrorAction SilentlyContinue
    if ($running) {
        Write-Host "Closing running EnigmaVault instance(s) so the build can overwrite EnigmaVault.exe..."
        $running | Stop-Process -Force
        Start-Sleep -Seconds 1
        if (Get-Process -Name "EnigmaVault" -ErrorAction SilentlyContinue) {
            Write-Error @"
EnigmaVault is still running and locking the output executable.
Close all EnigmaVault windows and try again.
"@
        }
    }
}

$iconPath = Join-Path $Root "EnigmaVault\Resources\AppIcon.ico"
if (-not (Test-Path $iconPath)) {
    Write-Host "Building application icon (AppIcon.ico missing)..."
    $iconScript = Join-Path $Root "make-icon.ps1"
    if (-not (Test-Path $iconScript)) {
        Write-Error "make-icon.ps1 not found and AppIcon.ico is missing."
    }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $iconScript
    if ($LASTEXITCODE -ne 0 -and -not (Test-Path $iconPath)) {
        Write-Error "Failed to create AppIcon.ico. Fix make-icon.ps1 or place a valid ICO at EnigmaVault\Resources\AppIcon.ico"
    }
} else {
    Write-Host "Using existing AppIcon.ico"
}

Write-Host "Restoring packages..."
dotnet restore EnigmaVault.sln
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipTests) {
    Write-Host "Running tests (EnigmaVault.Core)..."
    dotnet test EnigmaVault.Tests/EnigmaVault.Tests.csproj -c Release --no-restore
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($CoreOnly) {
    Write-Host "Building EnigmaVault.Core (Release)..."
    dotnet build EnigmaVault.Core/EnigmaVault.Core.csproj -c Release --no-restore
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "Done: Core + tests only (no WPF app on this host)."
    exit 0
}

if ($Publish) {
    Write-Host "Building Release solution..."
    dotnet build EnigmaVault.sln -c Release --no-restore
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "Publishing win-x64 self-contained executable..."
    # Restore with RID so Microsoft.NETCore.App / WindowsDesktop runtime packs
    # are downloaded (NETSDK1112 if solution restore was RID-less).
    dotnet restore EnigmaVault/EnigmaVault.csproj -r win-x64
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    # Explicit /p avoids sticky RIDs from prior builds in some VS setups
    dotnet publish EnigmaVault/EnigmaVault.csproj `
        -c Release `
        -r win-x64 `
        --self-contained true `
        -p:PublishSingleFile=true `
        -p:IncludeNativeLibrariesForSelfExtract=true `
        -p:EnableCompressionInSingleFile=true `
        -p:RuntimeIdentifier=win-x64 `
        --no-restore
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $Output = Join-Path $Root "EnigmaVault\bin\Release\net8.0-windows\win-x64\publish\EnigmaVault.exe"
    if (-not (Test-Path $Output)) {
        Write-Error "Publish finished but executable not found at:`n  $Output"
    }
    Write-Host "Done: $Output"

    if ($Installer) {
        & (Join-Path $Root "make-installer.ps1") -SkipPublish
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
} else {
    # Do not pass -p:RuntimeIdentifier on the .sln (NETSDK1134). EnigmaVault.csproj
    # already defaults RuntimeIdentifier to win-x64 for local Debug builds.
    Write-Host "Building Debug (win-x64)..."
    dotnet build EnigmaVault.sln -c Debug --no-restore
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $Output = Join-Path $Root "EnigmaVault\bin\Debug\net8.0-windows\win-x64\EnigmaVault.exe"
    if (-not (Test-Path $Output)) {
        # Fallback path if RID output layout differs
        $alt = Get-ChildItem -Path (Join-Path $Root "EnigmaVault\bin\Debug") -Filter EnigmaVault.exe -Recurse -ErrorAction SilentlyContinue |
            Select-Object -First 1 -ExpandProperty FullName
        if ($alt) {
            Write-Host "Done: $alt"
        } else {
            Write-Error "Build succeeded but EnigmaVault.exe was not found under EnigmaVault\bin\Debug."
        }
    } else {
        Write-Host "Done: $Output"
    }
}
