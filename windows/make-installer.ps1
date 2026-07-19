# Build EnigmaVault Windows installer (Inno Setup 6)
param(
    [switch]$SkipPublish,
    [switch]$InstallInnoSetup
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallerDir = Join-Path $Root "installer"
$IssFile = Join-Path $InstallerDir "EnigmaVault.iss"
$PublishExe = Join-Path $Root "EnigmaVault\bin\Release\net8.0-windows\win-x64\publish\EnigmaVault.exe"
$AppInfoFile = Join-Path $Root "EnigmaVault.Core\AppInfo.cs"

function Get-AppVersion {
    $content = Get-Content $AppInfoFile -Raw
    if ($content -match 'Version\s*=\s*"([^"]+)"') {
        return $Matches[1]
    }
    throw "Could not read version from $AppInfoFile"
}

function Find-InnoSetupCompiler {
    $candidates = @(
        "$env:LocalAppData\Programs\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    )

    foreach ($path in $candidates) {
        if (Test-Path $path) {
            return (Resolve-Path $path).Path
        }
    }

    return $null
}

function Install-InnoSetup {
    Write-Host "Inno Setup 6 not found. Attempting install via winget..."
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if (-not $winget) {
        throw @"
Inno Setup 6 is required to build the installer.
Install it from https://jrsoftware.org/isdl.php
or rerun with -InstallInnoSetup after installing winget.
"@
    }

    & winget install --id JRSoftware.InnoSetup -e --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) {
        throw "winget failed to install Inno Setup (exit $LASTEXITCODE)."
    }
}

Set-Location $Root

if (-not $SkipPublish) {
    Write-Host "Publishing EnigmaVault..."
    & (Join-Path $Root "build.ps1") -Publish
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not (Test-Path $PublishExe)) {
    Write-Error "Published executable not found: $PublishExe"
    exit 1
}

$version = Get-AppVersion
Write-Host "Building installer for EnigmaVault $version..."

$iscc = Find-InnoSetupCompiler
if (-not $iscc) {
    if ($InstallInnoSetup) {
        Install-InnoSetup
        $iscc = Find-InnoSetupCompiler
    } else {
        Write-Host "Inno Setup 6 not found. Attempting install via winget..."
        try {
            Install-InnoSetup
            $iscc = Find-InnoSetupCompiler
        } catch {
            throw @"
Inno Setup compiler (ISCC.exe) not found.
Install Inno Setup 6 from https://jrsoftware.org/isdl.php
or rerun: .\make-installer.ps1 -InstallInnoSetup
"@
        }
    }
}

if (-not $iscc) {
    throw "Inno Setup compiler (ISCC.exe) not found after install attempt."
}

$publishDir = (Resolve-Path (Split-Path -Parent $PublishExe)).Path
# Quote paths so ISCC handles spaces (e.g. "EnigmaVault 2.4.0" in Desktop path).
$defines = @(
    "/DMyAppVersion=$version",
    "/DMyAppPublishDir=`"$publishDir`""
)

& $iscc $defines $IssFile
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$output = Join-Path $InstallerDir "output\EnigmaVault-$version-win-x64-setup.exe"
if (Test-Path $output) {
    Write-Host "Done: $output"
} else {
    Write-Error "Installer build finished but output was not found: $output"
    exit 1
}