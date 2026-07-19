# Register .enigma file association for EnigmaVault (per-user, no admin required)
param(
    [string]$ExePath = (Join-Path $PSScriptRoot "EnigmaVault\bin\Release\net8.0-windows\win-x64\publish\EnigmaVault.exe")
)

if (-not (Test-Path $ExePath)) {
    Write-Error "EnigmaVault.exe not found at: $ExePath`nBuild first with: .\build.ps1 -Publish"
    exit 1
}

$ExePath = (Resolve-Path $ExePath).Path
$ProgId = "EnigmaVault.Archive"
$Extension = ".enigma"

New-Item -Path "HKCU:\Software\Classes\$Extension" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\$Extension" -Name "(default)" -Value $ProgId

New-Item -Path "HKCU:\Software\Classes\$ProgId" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\$ProgId" -Name "(default)" -Value "EnigmaVault Archive"
Set-ItemProperty -Path "HKCU:\Software\Classes\$ProgId" -Name "FriendlyTypeName" -Value "EnigmaVault Archive"

New-Item -Path "HKCU:\Software\Classes\$ProgId\DefaultIcon" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\$ProgId\DefaultIcon" -Name "(default)" -Value "`"$ExePath`",0"

New-Item -Path "HKCU:\Software\Classes\$ProgId\shell\open\command" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\$ProgId\shell\open\command" -Name "(default)" -Value "`"$ExePath`" `"%1`""

Write-Host "Registered $Extension to open with $ExePath"
Write-Host "Double-clicking .enigma files will launch EnigmaVault and decrypt."