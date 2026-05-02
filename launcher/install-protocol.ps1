$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
$publishDir = Join-Path $PSScriptRoot "PamNativeLauncher\bin\Release\net8.0-windows\win-x64\publish"
$launcherExe = Join-Path $publishDir "PamNativeLauncher.exe"

if (-not (Test-Path $launcherExe)) {
  Write-Host "Launcher binary not found. Publishing self-contained executable first..."
  dotnet publish (Join-Path $PSScriptRoot "PamNativeLauncher\PamNativeLauncher.csproj") -c Release | Out-Host
}

if (-not (Test-Path $launcherExe)) {
  throw "PamNativeLauncher.exe was not produced."
}

$protocolKey = "HKCU:\Software\Classes\pamnative"
New-Item -Path $protocolKey -Force | Out-Null
Set-ItemProperty -Path $protocolKey -Name "(default)" -Value "URL:PAM Native Launcher Protocol"
New-ItemProperty -Path $protocolKey -Name "URL Protocol" -Value "" -PropertyType String -Force | Out-Null

$commandKey = Join-Path $protocolKey "shell\open\command"
New-Item -Path $commandKey -Force | Out-Null
$commandValue = "`"$launcherExe`" `"%1`""
Set-ItemProperty -Path $commandKey -Name "(default)" -Value $commandValue

Write-Host "Registered pamnative:// protocol for $launcherExe"
