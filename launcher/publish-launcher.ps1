$ErrorActionPreference = "Stop"
dotnet publish (Join-Path $PSScriptRoot "PamNativeLauncher\PamNativeLauncher.csproj") -c Release
Write-Host "Published launcher to bin\\Release\\net8.0-windows\\win-x64\\publish"
