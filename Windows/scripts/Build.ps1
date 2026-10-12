param([string]$Dotnet = '', [switch]$UnlockedRestore)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (!$Dotnet) {
  $isolated = Join-Path $env:LOCALAPPDATA 'EdgeSwitchBuild\20261011-x64\dotnet\dotnet.exe'
  if (Test-Path $isolated) { $Dotnet = $isolated } else { $Dotnet = (Get-Command dotnet -ErrorAction Stop).Source }
}
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
Push-Location $root
try {
  $version = & $Dotnet --version
  if ($LASTEXITCODE -ne 0 -or $version -ne '10.0.401') { throw 'This source release requires SDK 10.0.401; see Bootstrap-SDK.ps1.' }
  $restore = @('restore', 'EdgeSwitch.sln')
  if (!$UnlockedRestore) { $restore += '--locked-mode' }
  & $Dotnet @restore
  if ($LASTEXITCODE -ne 0) { throw 'Restore failed' }
  & $Dotnet build EdgeSwitch.sln -c Release --no-restore
  if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
  Write-Output 'Release compiled. No test runner, production app, UAC or hosts operation was executed.'
} finally { Pop-Location }
