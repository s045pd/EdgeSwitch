$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$root=Join-Path $env:LOCALAPPDATA 'EdgeSwitchBuild\20261011-x64'
New-Item -ItemType Directory -Force -Path $root | Out-Null
$zip=Join-Path $root 'dotnet-sdk-10.0.401-win-x64.zip'
$url='https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.401/dotnet-sdk-10.0.401-win-x64.zip'
$hash='24b670ad3d923bfcf47df6c3b034152398b42f6dbc388e10d783aee1cfb5e5817d399fc0ae2a12cfa822a55e61d34830ccb15c50ef6efee437ab874bb7c79430'
$target=Join-Path $root 'dotnet'
if (!(Test-Path (Join-Path $target 'dotnet.exe'))) {
 Write-Output 'Downloading isolated Microsoft .NET 10.0.401 SDK'
 Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
 if ((Get-FileHash $zip -Algorithm SHA512).Hash.ToLowerInvariant() -ne $hash) { throw 'SDK checksum mismatch' }
 Write-Output 'SDK SHA512 verified; expanding'
 Expand-Archive -LiteralPath $zip -DestinationPath $target
}
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1';$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1';$env:DOTNET_NOLOGO='1'
& (Join-Path $target 'dotnet.exe') --info
if ($LASTEXITCODE -ne 0) {exit $LASTEXITCODE}
