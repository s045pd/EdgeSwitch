param([string]$Dotnet = '', [string]$Destination = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (!$Dotnet) {
  $isolated = Join-Path $env:LOCALAPPDATA 'EdgeSwitchBuild\20261011-x64\dotnet\dotnet.exe'
  if (Test-Path $isolated) { $Dotnet = $isolated } else { $Dotnet = (Get-Command dotnet -ErrorAction Stop).Source }
}
if (!$Destination) { $Destination = Join-Path $root ('publish\EdgeSwitch-Windows-x64-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
$Destination = [IO.Path]::GetFullPath($Destination)
if (Test-Path $Destination) { throw 'Publish destination must be a new directory. Existing deliverables are not overwritten.' }
& (Join-Path $PSScriptRoot 'Build.ps1') -Dotnet $Dotnet
Push-Location $root
try {
  New-Item -ItemType Directory -Path $Destination | Out-Null
  foreach ($item in @(@('src\EdgeSwitch.Windows\EdgeSwitch.Windows.csproj', $Destination), @('src\EdgeSwitch.Writer\EdgeSwitch.Writer.csproj', (Join-Path $Destination 'Writer')))) {
    & $Dotnet restore $item[0] -r win-x64 -p:SelfContained=true --locked-mode
    if ($LASTEXITCODE -ne 0) { throw ('Publish restore failed: ' + $item[0]) }
    & $Dotnet publish $item[0] -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false -p:PublishTrimmed=false -p:RuntimeFrameworkVersion=10.0.12 --no-restore -o $item[1]
    if ($LASTEXITCODE -ne 0) { throw ('Publish failed: ' + $item[0]) }
  }
  # dotnet publish omits the runtime-pack root license files. Preserve the exact
  # restored pack notices, not unrelated SDK licenses or a hand-written substitute.
  $assets = Get-Content -Raw -LiteralPath 'src\EdgeSwitch.Windows\obj\project.assets.json' | ConvertFrom-Json
  $packageFolders = @($assets.packageFolders.PSObject.Properties.Name)
  function Find-PackFile([string]$RelativePath) {
    foreach ($folder in $packageFolders) {
      $candidate = Join-Path $folder $RelativePath
      if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw ('Missing restored runtime license: ' + $RelativePath)
  }
  $coreLicense = Find-PackFile 'microsoft.netcore.app.runtime.win-x64\10.0.12\LICENSE.TXT'
  $coreNotices = Find-PackFile 'microsoft.netcore.app.runtime.win-x64\10.0.12\THIRD-PARTY-NOTICES.TXT'
  foreach ($runtimeDirectory in @($Destination, (Join-Path $Destination 'Writer'))) {
    Copy-Item -LiteralPath $coreLicense -Destination (Join-Path $runtimeDirectory 'LICENSE.txt')
    Copy-Item -LiteralPath $coreNotices -Destination (Join-Path $runtimeDirectory 'THIRD-PARTY-NOTICES.txt')
  }
  $desktopLicense = Find-PackFile 'microsoft.windowsdesktop.app.runtime.win-x64\10.0.12\LICENSE'
  New-Item -ItemType Directory -Path (Join-Path $Destination 'Licenses') | Out-Null
  Copy-Item -LiteralPath $desktopLicense -Destination (Join-Path $Destination 'Licenses\WindowsDesktop-LICENSE.txt')
  foreach ($doc in @('README.zh-CN.md','TESTING.md','SECURITY.md','NETWORK.md','THIRD-PARTY-NOTICES.md','BUILD-REPORT.md','SAFETY.zh-CN.md')) {
    Copy-Item -LiteralPath (Join-Path $root $doc) -Destination $Destination
  }
  Get-ChildItem -LiteralPath $Destination -Recurse -Filter '*.pdb' | Remove-Item
  $lines = Get-ChildItem -LiteralPath $Destination -Recurse -File | Sort-Object FullName | ForEach-Object {
    $relative = $_.FullName.Substring($Destination.Length + 1).Replace('\','/')
    ((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $relative)
  }
  [IO.File]::WriteAllLines((Join-Path $Destination 'FILES.sha256'), [string[]]$lines, (New-Object Text.UTF8Encoding($false)))
  # Windows PowerShell 5.1 Compress-Archive writes backslash entry names.
  # Explicit ZIP paths keep the portable package valid for non-Windows readers too.
  Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
  $archive = [IO.Compression.ZipFile]::Open(($Destination + '.zip'), [IO.Compression.ZipArchiveMode]::Create)
  try {
    $parent = Split-Path $Destination -Parent
    Get-ChildItem -LiteralPath $Destination -Recurse -File | Sort-Object FullName | ForEach-Object {
      $entryName = $_.FullName.Substring($parent.Length + 1).Replace('\','/')
      [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $_.FullName, $entryName, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
  } finally { $archive.Dispose() }
  Write-Output ('Self-contained unsigned win-x64 package: ' + $Destination + '.zip')
  Write-Output 'Only compiled and packaged; no functional tests or system changes executed.'
} finally { Pop-Location }
