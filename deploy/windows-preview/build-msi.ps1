# Build the Windows installer (MSI) from a release build.
#
#   build-msi.ps1 -BinaryDirectory target/release -OutputDirectory dist
#
# The folder must hold sinete-agent-ui.exe, sinete-agent.exe,
# sinete-ksp-setup.exe and sinete_ksp.dll. The MSI is not signed here: CI
# builds it unsigned and the release signs it. Needs the WiX .NET tool
# (`dotnet tool install --global wix`).
param(
    [Parameter(Mandatory)]
    [string] $BinaryDirectory,
    [Parameter(Mandatory)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$repo = Resolve-Path (Join-Path $PSScriptRoot '../..')
$files = @('sinete-agent-ui.exe', 'sinete-agent.exe', 'sinete-ksp-setup.exe', 'sinete_ksp.dll')
foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath (Join-Path $BinaryDirectory $file))) {
        throw "$file is missing from $BinaryDirectory."
    }
}

# 0.1.0-alpha.8 becomes 0.1.0.8; 0.1.0 becomes 0.1.0.0 (MSI versions are four numbers).
$manifest = Get-Content -Raw (Join-Path $repo 'Cargo.toml')
if ($manifest -notmatch '(?ms)^\[workspace\.package\].*?^version\s*=\s*"(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z]+\.(\d+))?"') {
    throw 'Cannot read the workspace version from Cargo.toml.'
}
$fourth = if ($Matches[4]) { $Matches[4] } else { '0' }
$version = "$($Matches[1]).$($Matches[2]).$($Matches[3]).$fourth"

$output = New-Item -Force -ItemType Directory -Path $OutputDirectory
$msi = Join-Path $output.FullName 'sinete-windows-x86_64.msi'
wix build -arch x64 `
    -d "Version=$version" `
    -d "BinaryDirectory=$((Resolve-Path -LiteralPath $BinaryDirectory).Path)" `
    -o $msi `
    (Join-Path $PSScriptRoot 'msi/sinete.wxs')
if ($LASTEXITCODE -ne 0) { throw 'wix build failed.' }
Write-Output "$((Get-FileHash -LiteralPath $msi).Hash.ToLowerInvariant())  sinete-windows-x86_64.msi"
