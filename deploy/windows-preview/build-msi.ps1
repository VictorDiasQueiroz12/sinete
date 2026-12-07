# Build the offline installer from a staged x64 build. The caller signs the
# payload before building and signs the MSI afterwards when releasing.
param(
    [Parameter(Mandatory)]
    [string] $BinaryDirectory,
    [Parameter(Mandatory)]
    [string] $OutputDirectory,
    [switch] $UpgradeFixture
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/msi/version.ps1"

$repo = Resolve-Path (Join-Path $PSScriptRoot '../..')
$files = @('sinete-agent-ui.exe', 'sinete-agent.exe', 'sinete-ksp-setup.exe', 'sinete_ksp.dll')
foreach ($file in $files) {
    $path = (Resolve-Path -LiteralPath (Join-Path $BinaryDirectory $file)).Path
    $reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead($path))
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D) { throw "$file is not a Windows executable." }
        $reader.BaseStream.Position = 0x3C
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw "$file is not x64."
        }
    }
    finally { $reader.Dispose() }
}

$manifest = Get-Content -Raw (Join-Path $repo 'Cargo.toml')
if ($manifest -notmatch '(?ms)^\[workspace\.package\][^\[]*?^version\s*=\s*"([^"]+)"') {
    throw 'Cannot read the workspace version from Cargo.toml.'
}
$version = ConvertTo-MsiVersion $Matches[1]
if ($UpgradeFixture) {
    # Build a distinct, older MSI even before the first public MSI release.
    $version = [version]::new($version.Major, $version.Minor, ($version.Build - 1))
}

$output = New-Item -Force -ItemType Directory -Path $OutputDirectory
$msi = Join-Path $output.FullName 'sinete-windows-x86_64.msi'
$license = Join-Path ([IO.Path]::GetTempPath()) "sinete-$([guid]::NewGuid()).rtf"
try {
    $apache = (Get-Content -Raw (Join-Path $repo 'LICENSES/Apache-2.0.txt')).Replace('\', '\\').Replace('{', '\{').Replace('}', '\}')
    $rtf = '{\rtf1\ansi ' + ($apache -replace '\r?\n', "\par`n") + '}'
    [IO.File]::WriteAllText($license, $rtf, [Text.Encoding]::ASCII)
    wix build -arch x64 -ext WixToolset.UI.wixext/7.0.1 `
        -d "Version=$version" `
        -d "BinaryDirectory=$((Resolve-Path -LiteralPath $BinaryDirectory).Path)" `
        -d "Repo=$($repo.Path)" -d "LicenseRtf=$license" `
        -o $msi `
        (Join-Path $PSScriptRoot 'msi/sinete.wxs')
    if ($LASTEXITCODE -ne 0) { throw 'wix build failed.' }
}
finally {
    Remove-Item -LiteralPath $license -ErrorAction SilentlyContinue
}
Write-Output "$((Get-FileHash -LiteralPath $msi).Hash.ToLowerInvariant())  sinete-windows-x86_64.msi"
