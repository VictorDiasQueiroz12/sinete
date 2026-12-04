# Bundle the Windows x64 desktop preview for a user to run from an extracted ZIP.
param(
    [Parameter(Mandatory)]
    [string] $BinaryDirectory,
    [Parameter(Mandatory)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$repo = Join-Path $PSScriptRoot '../..'
$executables = @('sinete-agent-ui.exe', 'sinete-agent.exe')
$archiveName = 'sinete-windows-x86_64-preview.zip'
$output = New-Item -Force -ItemType Directory -Path $OutputDirectory
$archive = Join-Path $output.FullName $archiveName
if (Test-Path -LiteralPath $archive) {
    throw "$archiveName already exists. Choose a different output directory."
}

# Check the executable's PE architecture before assigning the x64 asset name.
foreach ($executable in $executables) {
    $binary = Join-Path $BinaryDirectory $executable
    $reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead((Resolve-Path -LiteralPath $binary).Path))
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D) {
            throw 'Expected a Windows executable.'
        }
        $reader.BaseStream.Position = 0x3C
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw 'Expected a Windows x64 executable.'
        }
    }
    finally {
        $reader.Dispose()
    }
}

$stage = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "sinete-preview-$([guid]::NewGuid())")
try {
    $bundle = New-Item -ItemType Directory -Path (Join-Path $stage.FullName 'Sinete Preview')
    $licenses = New-Item -ItemType Directory -Path (Join-Path $bundle.FullName 'Licenses')
    foreach ($executable in $executables) {
        Copy-Item -LiteralPath (Join-Path $BinaryDirectory $executable) -Destination $bundle.FullName
    }
    Copy-Item -LiteralPath (Join-Path $repo 'crates/sinete-agent/README.md') -Destination $bundle.FullName
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'launch.cmd') -Destination (Join-Path $bundle.FullName 'Sinete Preview.cmd')
    Copy-Item -LiteralPath (Join-Path $repo 'LICENSES/Apache-2.0.txt') -Destination $licenses.FullName
    Copy-Item -LiteralPath (Join-Path $repo 'crates/sinete-agent-ui/fonts/OFL.txt') -Destination (Join-Path $licenses.FullName 'Geist-OFL.txt')
    $stagedArchive = Join-Path $stage.FullName $archiveName
    Compress-Archive -LiteralPath $bundle.FullName -DestinationPath $stagedArchive

    $unpacked = Join-Path $stage.FullName 'unpacked'
    Expand-Archive -LiteralPath $stagedArchive -DestinationPath $unpacked
    foreach ($executable in $executables) {
        $packaged = Join-Path (Join-Path $unpacked 'Sinete Preview') $executable
        $binary = Join-Path $BinaryDirectory $executable
        if ((Get-FileHash -LiteralPath $packaged).Hash -ne (Get-FileHash -LiteralPath $binary).Hash) {
            throw 'The packaged executable differs from the build.'
        }
    }
    [System.IO.File]::Move($stagedArchive, $archive)
    $digest = (Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant()
    Write-Output "$digest  $archiveName"
}
finally {
    Remove-Item -LiteralPath $stage.FullName -Recurse -Force
}
