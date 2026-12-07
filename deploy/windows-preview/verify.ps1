# Verify a Windows x64 preview ZIP: its checksum against the published
# SHA256SUMS, the files inside against the bundled SHA256SUMS, and that the
# executables are x64. The Windows counterpart of deploy/macos-preview/verify.sh.
#
#   verify.ps1 -Archive sinete-windows-x86_64-preview.zip [-Checksums SHA256SUMS]
#
# -Checksums is the SHA256SUMS file published with the release. -ExpandTo keeps
# the expanded archive in that (new or empty) directory instead of deleting it.
param(
    [Parameter(Mandatory)]
    [string] $Archive,
    [string] $Checksums,
    [string] $ExpandTo
)

$ErrorActionPreference = 'Stop'
$bundleName = 'Sinete Preview'
$executables = @('sinete-agent-ui.exe', 'sinete-agent.exe')
$expected = @(
    'sinete-agent-ui.exe',
    'sinete-agent.exe',
    'README.md',
    'Sinete Preview - Demo.cmd',
    'Sinete Preview - Real.cmd',
    'agent.sample.toml',
    'verify.ps1',
    'Licenses/Apache-2.0.txt',
    'Licenses/Geist-OFL.txt'
)
$listFile = 'SHA256SUMS'

function Test-X64Executable([string] $Path) {
    $reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead($Path))
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D) {
            return $false
        }
        $reader.BaseStream.Position = 0x3C
        $reader.BaseStream.Position = $reader.ReadUInt32()
        return ($reader.ReadUInt32() -eq 0x00004550 -and $reader.ReadUInt16() -eq 0x8664)
    }
    finally {
        $reader.Dispose()
    }
}

function Read-Sums([string] $Path) {
    $sums = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if ($line -match '^([0-9a-fA-F]{64}) [ *](.+)$') {
            $sums[$Matches[2]] = $Matches[1].ToLowerInvariant()
        }
        elseif ($line.Trim()) {
            throw "Unreadable line in ${Path}: $line"
        }
    }
    return $sums
}

$Archive = (Resolve-Path -LiteralPath $Archive).Path
if ($Checksums) {
    $published = Read-Sums (Resolve-Path -LiteralPath $Checksums).Path
    $name = Split-Path -Leaf $Archive
    if (-not $published.ContainsKey($name)) {
        throw "$name is not listed in the published checksums."
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant()
    if ($actual -ne $published[$name]) {
        throw "$name does not match the published checksum."
    }
    Write-Host "archive checksum ok: $name $actual"
}

$ownScratch = -not $ExpandTo
$scratch = if ($ownScratch) {
    Join-Path ([System.IO.Path]::GetTempPath()) "sinete-verify-$([guid]::NewGuid())"
}
else {
    $ExpandTo
}
try {
    Expand-Archive -LiteralPath $Archive -DestinationPath $scratch
    $bundle = Join-Path $scratch $bundleName
    if (-not (Test-Path -LiteralPath $bundle -PathType Container)) {
        throw "The archive has no '$bundleName' folder."
    }

    $present = Get-ChildItem -LiteralPath $bundle -Recurse -File | ForEach-Object {
        [System.IO.Path]::GetRelativePath($bundle, $_.FullName).Replace('\', '/')
    }
    foreach ($file in $expected + $listFile) {
        if ($present -notcontains $file) {
            throw "The archive lacks $file."
        }
    }
    foreach ($file in $present) {
        if ($file -ne $listFile -and $expected -notcontains $file) {
            throw "The archive holds an unexpected file: $file."
        }
    }

    $bundled = Read-Sums (Join-Path $bundle $listFile)
    foreach ($file in $expected) {
        if (-not $bundled.ContainsKey($file)) {
            throw "$file is not listed in $listFile."
        }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $bundle $file)).Hash.ToLowerInvariant()
        if ($actual -ne $bundled[$file]) {
            throw "$file does not match $listFile."
        }
    }
    Write-Host "bundled checksums ok: $($expected.Count) files"

    foreach ($executable in $executables) {
        if (-not (Test-X64Executable (Join-Path $bundle $executable))) {
            throw "$executable is not a Windows x64 executable."
        }
    }
    Write-Host "executables are x64: $($executables -join ', ')"

    $demo = Get-Content -Raw -LiteralPath (Join-Path $bundle 'Sinete Preview - Demo.cmd')
    $real = Get-Content -Raw -LiteralPath (Join-Path $bundle 'Sinete Preview - Real.cmd')
    if ($demo -notmatch '--demo') {
        throw 'The demo launcher does not start --demo.'
    }
    if ($real -match '--demo' -or $real -notmatch 'sinete-agent-ui\.exe') {
        throw 'The real-mode launcher must start the app without --demo.'
    }
    Write-Host 'launchers ok'
}
finally {
    if ($ownScratch -and (Test-Path -LiteralPath $scratch)) {
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
}
