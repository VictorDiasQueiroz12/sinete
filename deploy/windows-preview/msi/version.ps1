# ProductVersion compares only its first three fields (8, 8 and 16 bits).
# Reserve 1024 values per SemVer patch for alpha < beta < rc < final.
function ConvertTo-MsiVersion([string] $Version) {
    if ($Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(alpha|beta|rc)\.([1-9][0-9]*))?$') {
        throw "Unsupported MSI release version: $Version."
    }
    $major = [int] $Matches[1]
    $minor = [int] $Matches[2]
    $patch = [int] $Matches[3]
    $stage = $Matches[4]
    $revision = [int] $Matches[5]
    if ($major -gt 255 -or $minor -gt 255 -or $patch -gt 63 -or $revision -gt 255) {
        throw "MSI release version out of range: $Version."
    }
    $offset = switch ($stage) {
        'alpha' { $revision }
        'beta'  { 256 + $revision }
        'rc'    { 512 + $revision }
        default { 1023 }
    }
    return [version]::new($major, $minor, 1024 * $patch + $offset)
}

function Get-WorkspaceMsiVersion([string] $Repository) {
    $manifest = Get-Content -Raw (Join-Path $Repository 'Cargo.toml')
    if ($manifest -notmatch '(?ms)^\[workspace\.package\][^\[]*?^version\s*=\s*"([^"]+)"') {
        throw 'Cannot read the workspace version from Cargo.toml.'
    }
    return ConvertTo-MsiVersion $Matches[1]
}
