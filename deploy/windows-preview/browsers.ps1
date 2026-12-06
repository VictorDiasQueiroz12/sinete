# Print the runner image and the Chrome and Edge installations found by the
# same rules the app uses (fixed install paths, then the App Paths registry
# keys), with their versions. Informational: it never fails the build.
$ErrorActionPreference = 'Continue'
Write-Host "image: $env:ImageOS $env:ImageVersion"
Write-Host "os: $([System.Environment]::OSVersion.VersionString)"

$fixed = @()
foreach ($root in $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA) {
    if ($root) {
        $fixed += Join-Path $root 'Google\Chrome\Application\chrome.exe'
        $fixed += Join-Path $root 'Microsoft\Edge\Application\msedge.exe'
    }
}
$registry = @()
foreach ($exe in 'chrome.exe', 'msedge.exe') {
    foreach ($hive in 'HKLM\SOFTWARE', 'HKLM\SOFTWARE\WOW6432Node', 'HKCU\SOFTWARE') {
        $key = "$hive\Microsoft\Windows\CurrentVersion\App Paths\$exe"
        $line = & reg.exe query $key /ve 2>$null | Select-String 'REG_SZ\s+(.+)$'
        if ($line) {
            $registry += $line.Matches[0].Groups[1].Value.Trim().Trim('"')
        }
    }
}
foreach ($path in $registry) {
    Write-Host "registry App Paths names: $path"
}
foreach ($path in ($fixed + $registry | Select-Object -Unique)) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $version = (Get-Item -LiteralPath $path).VersionInfo.ProductVersion
        $source = if ($fixed -contains $path) { 'fixed path' } else { 'registry' }
        Write-Host "found: $path (version $version, $source)"
    }
}
# A failed reg.exe query (key absent) must not fail this step.
exit 0
