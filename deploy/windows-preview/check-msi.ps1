# Install the MSI silently, check what it did to a disposable machine, and
# uninstall it again. Needs an administrator (the CI runner is one).
#
#   check-msi.ps1 -Msi dist/sinete-windows-x86_64.msi -LogDirectory logs
param(
    [Parameter(Mandatory)]
    [string] $Msi,
    [Parameter(Mandatory)]
    [string] $LogDirectory
)

$ErrorActionPreference = 'Stop'
$provider = 'Sinete Key Storage Provider'
$dll = Join-Path $env:SystemRoot 'System32\sinete_ksp.dll'
$folder = Join-Path $env:ProgramFiles 'Sinete'
$log = New-Item -Force -ItemType Directory -Path $LogDirectory
$msi = (Resolve-Path -LiteralPath $Msi).Path

function Invoke-Msi([string[]] $Arguments, [string] $Name) {
    $process = Start-Process msiexec.exe -Wait -PassThru -ArgumentList ($Arguments + @('/qn', '/l*v', (Join-Path $log.FullName $Name)))
    # 3010: success, a restart is pending (a program still holds the DLL).
    if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) {
        throw "msiexec $Name failed with $($process.ExitCode)."
    }
}

function Test-Listed { (certutil -csplist | Out-String) -match [regex]::Escape($provider) }

Invoke-Msi @('/i', "`"$msi`"") 'install.log'
if (-not (Test-Path -LiteralPath $dll)) { throw 'The DLL is not in System32.' }
foreach ($name in @('sinete-agent-ui.exe', 'sinete-agent.exe', 'sinete-ksp-setup.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $folder $name))) { throw "$name is not in $folder." }
}
if (-not (Test-Listed)) { throw 'The provider is not registered after the install.' }

Invoke-Msi @('/x', "`"$msi`"") 'uninstall.log'
if (Test-Listed) { throw 'The provider is still registered after the uninstall.' }
if (Test-Path -LiteralPath $dll) { throw 'The DLL is still in System32 after the uninstall.' }
if (Test-Path -LiteralPath $folder) { throw "$folder is still there after the uninstall." }
Write-Output 'The MSI installs, registers, unregisters and removes cleanly.'
# certutil leaves a non-zero exit code even when it lists.
exit 0
