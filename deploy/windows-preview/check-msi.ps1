# Exercise the MSI on a disposable, elevated x64 runner.
param(
    [Parameter(Mandatory)]
    [string] $Msi,
    [Parameter(Mandatory)]
    [string] $PreviousMsi,
    [Parameter(Mandatory)]
    [string] $LogDirectory,
    [Parameter(Mandatory)]
    [string] $KspTests,
    [switch] $Signed
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/msi/version.ps1"
. "$PSScriptRoot/msi/verify-signatures.ps1"

$versions = @('0.1.0-alpha.1', '0.1.0-alpha.2', '0.1.0-alpha.255', '0.1.0-beta.1',
    '0.1.0-rc.1', '0.1.0', '0.1.1-alpha.1')
$last = [version] '0.0.0'
foreach ($semver in $versions) {
    $mapped = ConvertTo-MsiVersion $semver
    if ($mapped -le $last) { throw "MSI version order is wrong at $semver." }
    $last = $mapped
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class SineteStorageProviders {
    [DllImport("ncrypt.dll")]
    private static extern int NCryptEnumStorageProviders(out uint count, out IntPtr providers, uint flags);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptFreeBuffer(IntPtr buffer);

    [StructLayout(LayoutKind.Sequential)]
    private struct Provider {
        public IntPtr Name;
        public IntPtr Comment;
    }

    public static bool Contains(string name) {
        int status = NCryptEnumStorageProviders(out uint count, out IntPtr providers, 0);
        if (status != 0) throw new InvalidOperationException($"NCryptEnumStorageProviders failed: 0x{status:X8}");
        try {
            int size = Marshal.SizeOf<Provider>();
            for (int i = 0; i < count; i++) {
                var provider = Marshal.PtrToStructure<Provider>(IntPtr.Add(providers, i * size));
                if (name == Marshal.PtrToStringUni(provider.Name)) return true;
            }
            return false;
        } finally {
            if (providers != IntPtr.Zero) NCryptFreeBuffer(providers);
        }
    }
}
'@

$provider = 'Sinete Key Storage Provider'
$dll = Join-Path $env:SystemRoot 'System32\sinete_ksp.dll'
$folder = Join-Path $env:ProgramFiles 'Sinete'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Sinete.lnk'
$runKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
$uninstall = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
$log = New-Item -Force -ItemType Directory -Path $LogDirectory
$msi = (Resolve-Path -LiteralPath $Msi).Path
$previousMsi = (Resolve-Path -LiteralPath $PreviousMsi).Path
$tests = (Resolve-Path -LiteralPath $KspTests).Path

function Invoke-Msi([string] $Operation, [string] $Package, [string] $Name) {
    $logFile = Join-Path $log.FullName "$Name.log"
    $process = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @(
        $Operation, "`"$Package`"", '/qn', '/norestart', '/l*v', "`"$logFile`""
    )
    if ($process.ExitCode -ne 0) {
        throw "msiexec $Name returned $($process.ExitCode). A clean runner must complete without a reboot."
    }
}

function Get-SineteProduct {
    $products = @(Get-ItemProperty -Path $uninstall | Where-Object {
        $_.DisplayName -eq 'Sinete' -and $_.WindowsInstaller -eq 1
    })
    if ($products.Count -ne 1) { throw "Expected one Sinete MSI product, found $($products.Count)." }
    return $products[0]
}

function Assert-Installed {
    if (-not (Test-Path -LiteralPath $dll)) { throw 'The DLL is not in System32.' }
    foreach ($name in @('sinete-agent-ui.exe', 'sinete-agent.exe', 'sinete-ksp-setup.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $folder $name))) { throw "$name is not in $folder." }
    }
    if (-not [SineteStorageProviders]::Contains($provider)) { throw 'The provider is not registered.' }
    if (-not (Test-Path -LiteralPath $shortcut)) { throw 'The Start menu shortcut is missing.' }
    if (-not (Test-Path -LiteralPath (Join-Path $folder 'installed') -PathType Container)) {
        throw 'The installation marker is missing.'
    }
    $run = Get-ItemPropertyValue -LiteralPath $runKey -Name Sinete
    if ($run -ne ('"{0}"' -f (Join-Path $folder 'sinete-agent-ui.exe'))) {
        throw 'The autostart entry does not launch the installed app.'
    }
}

if ($Signed) { $publisher = Assert-SignedFile $msi }
Invoke-Msi '/i' $previousMsi 'install'
Assert-Installed
$old = Get-SineteProduct

Invoke-Msi '/i' $msi 'upgrade'
Assert-Installed
$new = Get-SineteProduct
if ($new.PSChildName -eq $old.PSChildName -or [version] $new.DisplayVersion -le [version] $old.DisplayVersion) {
    throw 'The upgrade did not replace the previous MSI with a newer product.'
}

if ($Signed) {
    foreach ($file in @($dll, (Join-Path $folder 'sinete-agent-ui.exe'),
            (Join-Path $folder 'sinete-agent.exe'), (Join-Path $folder 'sinete-ksp-setup.exe'))) {
        if ((Assert-SignedFile $file) -ne $publisher) { throw 'The payload and MSI have different signers.' }
    }
}
# The release KSP accepts the pipe only from the installed agent image path.
$agent = Join-Path $folder 'sinete-agent-ui.exe'
$backup = "$agent.original"
if (Test-Path -LiteralPath $backup) { throw 'The installed agent backup path is already in use.' }
Move-Item -LiteralPath $agent -Destination $backup
try {
    Copy-Item -LiteralPath $tests -Destination $agent
    & $agent --ignored --nocapture --test-threads=1 ksp_signs_
    if ($LASTEXITCODE -ne 0) { throw 'The installed KSP failed the CNG end-to-end tests.' }
} finally {
    if (Test-Path -LiteralPath $agent) { Remove-Item -LiteralPath $agent }
    Move-Item -LiteralPath $backup -Destination $agent
}

Invoke-Msi '/x' $msi 'uninstall'
if ([SineteStorageProviders]::Contains($provider)) { throw 'The provider is still registered.' }
if (Test-Path -LiteralPath $dll) { throw 'The DLL is still in System32.' }
if (Test-Path -LiteralPath $folder) { throw "$folder is still there after the uninstall." }
if (Test-Path -LiteralPath $shortcut) { throw 'The Start menu shortcut is still there.' }
if ((Test-Path -LiteralPath $runKey) -and (Get-Item -LiteralPath $runKey).GetValueNames() -contains 'Sinete') {
    throw 'The autostart entry is still there.'
}
Write-Output 'The MSI installs, upgrades, signs through CNG and uninstalls cleanly.'
