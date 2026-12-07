# Run what the Windows preview ZIP ships, from a clean directory, and fail
# with the reason when anything does not work. CI runs this on the Windows
# runner after package.ps1.
#
#   smoke.ps1 -Archive dist/sinete-windows-x86_64-preview.zip `
#             -ExpectedVersion 1.2.3 -OutputDirectory smoke-out
#
# It checks that sinete-agent.exe reports the workspace version and refuses a
# address that does not exist with the fixed message, and that
# sinete-agent-ui.exe, in demo mode and in real mode with an empty data
# folder, keeps running and shows
# a top-level window. Screenshots and the app log go to -OutputDirectory.
param(
    [Parameter(Mandatory)]
    [string] $Archive,
    [Parameter(Mandatory)]
    [string] $ExpectedVersion,
    [Parameter(Mandatory)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$Archive = (Resolve-Path -LiteralPath $Archive).Path
$out = New-Item -Force -ItemType Directory -Path $OutputDirectory
$work = Join-Path ([System.IO.Path]::GetTempPath()) "sinete-smoke-$([guid]::NewGuid())"
$logFile = Join-Path $env:LOCALAPPDATA 'Sinete\agent-ui.log'
$screenshotsWork = $true

Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SineteWin32 {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out RECT rect);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
'@
[void][SineteWin32]::SetProcessDPIAware()

function Save-Screenshot([System.Diagnostics.Process] $Process, [string] $Name) {
    try {
        $rect = New-Object SineteWin32+RECT
        if (-not [SineteWin32]::GetWindowRect($Process.MainWindowHandle, [ref] $rect)) {
            throw 'GetWindowRect failed'
        }
        $width = $rect.Right - $rect.Left
        $height = $rect.Bottom - $rect.Top
        $bitmap = New-Object System.Drawing.Bitmap $width, $height
        try {
            $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
            try {
                $graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $bitmap.Size)
            }
            finally {
                $graphics.Dispose()
            }
            $colors = @{}
            for ($x = 0; $x -lt $width; $x += [Math]::Max(1, [int]($width / 24))) {
                for ($y = 0; $y -lt $height; $y += [Math]::Max(1, [int]($height / 24))) {
                    $colors[$bitmap.GetPixel($x, $y).ToArgb()] = $true
                }
            }
            $path = Join-Path $out.FullName "$Name.png"
            $bitmap.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
            Write-Host "$Name screenshot: ${width}x${height} px, $($colors.Count) distinct colours sampled, saved to $path"
            if ($colors.Count -lt 3) {
                Write-Warning "$Name screenshot looks blank; the window may not have drawn."
            }
        }
        finally {
            $bitmap.Dispose()
        }
    }
    catch {
        $script:screenshotsWork = $false
        Write-Warning "$Name screenshot skipped: $($_.Exception.Message)"
    }
}

function Test-GuiWindow([string] $Executable, [string[]] $Arguments, [string] $Name) {
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru
    try {
        $deadline = (Get-Date).AddSeconds(45)
        while ((Get-Date) -lt $deadline) {
            if ($process.HasExited) {
                throw "$Name exited early with code $($process.ExitCode)."
            }
            $process.Refresh()
            if ($process.MainWindowHandle -ne 0 -and $process.MainWindowTitle) {
                break
            }
            Start-Sleep -Milliseconds 500
        }
        if ($process.MainWindowHandle -eq 0) {
            throw "$Name has no top-level window after 45 s. This runner may not provide an interactive desktop; the window check cannot pass."
        }
        Start-Sleep -Seconds 5
        $process.Refresh()
        if ($process.HasExited) {
            throw "$Name stopped during the 5 s check with code $($process.ExitCode)."
        }
        if ($process.MainWindowTitle -notmatch 'Sinete') {
            throw "$Name window title is '$($process.MainWindowTitle)'."
        }
        Write-Host "$Name alive: pid $($process.Id), MainWindowHandle $($process.MainWindowHandle), MainWindowTitle '$($process.MainWindowTitle)', Responding $($process.Responding)"
        Save-Screenshot $process $Name
    }
    finally {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        [void] $process.WaitForExit(10000)
    }
}

try {
    # The repository's verifier first, then the one inside the ZIP.
    & (Join-Path $PSScriptRoot 'verify.ps1') -Archive $Archive -ExpandTo $work | Out-Host
    $bundle = Join-Path $work 'Sinete Preview'
    Push-Location $bundle
    try {
        & (Join-Path $bundle 'verify.ps1') -Archive $Archive | Out-Host
    }
    finally {
        Pop-Location
    }
    $agent = Join-Path $bundle 'sinete-agent.exe'
    $ui = Join-Path $bundle 'sinete-agent-ui.exe'

    # 1. The version.
    $versionLine = (& $agent --version) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw "sinete-agent.exe --version exited with $LASTEXITCODE."
    }
    Write-Host "sinete-agent.exe --version: exit 0, output '$versionLine'"
    if ($versionLine -ne "sinete-agent $ExpectedVersion") {
        throw "Expected 'sinete-agent $ExpectedVersion'."
    }

    # 2. An address that does not exist is refused with the fixed message.
    $missing = Join-Path $work 'no-such-folder'
    $stderrFile = Join-Path $work 'portal.stderr.txt'
    $portal = Start-Process -FilePath $agent -ArgumentList 'portal', '--sinete', 'no-such-sinete.invalid', '--data-dir', "`"$missing`"" `
        -Wait -PassThru -NoNewWindow -RedirectStandardError $stderrFile -RedirectStandardOutput (Join-Path $work 'portal.stdout.txt')
    # The agent logs its error line through tracing, which writes to stdout.
    $stdoutFile = Join-Path $work 'portal.stdout.txt'
    $stderr = "$(Get-Content -Raw -LiteralPath $stdoutFile)$(Get-Content -Raw -LiteralPath $stderrFile)".Trim()
    Write-Host "sinete-agent.exe portal --sinete <no such address>: exit $($portal.ExitCode), output '$stderr'"
    if ($portal.ExitCode -eq 0) {
        throw 'The portal command succeeded for an address that does not exist.'
    }
    if ($stderr -notmatch 'no connection to Sinete') {
        throw 'The portal command did not print the fixed connection message.'
    }

    # 3. The app, in demo mode and in real mode with an empty data folder.
    if (Test-Path -LiteralPath $logFile) {
        Remove-Item -LiteralPath $logFile
    }
    Test-GuiWindow $ui @('--demo') 'ui-demo'
    Test-GuiWindow $ui @('--data-dir', "`"$missing`"") 'ui-real-missing-profile'

    # 4. The windowless app wrote its log.
    if (-not (Test-Path -LiteralPath $logFile)) {
        throw "The app wrote no log at $logFile."
    }
    $log = Get-Content -LiteralPath $logFile
    Copy-Item -LiteralPath $logFile -Destination (Join-Path $out.FullName 'agent-ui.log')
    Write-Host "app log $logFile ($($log.Count) lines):"
    $log | Select-Object -First 12 | ForEach-Object { Write-Host "  $_" }
    foreach ($needle in 'sinete-agent-ui starting', 'the live agent could not start') {
        if (-not ($log | Select-String -SimpleMatch $needle -Quiet)) {
            throw "The app log lacks '$needle'."
        }
    }
    Write-Host "screenshots captured: $screenshotsWork"
}
finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
