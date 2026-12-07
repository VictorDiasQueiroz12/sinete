using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

# S0w spike (plan 0006): register the Sinete KSP on this machine, call it
# through NCrypt, bind a certificate to it in CurrentUser\My, and run headless
# Chrome and Edge, .NET and curl (Schannel) against a TLS server that asks for
# a client certificate. Meant for a disposable administrator VM (the GitHub
# `windows-2025` runner). Every key and certificate is generated here, at run
# time. Everything is removed at the end, even after a failure.
#
# usage: S0W_DLL=<path to sinete_ksp.dll> pwsh crates/sinete-ksp/spike/s0w.ps1

$ErrorActionPreference = 'Continue'
$global:harnessFailed = $false
$spike = $PSScriptRoot
$dllSource = (Resolve-Path $env:S0W_DLL).Path
$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$work = Join-Path $temp 's0w'
$data = 'C:\ProgramData\sinete-s0w'
$installDir = Join-Path $env:ProgramFiles 'SineteS0w'
$providerName = 'Sinete S0w KSP'
$keyName = 'sinete-s0w-key'
$logFile = Join-Path $data 'ksp.log'
$summary = [ordered]@{}
$started = New-Object System.Collections.Generic.List[System.Diagnostics.Process]
$cleanup = [ordered]@{ leaf = $null; intermediate = $null; root = $null; registered = $false; context = $false }

Add-Type -Path (Join-Path $spike 'Native.cs')

function Section($title) { Write-Host "`n=== $title ===" }
function Note($key, $value) { $script:summary[$key] = $value; Write-Host ("{0}: {1}" -f $key, $value) }
function Ksp-Lines { if (Test-Path $logFile) { @(Get-Content $logFile) } else { @() } }
function Ksp-Since($count) { $all = Ksp-Lines; if ($all.Count -gt $count) { $all[$count..($all.Count - 1)] } else { @() } }

function New-TestCert {
    param([string]$Subject, [bool]$IsCa, [bool]$PathLimit, [string]$EkuOid, [bool]$Loopback, $Issuer, [int]$Days)
    $key = [RSA]::Create(2048)
    $req = [CertificateRequest]::new("CN=$Subject", $key, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
    $req.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($IsCa, $PathLimit, 0, $true))
    $usage = if ($IsCa) { [X509KeyUsageFlags]::KeyCertSign -bor [X509KeyUsageFlags]::CrlSign } else { [X509KeyUsageFlags]::DigitalSignature }
    $req.CertificateExtensions.Add([X509KeyUsageExtension]::new($usage, $true))
    if ($EkuOid) {
        $oids = [OidCollection]::new()
        [void]$oids.Add([Oid]::new($EkuOid))
        $req.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($oids, $false))
    }
    if ($Loopback) {
        $san = [SubjectAlternativeNameBuilder]::new()
        $san.AddIpAddress([System.Net.IPAddress]::Loopback)
        $san.AddDnsName('localhost')
        $req.CertificateExtensions.Add($san.Build())
    }
    $notBefore = [DateTimeOffset]::UtcNow.AddHours(-1)
    $notAfter = [DateTimeOffset]::UtcNow.AddDays($Days)
    if ($null -ne $Issuer) {
        $serial = [byte[]]::new(16)
        [RandomNumberGenerator]::Fill($serial)
        $serial[0] = $serial[0] -band 0x7F
        $cert = $req.Create($Issuer, $notBefore, $notAfter, $serial)
        $withKey = [RSACertificateExtensions]::CopyWithPrivateKey($cert, $key)
    } else {
        $withKey = $req.CreateSelfSigned($notBefore, $notAfter)
    }
    [pscustomobject]@{ Cert = [X509Certificate2]::new($withKey.RawData); Key = $key; WithKey = $withKey }
}

function Save-Pem($path, $text) { [System.IO.File]::WriteAllText($path, $text) }

function Wait-ForLog($path, $pattern, $seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path $path) -and (Select-String -Path $path -Pattern $pattern -Quiet)) { return $true }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Start-Tracked($file, $arguments, $out, $err) {
    $p = Start-Process -FilePath $file -ArgumentList $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err
    $script:started.Add($p)
    return $p
}

function Start-TlsServer($port, $version, $hold) {
    $log = Join-Path $work "server-$port.log"
    Remove-Item $log -ErrorAction SilentlyContinue
    $node = (Get-Command node).Source
    $procArgs = @((Join-Path $spike 'server.mjs'), $port, $version, (Join-Path $work 'server.pem'), (Join-Path $work 'server.key'), (Join-Path $work 'root.pem'), $log, $hold)
    $p = Start-Tracked $node $procArgs (Join-Path $work "node-$port.out") (Join-Path $work "node-$port.err")
    if (-not (Wait-ForLog $log 'listening' 15)) { Write-Host "node server on $port did not start"; Get-Content (Join-Path $work "node-$port.err") -ErrorAction SilentlyContinue }
    return [pscustomobject]@{ Process = $p; Log = $log }
}

function Start-OpenSslServer($port, $versionFlag) {
    $openssl = @('C:\Program Files\Git\usr\bin\openssl.exe') + @((Get-Command openssl -ErrorAction SilentlyContinue).Source) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if (-not $openssl) { return $null }
    $out = Join-Path $work "openssl-$port.out"
    $err = Join-Path $work "openssl-$port.err"
    $procArgs = @('s_server', '-accept', $port, '-cert', (Join-Path $work 'server.pem'), '-key', (Join-Path $work 'server.key'), '-CAfile', (Join-Path $work 'root.pem'), '-Verify', '1', '-msg', '-www', $versionFlag)
    $p = Start-Tracked $openssl $procArgs $out $err
    Start-Sleep -Seconds 2
    return [pscustomobject]@{ Process = $p; Out = $out; Err = $err }
}

function Invoke-Browser($label, $exe, $url, $holdLog) {
    $udd = Join-Path $work ("profile-" + $label)
    $out = "$udd.out"; $err = "$udd.err"
    $arguments = @('--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', "--user-data-dir=$udd", '--ignore-certificate-errors', '--dump-dom', $url)
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $script:started.Add($p)
    if ($holdLog -and (Wait-ForLog $holdLog 'handshake-complete' 40)) {
        $mods = (& tasklist /m sinete_ksp.dll /fo csv 2>&1) | Out-String
        Write-Host "processes with sinete_ksp.dll loaded (tasklist /m):"
        Write-Host $mods
        Write-Host "browser processes by type (a process without --type= is the browser process):"
        Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'chrome.exe', 'msedge.exe' } | ForEach-Object {
            $type = if ($_.CommandLine -match '--type=([\w-]+)') { $Matches[1] } else { 'browser' }
            Write-Host ("  {0} pid={1} parent={2} type={3}" -f $_.Name, $_.ProcessId, $_.ParentProcessId, $type)
        }
    }
    if (-not $p.WaitForExit(60000)) { Write-Host "$label did not exit in 60 s, killing"; Get-Process -Id $p.Id -ErrorAction SilentlyContinue | Stop-Process -Force }
    Get-Process -Name chrome, msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Write-Host "browser stdout (first 300 chars): " ((Get-Content $out -Raw -ErrorAction SilentlyContinue) -replace '\s+', ' ' | ForEach-Object { if ($_.Length -gt 300) { $_.Substring(0, 300) } else { $_ } })
    $errText = Get-Content $err -Raw -ErrorAction SilentlyContinue
    if ($errText) { Write-Host "browser stderr (first 600 chars): " ($errText.Substring(0, [Math]::Min(600, $errText.Length))) }
}

try {
    Section 'Environment'
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $work, $data, $installDir | Out-Null
    Remove-Item $logFile -ErrorAction SilentlyContinue
    Note 'os' ((Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version)
    Note 'is admin' ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))
    $bcd = (& bcdedit /enum '{current}' 2>&1) | Out-String
    Note 'bcdedit lines on signing' (($bcd -split "`n" | Where-Object { $_ -match 'testsigning|nointegritychecks|loadoptions|bootmenupolicy' } | ForEach-Object { $_.Trim() -replace '\s+', ' ' }) -join ' | ')
    try {
        $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
        Note 'device guard security services running' (($dg.SecurityServicesRunning) -join ',')
        Note 'code integrity policy status (0 = off)' $dg.CodeIntegrityPolicyEnforcementStatus
    } catch { Note 'device guard' 'not readable' }
    $chrome = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    $edge = @("$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe", "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($chrome) { Note 'chrome' ((Get-Item $chrome).VersionInfo.ProductVersion) } else { Note 'chrome' 'not installed' }
    if ($edge) { Note 'edge' ((Get-Item $edge).VersionInfo.ProductVersion) } else { Note 'edge' 'not installed' }
    Note 'powershell' $PSVersionTable.PSVersion.ToString()

    Section 'Generated material (nothing is checked in)'
    $root = New-TestCert 'Sinete S0w Test Root' $true $false $null $false $null 10
    $inter = New-TestCert 'Sinete S0w Test Intermediate' $true $true $null $false $root.WithKey 5
    $leaf = New-TestCert 'Sinete S0w Test Client' $false $false '1.3.6.1.5.5.7.3.2' $false $inter.WithKey 2
    $server = New-TestCert 'localhost' $false $false '1.3.6.1.5.5.7.3.1' $true $root.WithKey 2
    [System.IO.File]::WriteAllBytes((Join-Path $data 'key.pk8'), $leaf.Key.ExportPkcs8PrivateKey())
    Save-Pem (Join-Path $work 'root.pem') $root.Cert.ExportCertificatePem()
    Save-Pem (Join-Path $work 'server.pem') $server.Cert.ExportCertificatePem()
    Save-Pem (Join-Path $work 'server.key') $server.Key.ExportPkcs8PrivateKeyPem()
    $leafPublic = [RSACertificateExtensions]::GetRSAPublicKey($leaf.Cert)
    Note 'leaf thumbprint' $leaf.Cert.Thumbprint
    $cleanup.leaf = $leaf.Cert.Thumbprint; $cleanup.intermediate = $inter.Cert.Thumbprint; $cleanup.root = $root.Cert.Thumbprint

    Section 'The DLL'
    $dll = Join-Path $installDir 'sinete_ksp.dll'
    Copy-Item $dllSource $dll -Force
    $sig = Get-AuthenticodeSignature $dll
    Note 'dll authenticode status' $sig.Status
    Note 'dll size bytes' (Get-Item $dll).Length

    Section 'Registration sequence'
    $regImage = $null
    foreach ($image in @($dll, 'sinete_ksp.dll')) {
        if ($image -eq 'sinete_ksp.dll') { Copy-Item $dllSource (Join-Path $env:SystemRoot 'System32\sinete_ksp.dll') -Force; $cleanup.system32 = $true }
        $r = [S0wNative]::RegisterProvider($providerName, $image)
        Note "BCryptRegisterProvider (image '$image')" $r
        if ($r -eq '0x00000000') { $cleanup.registered = $true }
        $prov = [IntPtr]::Zero
        $skip = (Ksp-Lines).Count
        $o = [S0wNative]::OpenProvider($providerName, [ref]$prov)
        Note "NCryptOpenStorageProvider after BCryptRegisterProvider only" $o
        Ksp-Since $skip | ForEach-Object { Write-Host "  ksp: $_" }
        if ($o -eq '0x00000000') { [S0wNative]::Free($prov); $regImage = $image; break }
        [void][S0wNative]::UnregisterProvider($providerName)
        $cleanup.registered = $false
    }
    Note 'working image path in registration' $regImage
    if ($regImage) {
        Note 'NCryptEnumStorageProviders lists provider before context registration' ([bool]([S0wNative]::EnumProviders() -contains $providerName))
        $r = [S0wNative]::AddContextFunction($providerName)
        Note 'BCryptAddContextFunctionProvider(CRYPT_LOCAL, null context, NCRYPT_KEY_STORAGE_INTERFACE, KEY_STORAGE, CRYPT_PRIORITY_BOTTOM)' $r
        if ($r -eq '0x00000000') { $cleanup.context = $true }
        Note 'NCryptEnumStorageProviders lists provider after context registration' ([bool]([S0wNative]::EnumProviders() -contains $providerName))
    }

    Section 'NCryptSignHash through the router'
    $prov = [IntPtr]::Zero; $nkey = [IntPtr]::Zero
    Note 'NCryptOpenStorageProvider' ([S0wNative]::OpenProvider($providerName, [ref]$prov))
    Note 'NCryptOpenKey' ([S0wNative]::OpenKey($prov, $keyName, [ref]$nkey))
    $unknown = [IntPtr]::Zero
    Note 'NCryptOpenKey with an unknown name' ([S0wNative]::OpenKey($prov, 'nope', [ref]$unknown))
    $message = [System.Text.Encoding]::UTF8.GetBytes('s0w test message')
    $hashes = @{ SHA256 = [SHA256]::HashData($message); SHA384 = [SHA384]::HashData($message); SHA512 = [SHA512]::HashData($message) }
    $cases = @(
        @('pkcs1', 'SHA256', 0), @('pkcs1', 'SHA384', 0), @('pkcs1', 'SHA512', 0),
        @('pss', 'SHA256', 32), @('pss', 'SHA384', 48), @('pss', 'SHA512', 64)
    )
    function Test-Signing($handle, $prefix) {
        foreach ($c in $cases) {
            $pad, $hn, $salt = $c
            $sigBytes = $null
            $skip = (Ksp-Lines).Count
            $res = [S0wNative]::Sign($handle, $pad, $hn, [uint32]$salt, $hashes[$hn], 0, [ref]$sigBytes)
            $verdict = $res
            if ($res -eq 'ok') {
                $padding = if ($pad -eq 'pss') { [RSASignaturePadding]::Pss } else { [RSASignaturePadding]::Pkcs1 }
                $good = $leafPublic.VerifyHash($hashes[$hn], $sigBytes, [HashAlgorithmName]::new($hn), $padding)
                $verdict = "signed, public-key verification: $good"
            }
            Note "$prefix $pad $hn" $verdict
            Ksp-Since $skip | Where-Object { $_ -match 'SignHash padding' } | ForEach-Object { Write-Host "  ksp: $_" }
        }
    }
    if ($nkey -ne [IntPtr]::Zero) {
        Test-Signing $nkey 'direct'
        $sigBytes = $null
        Note 'pss SHA256 with salt 20 (must be refused)' ([S0wNative]::Sign($nkey, 'pss', 'SHA256', 20, $hashes.SHA256, 0, [ref]$sigBytes))
        Note 'pkcs1 SHA1 (must be refused)' ([S0wNative]::Sign($nkey, 'pkcs1', 'SHA1', 0, [byte[]]::new(20), 0, [ref]$sigBytes))
        Note 'pkcs1 SHA256 with NCRYPT_SILENT_FLAG' ([S0wNative]::Sign($nkey, 'pkcs1', 'SHA256', 0, $hashes.SHA256, 0x40, [ref]$sigBytes))
        [S0wNative]::Free($nkey)
    }
    if ($prov -ne [IntPtr]::Zero) { [S0wNative]::Free($prov) }

    Section 'Certificate bound to the provider in CurrentUser\My'
    $interStore = [X509Store]::new('CA', 'CurrentUser'); $interStore.Open('ReadWrite'); $interStore.Add($inter.Cert); $interStore.Close()
    $rootStore = [X509Store]::new('Root', 'LocalMachine'); $rootStore.Open('ReadWrite'); $rootStore.Add($root.Cert); $rootStore.Close()
    Note 'add certificate with CERT_KEY_PROV_INFO' ([S0wNative]::AddCertificate($leaf.Cert.RawData, $providerName, $keyName))
    $stored = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $leaf.Cert.Thumbprint }
    Note 'certificate visible in CurrentUser\My' ([bool]$stored)
    if ($stored) { Note 'HasPrivateKey as .NET sees it' $stored.HasPrivateKey }
    foreach ($variant in @('any issuer', 'issuer = test root')) {
        $issuer = if ($variant -eq 'any issuer') { $null } else { $root.Cert.SubjectName.RawData }
        $hkey = [IntPtr]::Zero; $detail = ''
        $skip = (Ksp-Lines).Count
        Note "CertFindChainInStore + CryptAcquireCertificatePrivateKey ($variant)" ([S0wNative]::FindAndAcquire($issuer, [ref]$hkey, [ref]$detail))
        Note "  chain detail ($variant)" $detail
        Ksp-Since $skip | ForEach-Object { Write-Host "  ksp: $_" }
        if ($hkey -ne [IntPtr]::Zero) { Test-Signing $hkey "acquired ($variant)"; [S0wNative]::Free($hkey) }
    }

    Section 'Browser policies'
    $pattern = @('https://127.0.0.1', 'https://127.0.0.1:8443', 'https://127.0.0.1:8444', 'https://127.0.0.1:8445', 'https://127.0.0.1:8446')
    foreach ($policyRoot in @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
        $k = "$policyRoot\AutoSelectCertificateForUrls"
        New-Item -Path $k -Force | Out-Null
        for ($i = 0; $i -lt $pattern.Count; $i++) {
            $json = '{"pattern":"' + $pattern[$i] + '","filter":{"ISSUER":{"CN":"Sinete S0w Test Intermediate"}}}'
            New-ItemProperty -Path $k -Name ([string]($i + 1)) -Value $json -PropertyType String -Force | Out-Null
        }
    }
    Note 'policy keys written' 'AutoSelectCertificateForUrls for Chrome and Edge under HKLM'

    Section 'Browsers against a TLS server that requires a client certificate'
    $browsers = @()
    if ($chrome) { $browsers += , @('chrome', $chrome) }
    if ($edge) { $browsers += , @('edge', $edge) }
    foreach ($b in $browsers) {
        $bn, $exe = $b
        foreach ($v in @(@('TLSv1.3', 8443, '-tls1_3', 8445), @('TLSv1.2', 8444, '-tls1_2', 8446))) {
            $ver, $port, $flag, $sslPort = $v
            Write-Host "`n--- $bn against node $ver on $port ---"
            $srv = Start-TlsServer $port $ver 6000
            $skip = (Ksp-Lines).Count
            Invoke-Browser "$bn-node-$port" $exe "https://127.0.0.1:$port/" $srv.Log
            Write-Host "server log:"; Get-Content $srv.Log | ForEach-Object { Write-Host "  $_" }
            Write-Host "ksp log lines during this run:"; Ksp-Since $skip | ForEach-Object { Write-Host "  $_" }
            $srv.Process | Stop-Process -Force -ErrorAction SilentlyContinue
            $handshake = Select-String -Path $srv.Log -Pattern 'handshake-complete' -Quiet
            $cert = Select-String -Path $srv.Log -Pattern '"clientCertificate":true' -Quiet
            Note "$bn $ver node: handshake complete / client certificate received" "$handshake / $cert"

            Write-Host "`n--- $bn against openssl s_server $flag on $sslPort ---"
            $ossl = Start-OpenSslServer $sslPort $flag
            if ($ossl) {
                Invoke-Browser "$bn-openssl-$sslPort" $exe "https://127.0.0.1:$sslPort/" $null
                Start-Sleep -Seconds 1
                $ossl.Process | Stop-Process -Force -ErrorAction SilentlyContinue
                $text = (Get-Content $ossl.Out -Raw -ErrorAction SilentlyContinue)
                $m = [regex]::Match($text, 'CertificateVerify[^\r\n]*\r?\n\s*0f\s+(?:\w\w\s+){3}(\w\w)\s+(\w\w)')
                $algo = if ($m.Success) { $m.Groups[1].Value + $m.Groups[2].Value } else { 'not found' }
                Note "$bn $ver openssl: CertificateVerify signature scheme (hex)" $algo
                Write-Host "openssl output around CertificateVerify and the client certificate:"
                ($text -split "`n" | Select-String -Pattern 'CertificateVerify|Client certificate|subject=|issuer=|verify|ERROR|error' -Context 0, 1 | Select-Object -First 40) | ForEach-Object { Write-Host "  $_" }
                Get-Content $ossl.Err -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object { Write-Host "  openssl stderr: $_" }
            } else { Write-Host 'openssl not found; skipped' }
        }
    }

    Section 'Schannel clients (.NET HttpClient and curl.exe)'
    $stored = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $leaf.Cert.Thumbprint }
    foreach ($v in @(@('TLSv1.3', 8443), @('TLSv1.2', 8444))) {
        $ver, $port = $v
        $srv = Start-TlsServer $port $ver 0
        $skip = (Ksp-Lines).Count
        try {
            $resp = Invoke-WebRequest -Uri "https://127.0.0.1:$port/" -Certificate $stored -SkipCertificateCheck -TimeoutSec 30
            Note ".NET HttpClient $ver" ("status " + $resp.StatusCode + ": " + $resp.Content.Trim())
        } catch { Note ".NET HttpClient $ver" ("failed: " + $_.Exception.Message + " / " + $_.Exception.InnerException.Message) }
        $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
        $c = (& $curl -sS -k -m 30 --cert "CurrentUser\MY\$($leaf.Cert.Thumbprint)" -w ' [http %{http_code}]' "https://127.0.0.1:$port/" 2>&1) | Out-String
        Note "curl.exe (Schannel) $ver" ($c.Trim())
        Write-Host "server log:"; Get-Content $srv.Log | ForEach-Object { Write-Host "  $_" }
        Write-Host "ksp log lines during these calls:"; Ksp-Since $skip | ForEach-Object { Write-Host "  $_" }
        $srv.Process | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}
catch { $global:harnessFailed = $true; Write-Host "HARNESS ERROR: $($_ | Out-String)" }
finally {
    Section 'Cleanup'
    foreach ($p in $started) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    Get-Process -Name chrome, msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Write-Host "`n--- full ksp.log ---"
    Ksp-Lines | ForEach-Object { Write-Host $_ }
    if ($cleanup.leaf) { Remove-Item "Cert:\CurrentUser\My\$($cleanup.leaf)" -ErrorAction SilentlyContinue }
    if ($cleanup.intermediate) { Remove-Item "Cert:\CurrentUser\CA\$($cleanup.intermediate)" -ErrorAction SilentlyContinue }
    if ($cleanup.root) { Remove-Item "Cert:\LocalMachine\Root\$($cleanup.root)" -ErrorAction SilentlyContinue }
    foreach ($policyRoot in @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
        Remove-Item "$policyRoot\AutoSelectCertificateForUrls" -Recurse -ErrorAction SilentlyContinue
    }
    if ($cleanup.context) { Write-Host ("BCryptRemoveContextFunctionProvider " + [S0wNative]::RemoveContextFunction($providerName)) }
    if ($cleanup.registered) { Write-Host ("BCryptUnregisterProvider " + [S0wNative]::UnregisterProvider($providerName)) }
    $prov = [IntPtr]::Zero
    Write-Host ("after cleanup NCryptOpenStorageProvider (expected to fail): " + [S0wNative]::OpenProvider($providerName, [ref]$prov))
    Write-Host ("after cleanup provider listed: " + [bool]([S0wNative]::EnumProviders() -contains $providerName))
    Write-Host ("after cleanup leaf in CurrentUser\My: " + [bool](Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $cleanup.leaf }))
    Write-Host ("after cleanup root in LocalMachine\Root: " + [bool](Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $cleanup.root }))
    Remove-Item (Join-Path $env:SystemRoot 'System32\sinete_ksp.dll') -Force -ErrorAction SilentlyContinue
    Remove-Item $installDir, $data, $work -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "`n=== Summary ==="
    $summary.GetEnumerator() | ForEach-Object { Write-Host ("{0}: {1}" -f $_.Key, $_.Value) }
}
if ($global:harnessFailed) { exit 1 }
