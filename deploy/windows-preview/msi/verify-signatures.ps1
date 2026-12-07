function Assert-SignedFile([string] $Path) {
    $sdk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin/10.0.26100.0/x64/signtool.exe'
    & $sdk verify /pa /all /tw $Path | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "SignTool refused the signature or timestamp on $Path." }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.TimeStamperCertificate) {
        throw "No valid timestamped Authenticode signature on $Path."
    }
    return $signature.SignerCertificate.Thumbprint
}
