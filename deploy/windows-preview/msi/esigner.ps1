# Use the vendor client directly so credentials and its output stay out of CI logs.
param(
    [Parameter(Mandatory)]
    [string] $InputPath,
    [Parameter(Mandatory)]
    [string] $OutputDirectory,
    [switch] $Batch
)

$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $InputPath).Path
$output = (New-Item -Force -ItemType Directory -Path $OutputDirectory).FullName
$tool = Join-Path $env:RUNNER_TEMP 'esigner-1.3.0'
if (-not (Test-Path -LiteralPath $tool)) {
    $zip = "$tool.zip"
    Invoke-WebRequest 'https://github.com/SSLcom/CodeSignTool/releases/download/v1.3.0/CodeSignTool-v1.3.0.zip' -OutFile $zip
    if ((Get-FileHash -LiteralPath $zip).Hash -ne '359782cee5c709b172610e2abd8cb49445bfadd26f44073ca18600c585b91b8d') {
        throw 'Unexpected CodeSignTool archive digest.'
    }
    Expand-Archive -LiteralPath $zip -DestinationPath $tool
}

$command = if ($Batch) { 'batch_sign' } else { 'sign' }
$inputArg = if ($Batch) { "-input_dir_path=$source" } else { "-input_file_path=$source" }
if (-not $Batch) {
    # The payload batch and the MSI request must use different TOTP windows.
    Start-Sleep -Seconds (30 - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() % 30 + 1)
}
Push-Location $tool
try {
    $env:CODE_SIGN_TOOL_PATH = $tool
    $PSNativeCommandUseErrorActionPreference = $false
    & "$env:JAVA_HOME/bin/java.exe" -jar 'jar/code_sign_tool-1.3.0.jar' $command $inputArg `
        "-output_dir_path=$output" "-username=$env:ESIGNER_USERNAME" "-password=$env:ESIGNER_PASSWORD" `
        "-credential_id=$env:ESIGNER_CREDENTIAL_ID" "-totp_secret=$env:ESIGNER_TOTP_SECRET" *> $null
    if ($LASTEXITCODE -ne 0) { throw "eSigner $command failed (exit $LASTEXITCODE)." }
}
finally {
    Pop-Location
    Remove-Item -LiteralPath (Join-Path $tool 'logs') -Recurse -Force -ErrorAction SilentlyContinue
}
