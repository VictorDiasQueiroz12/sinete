# Build the version information linked into each Windows release PE file.
param(
    [Parameter(Mandatory)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/version.ps1"

$version = Get-WorkspaceMsiVersion (Join-Path $PSScriptRoot '../../..')
$number = "$($version.Major),$($version.Minor),$($version.Build),0"
$folder = (New-Item -Force -ItemType Directory -Path $OutputDirectory).FullName
$source = Join-Path $folder 'sinete.rc'
$resource = Join-Path $folder 'sinete.res'
@"
1 VERSIONINFO
FILEVERSION $number
PRODUCTVERSION $number
FILEOS 0x40004L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "Ryro\0"
      VALUE "FileVersion", "${version}\0"
      VALUE "ProductName", "Sinete\0"
      VALUE "ProductVersion", "${version}\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1200
  END
END
"@ | Set-Content -LiteralPath $source -Encoding ascii
$rc = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin/10.0.26100.0/x64/rc.exe'
& $rc /nologo /fo $resource $source | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Could not compile Windows version information.' }
return $resource
