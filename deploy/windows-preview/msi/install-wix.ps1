$ErrorActionPreference = 'Stop'

dotnet tool install --global wix --version 7.0.1
if ($LASTEXITCODE -ne 0) { throw 'Could not install WiX 7.0.1.' }
wix eula accept wix7
if ($LASTEXITCODE -ne 0) { throw 'Could not record WiX EULA acceptance for this runner.' }
wix extension add --global WixToolset.UI.wixext/7.0.1
if ($LASTEXITCODE -ne 0) { throw 'Could not install the WiX UI extension.' }
