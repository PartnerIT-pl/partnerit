$ErrorActionPreference = 'Stop'

$packageArgs = @{
  packageName    = $env:ChocolateyPackageName
  fileType       = 'EXE'
  url64bit       = 'https://github.com/PartnerIT-pl/partnerit/releases/download/v@VERSION@/PartnerIT_@VERSION@_x64-setup.exe'
  checksum64     = '@SHA256@'
  checksumType64 = 'sha256'
  softwareName   = 'PartnerIT'
  silentArgs     = '/S'
  validExitCodes = @(0)
}

Install-ChocolateyPackage @packageArgs
