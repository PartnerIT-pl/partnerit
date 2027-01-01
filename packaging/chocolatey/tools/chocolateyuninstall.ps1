$ErrorActionPreference = 'Stop'

[array]$keys = Get-UninstallRegistryKey -SoftwareName 'PartnerIT'
if ($keys.Count -eq 1) {
  Uninstall-ChocolateyPackage -PackageName $env:ChocolateyPackageName -FileType 'EXE' -SilentArgs '/S' -ValidExitCodes @(0) -File $keys[0].UninstallString.Trim('"')
} else {
  Write-Warning "PartnerIT was not removed: $($keys.Count) matching installations were found."
}
