# partnerit:clean
# Takes the person's passwords out of this PowerShell before an agent gets it (crate::powershell). A disposed SecureString
# is unusable in every variable and PSCredential that still refers to it.
$__aiLeft = 0
if ($__aiKept) {
  foreach ($__aiX in $__aiKept) { try { $__aiX.Dispose() } catch { $__aiLeft++ } }
  $__aiKept.Clear()
}
if ($__aiRsa) { try { $__aiRsa.Clear() } catch {}; $__aiRsa = $null }
foreach ($__aiX in @(@NAMES@)) {
  Remove-Variable -Name $__aiX -Force -ErrorAction SilentlyContinue
  Remove-Variable -Name $__aiX -Scope Global -Force -ErrorAction SilentlyContinue
  if (Get-Variable -Name $__aiX -ErrorAction SilentlyContinue) { $__aiLeft++ }
}
$__aiX = $null
$Error.Clear()
"PARTNERIT-CLEAN @NONCE@ $__aiLeft"
