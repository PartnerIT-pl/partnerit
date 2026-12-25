# partnerit:password @NAME@
# Decrypts one password into a SecureString (crate::powershell). No string of it is made, and the key works once.
if (-not $__aiKept) { $__aiKept = New-Object System.Collections.ArrayList }
$__aiB = $null; $__aiC = $null; $__aiS = $null
try {
  $__aiB = $__aiRsa.Decrypt([Convert]::FromBase64String('@VALUE@'), $true)
  $__aiC = [Text.Encoding]::UTF8.GetChars($__aiB)
  $__aiS = New-Object System.Security.SecureString
  [void]$__aiKept.Add($__aiS)
  foreach ($__aiX in $__aiC) { $__aiS.AppendChar($__aiX) }
  $__aiS.MakeReadOnly()
  Remove-Variable -Name '@NAME@' -Force -ErrorAction SilentlyContinue
  $@NAME@ = @VARIABLE@
  'PARTNERIT-SET'
} catch {
  "PARTNERIT-FAILED $($_.Exception.GetType().Name)"
} finally {
  if ($__aiB) { [Array]::Clear($__aiB, 0, $__aiB.Length) }
  if ($__aiC) { [Array]::Clear($__aiC, 0, $__aiC.Length) }
  if ($__aiRsa) { try { $__aiRsa.Clear() } catch {} }
  $__aiRsa = $null; $__aiB = $null; $__aiC = $null; $__aiS = $null; $__aiX = $null
}
