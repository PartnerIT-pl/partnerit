# partnerit:key
# Makes the key pair for one password (crate::powershell). The private key stays in this process.
if ($__aiRsa) { try { $__aiRsa.Clear() } catch {} }
$__aiRsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider 3072
$__aiPub = $__aiRsa.ExportParameters($false)
'PARTNERIT-KEY'
[Convert]::ToBase64String($__aiPub.Exponent)
[Convert]::ToBase64String($__aiPub.Modulus) -replace '(.{100})', "`$1`n"
'PARTNERIT-END'
