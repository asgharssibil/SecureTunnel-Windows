#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
$root=Split-Path (Split-Path $PSScriptRoot)
$msi=Join-Path $root 'wireguard-amd64-1.1.1.msi'
$sig=Get-AuthenticodeSignature -LiteralPath $msi
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard'){throw 'Invalid publisher'}
$target=Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
if(!(Test-Path $target)){
 $job=Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','DO_NOT_LAUNCH=1') -Wait -PassThru
 if($job.ExitCode -notin 0,3010){throw 'MSI installation failed'}
}
$identity=Get-AuthenticodeSignature -LiteralPath $target
if($identity.Status -ne 'Valid' -or $identity.SignerCertificate.Subject -notmatch 'WireGuard'){throw 'Untrusted client'}
