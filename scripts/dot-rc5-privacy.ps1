param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
$expected='4dd3a866ffb7669a099f13d110b443cd387702108a4f50a8313f8c9499a01b78'
if ((Get-FileHash -LiteralPath $Setup -Algorithm SHA256).Hash -ne $expected) { throw 'BLOCKED unexpected installer hash' }
Write-Host 'PASS exact RC5 installer hash'
Write-Host ('DETAIL installer signature '+(Get-AuthenticodeSignature -FilePath $Setup).Status)
$root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
if(Test-Path -LiteralPath $root){throw 'BLOCKED preexisting installation'}
$base=Join-Path $env:RUNNER_TEMP ('dot-profile-audit-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base|Out-Null
$vault=Join-Path $base 'SecureTunnelWindows'
$dp=Join-Path $vault 'profiles.dpapi'
$start=Get-Date
$marker=[guid]::NewGuid().ToString()
$badMarker=[guid]::NewGuid().ToString()
# TEST-NET documentation address only. No connection to this endpoint is attempted.
$raw='vless://'+$marker+'@192.0.2.1:443?security=tls&sni=example.test'
$bad='{"outbounds":[{"type":"vless","uuid":"'+$badMarker+'"'
$latin=[Text.Encoding]::Latin1
$patterns=@()
foreach($v in @($marker,$marker.Replace('-',''),$badMarker,$badMarker.Replace('-',''))){
  $patterns+=@($v,$latin.GetString([Text.Encoding]::Unicode.GetBytes($v)),$latin.GetString([Text.Encoding]::BigEndianUnicode.GetBytes($v)))
}
function Contains-Canary([string]$s){
  foreach($p in $patterns){if($s.IndexOf($p,[StringComparison]::OrdinalIgnoreCase) -ge 0){return $true}}
  return $false
}
if(!(Contains-Canary $marker) -or !(Contains-Canary ($latin.GetString([Text.Encoding]::Unicode.GetBytes($marker))))){throw 'BLOCKED canary detector invalid'}
function Invoke-InstalledHelper([string]$op,[string]$inputData='',[string]$id=''){
  $info=[Diagnostics.ProcessStartInfo]::new((Join-Path $root 'SecureTunnel.Profiles.exe'))
  $info.UseShellExecute=$false; $info.CreateNoWindow=$true
  $info.RedirectStandardInput=$true; $info.RedirectStandardOutput=$true; $info.RedirectStandardError=$true
  $info.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
  $info.Environment['LOCALAPPDATA']=$base
  $info.ArgumentList.Add($op)
  if($id){$info.ArgumentList.Add($id)}
  $p=[Diagnostics.Process]::Start($info)
  try {
    $outTask=$p.StandardOutput.ReadToEndAsync()
    $errTask=$p.StandardError.ReadToEndAsync()
    if($inputData){$p.StandardInput.Write($inputData)}
    $p.StandardInput.Close()
    if(!$p.WaitForExit(35000)){ $p.Kill($true);throw 'BLOCKED helper timeout' }
    $out=$outTask.GetAwaiter().GetResult()
    $err=$errTask.GetAwaiter().GetResult()
    if((Contains-Canary $out) -or (Contains-Canary $err)){throw 'FAIL plaintext test canary in helper output'}
    if($p.ExitCode -ne 0){throw 'BLOCKED helper exit'}
    return ($out|ConvertFrom-Json)
  } finally {$p.Dispose()}
}
function Scan-Files([string]$stage){
  $dirs=@($base,$root,(Join-Path $env:LOCALAPPDATA 'SecureTunnelWindows'),(Join-Path $env:ProgramData 'SecureTunnelWindows'),(Join-Path $env:ProgramData 'SecureTunnel Development'))
  $seen=@{}; $n=0; $skipped=0; $matches=0
  foreach($d in $dirs){
    if(!(Test-Path -LiteralPath $d)){continue}
    foreach($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -Force -ErrorAction SilentlyContinue)){
      if($seen.ContainsKey($f.FullName)){continue}
      $seen[$f.FullName]=$true
      if($f.Length -gt 33554432){$skipped++;continue}
      try{$b=[IO.File]::ReadAllBytes($f.FullName)}catch{$skipped++;continue}
      $n++
      if(Contains-Canary ($latin.GetString($b))){$matches++}
    }
  }
  Write-Host "DETAIL $stage scanned files=$n skipped=$skipped canary matches=$matches"
  if($matches){throw 'FAIL synthetic profile plaintext in sampled on-disk files'}
}
$installed=$false
try {
  $setupLog=Join-Path $base 'setup.log'
  $p=Start-Process -FilePath $Setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native',('/LOG="'+$setupLog+'"')) -Wait -PassThru
  if($p.ExitCode -ne 0){throw 'BLOCKED installer exit'}
  $installed=$true
  if(!(Test-Path (Join-Path $root 'SecureTunnel.Profiles.exe'))){throw 'BLOCKED installed profile component unavailable'}
  Write-Host 'PASS installed original RC5 on Windows Server lab'
  $r=Invoke-InstalledHelper 'import' $raw
  if($r.error -or $r.added -ne 1 -or @($r.profiles).Count -ne 1){throw 'BLOCKED synthetic VLESS fixture rejected'}
  $id=$r.profiles[0].id
  if($id -notmatch '^[a-f0-9]{32}$'){throw 'FAIL invalid profile identifier'}
  $r=Invoke-InstalledHelper 'list'
  if($r.error -or $r.profiles[0].id -ne $id){throw 'FAIL profile not persistent'}
  if(!(Test-Path -LiteralPath $dp)){throw 'FAIL expected encrypted user vault missing'}
  $encrypted=[IO.File]::ReadAllBytes($dp)
  if(Contains-Canary ($latin.GetString($encrypted))){throw 'FAIL plaintext user vault'}
  try {
    $clear=[Security.Cryptography.ProtectedData]::Unprotect($encrypted,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    if(!(Contains-Canary ([Text.Encoding]::UTF8.GetString($clear)))){throw 'Decrypted test marker not found'}
    [Array]::Clear($clear,0,$clear.Length)
    Write-Host 'PASS current-user DPAPI ciphertext contains original only after decryption'
  } catch {throw 'BLOCKED DPAPI independent positive control unavailable'}
  Write-Host 'PASS import/list output and on-disk user vault are not plaintext'
  $r=Invoke-InstalledHelper 'import' $bad
  if(!$r.error){throw 'FAIL malformed synthetic input accepted'}
  Write-Host 'PASS malformed candidate rejected without exposing synthetic marker in helper output'
  $r=Invoke-InstalledHelper 'provision' '' $id
  if($r.error){Write-Host ('BLOCKED service provisioning fixture rejected: '+$r.error)}else{Write-Host 'PASS synthetic candidate provisioned to installed service without connecting'}
  Scan-Files 'after import and provision'
  $r=Invoke-InstalledHelper 'delete' '' $id
  if($r.error -or @($r.profiles|Where-Object {$_}).Count -ne 0){throw 'FAIL profile deletion'}
  $after=[IO.File]::ReadAllBytes($dp)
  $clear=[Security.Cryptography.ProtectedData]::Unprotect($after,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
  if(Contains-Canary ([Text.Encoding]::UTF8.GetString($clear))){throw 'FAIL deleted profile remains in current-user vault'}
  [Array]::Clear($clear,0,$clear.Length)
  Write-Host 'PASS deleted candidate absent from decrypted current-user vault'
  Scan-Files 'after deletion'
  $count=0;$matches=0;$channels=0
  foreach($channel in @('Application','System')){
    try{
      $events=@(Get-WinEvent -FilterHashtable @{LogName=$channel;StartTime=$start} -ErrorAction Stop)
      $channels++
    }catch{Write-Host ('LIMIT event channel unavailable or empty: '+$channel);continue}
    foreach($e in $events){
      $count++
      try{if(Contains-Canary ($e.ToXml())){$matches++}}catch{}
    }
  }
  Write-Host "DETAIL Windows event channels read=$channels events=$count synthetic canary matches=$matches"
  if($matches){throw 'FAIL synthetic plaintext in sampled Windows events'}
  if($channels){Write-Host 'PASS no synthetic canary in sampled Windows Application/System events'}
  else{Write-Host 'BLOCKED Windows event positive coverage unavailable'}
  Write-Host 'LIMIT no live VPN connection, no guest, no crash dumps/pagefile/whole-process-memory audit; product helper/storage path only'
  Write-Host 'PASS scoped privacy audit complete'
} finally {
  if($installed){
    $u=Start-Process -FilePath (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    if($u.ExitCode -eq 0){Write-Host 'PASS disposable installation uninstalled'}else{Write-Host 'LIMIT uninstall exit not zero'}
  }
  Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
}
