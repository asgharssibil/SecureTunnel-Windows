# One disposable Windows 11 guest. Never write out a profile, query, address or response.
if($env:ST_LAB_MODE -ne 'public' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or !$protected){throw 'STCHECK-ENV'}
$nested=$false
$tracking=$false
$payload=$null
$ui=$null
$ready=Join-Path $work 'public.ready'
$stop=Join-Path $work 'public.stop'
function Read-HostTrace([string]$kind){
    $lines=@(& .\dot-setup\independent.exe .\dot-setup\mozilla.pem $kind)
    if($LASTEXITCODE -or $lines.Count -ne 1 -or $lines[0] -notmatch '^ip=[0-9.]+$'){throw 'STCHECK-BASELINE'}
    return $lines[0]
}
function Read-Guards {
    Get-VMNetworkAdapterExtendedAcl -VMName $agent|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json -Compress
}
function Confirm-Baseline {
    if((Read-Guards) -cne $knownAcl -or (Snapshot) -cne $base){throw 'STCHECK-HOST-CHANGED'}
    if((Read-HostTrace 'direct') -cne $hostA -or (Read-HostTrace 'second') -cne $hostB){throw 'STCHECK-HOST-IP'}
    Write-Output 'PUBLIC PASS host exits, DNS, default routes and VM ACL unchanged'
}
$observePublic={
    $ErrorActionPreference='Stop'
    Clear-DnsClientCache
    $exe='C:\Windows\Temp\independent.exe'
    $pem='C:\Windows\Temp\mozilla.pem'
    $a=@(& $exe $pem direct);$rcA=$LASTEXITCODE
    $b=@(& $exe $pem second);$rcB=$LASTEXITCODE
    Clear-DnsClientCache
    $dns=[bool](Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -Server 1.1.1.1 -ErrorAction SilentlyContinue|Where-Object IPAddress)
    Clear-DnsClientCache
    $systemDNS=[bool](Resolve-DnsName example.org. -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress)
    $tun=[bool](Get-NetAdapter -Name STGuest -ErrorAction SilentlyContinue|Where-Object Status -eq Up)
    $route=[bool](Get-NetRoute -InterfaceAlias STGuest -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $worker=[bool](Get-Process sing-box -ErrorAction SilentlyContinue)
    [pscustomobject]@{A=[string]$a[0];B=[string]$b[0];First=$rcA;Second=$rcB;Dns=$dns;SystemDns=$systemDNS;Tun=$tun;Route=$route;Worker=$worker}
}
function Confirm-Isolation([string]$phase){
    if(Get-NetTCPConnection -State Listen -LocalPort 7890 -ErrorAction SilentlyContinue){throw 'STCHECK-LISTENER'}
    if(Get-Process SecureTunnel.Relay -ErrorAction SilentlyContinue){throw 'STCHECK-RELAY'}
    $r=Invoke-Command -Session $session -ScriptBlock $observePublic
    if($r.First -ne 20 -or $r.Second -ne 20 -or $r.Dns -or $r.SystemDns -or $r.Tun -or $r.Worker -or $r.Route){throw 'STCHECK-OFFLINE'}
    Write-Output "PUBLIC PASS $phase both HTTPS clients and both DNS checks offline, relay and guest tunnel absent"
    Confirm-Baseline
}
try {
    # Extract one VLESS configuration only. Do not execute any imported route or DNS rules.
    if($protected.Trim().StartsWith('vless://')){$inputProfile=$protected.Trim()}
    else{
        $parsed=$protected|ConvertFrom-Json -ErrorAction Stop
        $one=@(@($parsed.outbounds)+@($parsed)|Where-Object {$_.type -eq 'vless'})[0]
        if(!$one){throw 'STCHECK-NO-VLESS'}
        $inputProfile=@{outbounds=@($one)}|ConvertTo-Json -Depth 32 -Compress
        $parsed=$null;$one=$null
    }
    $protected=$null
    foreach($item in 'independent.exe','mozilla.pem'){
        $src=Join-Path '.\dot-setup' $item
        $dest="C:\Windows\Temp\$item"
        Copy-Item -LiteralPath $src -ToSession $session -Destination $dest
        $digest=Invoke-Command -Session $session -ArgumentList $dest -ScriptBlock {param($path) (Get-FileHash -LiteralPath $path).Hash}
        if(!$digest -or $digest -ne (Get-FileHash $src).Hash){throw 'STCHECK-TRANSFER'}
    }
    $knownAcl=Read-Guards
    $hostA=Read-HostTrace 'direct'
    $hostB=Read-HostTrace 'second'
    if(($base -split '\|') -notcontains $hostA){throw 'STCHECK-BASELINE'}
    Write-Output 'PUBLIC PASS host TLS controls including second independent IP service'
    try{
        . (Join-Path $PSScriptRoot 'watch-uplink.ps1')
        $tracking=$true
    }catch{
        Write-Output 'BLOCKED no guest capture for public sample'
        if($captureStarted){
            & pktmon.exe stop 2>&1|Out-Null
            try{Stop-LabWriters}catch{}
        }
    }
    Confirm-Isolation 'before'
    $pi=[Diagnostics.ProcessStartInfo]::new()
    $pi.FileName="$root\GuestWindow.exe";$pi.WorkingDirectory=$root
    $pi.Arguments=$agent+' "'+$ready+'" "'+$stop+'" Guest'
    $pi.UseShellExecute=$false;$pi.RedirectStandardInput=$true;$pi.RedirectStandardOutput=$true;$pi.RedirectStandardError=$true
    $ui=[Diagnostics.Process]::Start($pi)
    $stdout=$ui.StandardOutput.ReadToEndAsync()
    $stderr=$ui.StandardError.ReadToEndAsync()
    $payload=[Text.Encoding]::UTF8.GetBytes($inputProfile)
    $inputProfile=$null
    $ui.StandardInput.BaseStream.Write($payload,0,$payload.Length)
    [Array]::Clear($payload,0,$payload.Length)
    $ui.StandardInput.BaseStream.Close()
    $watch=[Diagnostics.Stopwatch]::StartNew()
    while(!$ui.HasExited -and !(Test-Path $ready) -and $watch.Elapsed.TotalSeconds -lt 510){Start-Sleep 1}
    $connected=Test-Path $ready
    if($connected){
        Write-Output ('PUBLIC PASS verified WPF connection in seconds='+[int]$watch.Elapsed.TotalSeconds)
        foreach($n in 1..3){
            if($ui.HasExited){throw 'STCHECK-SESSION'}
            $m=Invoke-Command -Session $session -ScriptBlock $observePublic
            if(($m.A -in @($hostA,$hostB)) -or ($m.B -in @($hostA,$hostB))){throw 'STCHECK-HOST-IP-VISIBLE'}
            Write-Output "PUBLIC sample $n TLS results=$($m.First),$($m.Second) explicit DNS=$($m.Dns) default DNS=$($m.SystemDns)"
            if($m.First -ne 0 -or $m.Second -ne 0 -or $m.A -notmatch '^ip=[0-9.]+$' -or $m.B -notmatch '^ip=[0-9.]+$'){throw 'STCHECK-HTTPS'}
            if(!$m.Dns -or !$m.SystemDns -or !$m.Route -or !$m.Tun -or !$m.Worker){throw 'STCHECK-GUEST'}
            if($m.A -ceq $m.B){Write-Output 'PUBLIC PASS both witnesses agree on a non-host IPv4'}
            else{Write-Output 'PUBLIC PASS two different exits, both distinct from host controls'}
        }
        Confirm-Baseline
        if($tracking){DnsPhase 'connected' 14}
    }
    if(!$ui.HasExited){Set-Content -LiteralPath $stop -Value stop}
    if(!$ui.WaitForExit(55000)){throw 'STCHECK-FINISH'}
    $report=$stdout.Result -split '[\r\n]+'
    foreach($line in $report){
        if($line -match '^STAGE [0-9.,]+s  [a-zA-Z0-9 ,/·()+-]{1,120}$' -or $line -in 'CLEANUP complete','CLEANUP unconfirmed','PASS WPF imported vless and enabled Guest','PASS installed WPF Guest connection'){
            Write-Output "PUBLIC $line"
        }
    }
    Confirm-Isolation 'after'
    if($tracking){DnsPhase 'disconnected' 14}
    if(!$connected -or $ui.ExitCode -ne 0 -or $report -notcontains 'PASS WPF imported vless and enabled Guest' -or $report -notcontains 'PASS installed WPF Guest connection' -or $report -notcontains 'CLEANUP complete'){throw 'STCHECK-PUBLIC-CONNECT'}
    Write-Output 'PUBLIC PASS completed distinct IPv4, guest DNS, disconnect and host continuity'
}finally{
    $inputProfile=$null;$protected=$null
    if($payload){[Array]::Clear($payload,0,$payload.Length)}
    if($ui -and !$ui.HasExited){Set-Content -LiteralPath $stop -Value stop;if(!$ui.WaitForExit(55000)){$ui.Kill();$ui.WaitForExit()}}
    Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force -ErrorAction SilentlyContinue
    if($tracking){Finish-Capture}
}
if(!$tracking){throw 'STCHECK-CAPTURE'}
