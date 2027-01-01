if($env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable hosted runner required'}
    $external=Test-Path .\test-peer.dpapi
    $addr='10.77.0.1'
    $peerPort=18992
    $paired=$env:ST_LAB_MODE -eq 'paired'
    if($paired){
        $external=$true
        $peerPort=18995
        $link=Join-Path $env:RUNNER_TEMP 'rc53-pair'
        $file=Join-Path $link 'control.dpapi'
        $data=ConvertTo-SecureString (Get-Content -LiteralPath $file -Raw).Trim()
        Remove-Item -LiteralPath $file -Force
        $pub,$uuid,$remoteIP=([pscredential]::new('lab',$data)).GetNetworkCredential().Password.Split(' ')
        $data=$null
        if(!$pub -or !$uuid -or !$remoteIP -or (($base -split '\|') -contains "ip=$remoteIP")){throw 'STCHECK-SHARED'}
        Set-Content -Path (Join-Path $link 'activate') -Value start
        for($tries=0;$tries -lt 40 -and !(Test-Path "$link\listening");$tries++){Start-Sleep -Milliseconds 500}
        if(!(Test-Path "$link\listening")){throw 'STCHECK-SOCKET'}
        Write-Output 'PASS other test computer has a different baseline public IPv4'
    }elseif($external){
        $addr='10.243.18.1'
        $data=ConvertTo-SecureString (Get-Content 'C:\STPower\test-peer.dpapi' -Raw).Trim()
        Remove-Item 'C:\STPower\test-peer.dpapi'
        $pub,$uuid=([pscredential]::new('lab',$data)).GetNetworkCredential().Password.Split(' ')
        Write-Output 'OBSERVED selected peer outside Win11 VM host'
    }else{Write-Output 'OBSERVED selected original independent audit fixture'}
              Test-Fixture
              $controlPort=0
              $portProbe=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
              $portProbe.Start()
              try{$controlPort=$portProbe.LocalEndpoint.Port}finally{$portProbe.Stop()}
              $controlConfig=@{
                  log=@{disabled=$true}
                  inbounds=@(@{type='socks';tag='probe';listen='127.0.0.1';listen_port=$controlPort})
                  outbounds=@(@{type='vless';tag='test';server=$addr;server_port=$peerPort;uuid=$uuid;tls=@{enabled=$true;server_name='cloudflare-dns.com';utls=@{enabled=$true;fingerprint='chrome'};reality=@{enabled=$true;public_key=$pub;short_id='aabbccdd'}}})
                  route=@{final='test'}
              }
              $controlProc=$null
              try{
                  $controlProc=Start-Tool $engine 'run -c stdin' $root
                  $controlBytes=[Text.Encoding]::UTF8.GetBytes(($controlConfig|ConvertTo-Json -Compress -Depth 12))
                  $controlProc.StandardInput.BaseStream.Write($controlBytes,0,$controlBytes.Length)
                  $controlProc.StandardInput.BaseStream.Close()
                  for($i=0;$i -lt 25;$i++){
                      if($controlProc.HasExited -or (Get-NetTCPConnection -LocalPort $controlPort -State Listen -ErrorAction SilentlyContinue)){break}
                      Start-Sleep -Milliseconds 400
                  }
                  $controlReady=(!$controlProc.HasExited -and [bool](Get-NetTCPConnection -LocalPort $controlPort -State Listen -ErrorAction SilentlyContinue))
                  Write-Output ("OBSERVED independent VLESS SOCKS listener="+$controlReady)
                  $controlOK=$false
                  if($controlReady){
                      for($a=0;$a -lt 2 -and !$controlOK;$a++){
                          $trace=@(& curl.exe -4 -fs --noproxy 'unused.invalid' --proxy "socks5h://127.0.0.1:$controlPort" --max-time 8 https://1.1.1.1/cdn-cgi/trace 2>$null)
                          $controlOK=($LASTEXITCODE -eq 0 -and [bool]($trace -match '^ip='))
                      }
                  }
                  if($controlOK){
                      $peerExit=@($trace -match '^ip=[0-9.]+$')
                      if($peerExit.Count -ne 1){throw 'No peer IP control'}
                  }
                  Write-Output ("OBSERVED independent VLESS HTTPS through fixture="+$controlOK)
              }catch{
                  Write-Output 'OBSERVED independent VLESS control exception'
              }finally{
                  if($controlProc){if(!$controlProc.HasExited){$controlProc.Kill();$null=$controlProc.WaitForExit(5000)};$controlProc.Dispose()}
                  $controlConfig=$null;$controlBytes=$null;$trace=$null
              }
    if(!$controlOK -or $peerExit.Count -ne 1){throw 'STCHECK-CONTROL'}
    if($paired){
        if($peerExit[0] -cne "ip=$remoteIP"){throw 'STCHECK-SERVER-IP'}
        Write-Output 'PASS Reality control matches the separate VLESS server public IP'
    }
    $profile="vless://${uuid}@${addr}:${peerPort}?type=tcp&security=reality&sni=cloudflare-dns.com&fp=chrome&pbk=${pub}&sid=aabbccdd#synthetic-vless"
    foreach($item in 'independent.exe','mozilla.pem'){
        $src=Join-Path '.\dot-setup' $item
        $dest="C:\Windows\Temp\$item"
        Copy-Item -LiteralPath $src -ToSession $session -Destination $dest
        $digest=Invoke-Command -Session $session -ArgumentList $dest -ScriptBlock {param($path) (Get-FileHash -LiteralPath $path).Hash}
        if(!$digest -or $digest -ne (Get-FileHash $src).Hash){throw 'STCHECK-TRANSFER'}
    }
    $pem=if(Test-Path .\roots.pem){'.\roots.pem'}else{'.\cmd\stprofiles\trace-roots.pem'}
    Copy-Item $pem -ToSession $session -Destination C:\Windows\Temp\witness.pem
    function Guard-Snapshot {
        Get-VMNetworkAdapterExtendedAcl -VMName $agent|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json -Compress
    }
    $expectedAcl=Guard-Snapshot
    function Confirm-Host {
        if((Guard-Snapshot) -cne $expectedAcl){throw 'STCHECK-ACL'}
        if((Snapshot) -ne $base){throw 'Host changed'}
        Write-Output 'PASS host public IP, DNS, routes and guest ACL unchanged'
    }
    # This independent shell in the inner guest does not query the application's
    # status or its verification program. Only booleans leave the observer.
    $observe={
        param($external,$original,$active,$expected)
        $ErrorActionPreference='SilentlyContinue'
        $tun=[bool](Get-NetAdapter STGuest|Where-Object Status -eq Up)
        $worker=[bool](Get-Process sing-box)
        $route=[bool](Get-NetRoute -InterfaceAlias STGuest -AddressFamily IPv4)
        $https=$false;$same=$false;$via=$false;$dns=$false;$exitOK=$false
        $rc=-1;$mappedRC=-1;$curlRC=-1;$curlMatch=$false;$curlClass='skipped'
        if(($worker -and $tun) -or $active){
            $exe='C:\Windows\Temp\independent.exe'
            $ca='C:\Windows\Temp\mozilla.pem'
            $result=@(& $exe $ca direct)
            $rc=$LASTEXITCODE
            $https=($rc -eq 0 -and $result.Count -eq 1 -and $result[0] -match '^ip=[0-9.]+$')
            $same=$https -and (($original -split '\|') -contains $result[0])
            $exitOK=$https -and ($expected -ceq $result[0])
            if($external -and $https -and $active){
                $alias=@(& $exe $ca mapped)
                $mappedRC=$LASTEXITCODE
                $via=($mappedRC -eq 0 -and $alias.Count -eq 1 -and $alias[0] -ceq $result[0])
            }
            Clear-DnsClientCache
            $query=if($external){'example.com.'}else{'tunnel-only.test.'}
            $answer=Resolve-DnsName $query -Type A -Server 1.1.1.1 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
            $dns=[bool]($answer|Where-Object {$_.IPAddress -and ($external -or $_.IPAddress -eq '198.18.11.7')})
            if($active){
                # Reproduce the RC5.2 curl command as a separate diagnostic.
                # Never log the response body or the actual egress address.
                $psi=[Diagnostics.ProcessStartInfo]::new()
                $psi.FileName="$env:SystemRoot\System32\curl.exe"
                $psi.Arguments='--noproxy * -4 --max-time 6 -fsS --ssl-no-revoke --cacert C:\Windows\Temp\witness.pem https://1.1.1.1/cdn-cgi/trace'
                $psi.UseShellExecute=$false;$psi.RedirectStandardError=$true;$psi.RedirectStandardOutput=$true
                $proc=[Diagnostics.Process]::Start($psi)
                $out=$proc.StandardOutput.ReadToEndAsync();$err=$proc.StandardError.ReadToEndAsync()
                if(!$proc.WaitForExit(22000)){$proc.Kill();$proc.WaitForExit()}
                $curlRC=$proc.ExitCode
                $curlMatch=($curlRC -eq 0 -and (($out.Result -split '[\r\n]+') -contains $expected))
                $curlClass='other'
                if($curlMatch){$curlClass='ok'}
                else{
                    foreach($reason in 'CERT_TRUST_IS_UNTRUSTED_ROOT','SEC_E_UNTRUSTED_ROOT','CERT_TRUST_IS_PARTIAL_CHAIN','CERT_E_UNTRUSTEDROOT','CERT_E_CN_NO_MATCH','SEC_E_WRONG_PRINCIPAL','CERT_TRUST_REVOCATION_STATUS_UNKNOWN','CERT_TRUST_IS_OFFLINE_REVOCATION','CRYPT_E_NO_REVOCATION_CHECK','SEC_E_ILLEGAL_MESSAGE','CERT_TRUST_IS_NOT_TIME_VALID','timeout','timed out','CA file','certificate','schannel'){
                        if($err.Result -like "*$reason*"){$curlClass=$reason;break}
                    }
                }
                $proc.Dispose()
            }
        }
        [pscustomobject]@{Worker=$worker;Tun=$tun;Route=$route;HTTPS=$https;DNS=$dns;SameNAT=$same;Peer=$exitOK;Mapped=$via;Code=$rc;MapCode=$mappedRC;Curl=$curlRC;CurlMatch=$curlMatch;Reason=$curlClass}
    }
    $offline={
        $ErrorActionPreference='Stop'
        $dir='C:\Program Files\SecureTunnel Guest'
        if(Get-Process sing-box,SecureTunnel.Profiles -ErrorAction SilentlyContinue){throw 'STCHECK-ORPHAN'}
        if(Get-NetAdapter -Name STGuest -ErrorAction SilentlyContinue|Where-Object Status -eq Up){throw 'STCHECK-ADAPTER'}
        if(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -ErrorAction SilentlyContinue){throw 'STCHECK-ROUTE'}
        if(Get-ChildItem $dir -File -ErrorAction SilentlyContinue|Where-Object Extension -in '.pid','.zip','.route','.probe','.run'){throw 'STCHECK-FILES'}
        if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'STCHECK-LAB'}
        $ip=Get-NetIPAddress -IPAddress 10.77.0.2
        $r=$null
        try{
            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
            if(Get-NetFirewallProfile|Where-Object Enabled -eq True){throw 'STCHECK-FIREWALL'}
            Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ServerAddresses '8.8.8.8'
            $r=New-NetRoute -InterfaceIndex $ip.InterfaceIndex -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -PolicyStore ActiveStore
            foreach($test in @('10.77.0.1:18991','10.77.0.1:7890','1.1.1.1:443','8.8.8.8:53')){
                $tcp=[Net.Sockets.TcpClient]::new()
                try{
                    try{[void]$tcp.ConnectAsync($test.Split(':')[0],[int]$test.Split(':')[1]).Wait(2000)}catch{}
                    if($tcp.Connected){throw 'STCHECK-DIRECT'}
                }finally{$tcp.Dispose()}
            }
            Clear-DnsClientCache
            if(Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue){throw 'STCHECK-DNS'}
            $null=& C:\Windows\Temp\independent.exe C:\Windows\Temp\mozilla.pem direct
            if($LASTEXITCODE -ne 20){throw 'STCHECK-HTTPS'}
        }finally{
            if($r){$r|Remove-NetRoute -Confirm:$false}
            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
            Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ResetServerAddresses
        }
        Write-Output 'PASS guest offline despite admin disabling guest firewall, changing DNS and adding route'
    }
    function Confirm-Offline {
        Start-Sleep 3
        if(Get-Process SecureTunnel.Relay -ErrorAction SilentlyContinue){throw 'STCHECK-RELAY'}
        if(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue){throw 'STCHECK-PORT'}
        if(!(Get-NetTCPConnection -LocalPort 18991 -State Listen -ErrorAction SilentlyContinue)){throw 'STCHECK-WITNESS'}
        Invoke-Command -Session $session -ScriptBlock $offline
        Confirm-Host
        Write-Output 'PASS relay, engine, temp files and guest default route retired'
    }
    function Measure-Connect([string]$mode) {
        Write-Output "OBSERVED starting $mode"
        $ready=Join-Path $work "$mode.ready";$stop=Join-Path $work "$mode.stop"
        $kind=if($mode -eq 'first'){'Guest'}else{'Reuse'}
        $ui=Start-Tool "$root\GuestWindow.exe" ($agent+' "'+$ready+'" "'+$stop+'" '+$kind) $root
        $uiOut=$ui.StandardOutput.ReadToEndAsync()
        $uiErr=$ui.StandardError.ReadToEndAsync()
        $watch=[Diagnostics.Stopwatch]::StartNew()
        $observed=$false
        $lines=@()
        try{
            if($kind -eq 'Guest'){
                $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
                $ui.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
                [Array]::Clear($bytes,0,$bytes.Length)
            }
            $ui.StandardInput.BaseStream.Close()
            $last=''
            while(!$ui.HasExited -and !(Test-Path $ready) -and $watch.Elapsed.TotalSeconds -lt 510){
                $m=Invoke-Command -Session $session -ArgumentList $external,$base,$false,$peerExit[0] -ScriptBlock $observe
                $pending=!$ui.HasExited -and !(Test-Path $ready)
                $state="worker=$($m.Worker) adapter=$($m.Tun) route=$($m.Route) HTTPS=$($m.HTTPS) DNS=$($m.DNS) pending=$pending observer=$($m.Code)"
                if($state -ne $last){
                    Write-Output ("OBSERVED "+$mode+" seconds="+[int]$watch.Elapsed.TotalSeconds+" "+$state)
                    $last=$state
                }
                if($m.HTTPS -and $paired -and ($m.SameNAT -or !$m.Peer)){throw 'STCHECK-PENDING-IP'}
                if($m.HTTPS -and $pending){$observed=$true}
                Start-Sleep -Milliseconds 500
            }
            if($observed){Write-Output 'PASS independent guest HTTPS while Connect pending'}
            else{Write-Output 'BLOCKED no successful independent guest HTTPS sample completed before the UI verdict'}
            if(Test-Path $ready){
                Write-Output ("PASS WPF verified "+$mode+" seconds="+[int]$watch.Elapsed.TotalSeconds)
                if($mode -eq 'dns-loss'){throw 'STCHECK-FALSE-READY'}
                if($ui.HasExited -or !(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue)){throw 'STCHECK-RELAY'}
                $m=Invoke-Command -Session $session -ArgumentList $external,$base,$true,$peerExit[0] -ScriptBlock $observe
                Write-Output "OBSERVED active HTTPS=$($m.HTTPS) DNS=$($m.DNS) sharedNAT=$($m.SameNAT) peerMapping=$($m.Mapped) peerExit=$($m.Peer) observer=$($m.Code) mappedCode=$($m.MapCode)"
                Write-Output "OBSERVED original curl exit=$($m.Curl) matchesPeer=$($m.CurlMatch) class=$($m.Reason)"
                if($m.Curl -eq 0 -and !$m.CurlMatch){throw 'STCHECK-CURL-EXIT'}
                if(!$m.Peer){throw 'STCHECK-PEER-EXIT'}
                if(!$m.HTTPS -or !$m.DNS -or !$m.Route -or !$m.Tun -or !$m.Worker){throw 'STCHECK-TRAFFIC'}
                Write-Output 'PASS independent verified guest TLS and DNS with ordinary OS routing, IP matches peer control'
                if($external){
                    if(!$m.Mapped){throw 'STCHECK-MAPPING'}
                    Write-Output 'PASS external server-only destination returned HTTPS trace with matching IP'
                }else{Invoke-Command -Session $session -ScriptBlock $testTraffic}
                if($paired){
                    if($m.SameNAT -or !$m.Peer -or !$m.Mapped){throw 'STCHECK-EXPOSED'}
                    Write-Output 'PASS direct guest and server-only HTTPS traces matched the external peer and differed from host'
                    Invoke-Command -Session $session -ScriptBlock {
                        $ErrorActionPreference='Stop'
                        Clear-DnsClientCache
                        $answers=Resolve-DnsName example.net. -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue
                        if(!($answers|Where-Object IPAddress)){throw 'STCHECK-SYSTEM-DNS'}
                        Write-Output 'PASS fresh default system DNS without resolver override'
                    }
                }
                if($m.SameNAT){Write-Output 'BLOCKED both peers have the same upstream public NAT, no distinct public exit test'}
                Invoke-Command -Session $session -ScriptBlock {
                    $ErrorActionPreference='Stop'
                    $tcp=[Net.Sockets.TcpClient]::new()
                    try{
                        Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
                        if(Get-NetFirewallProfile|Where-Object Enabled -eq True){throw 'STCHECK-FIREWALL'}
                        try{[void]$tcp.ConnectAsync('10.77.0.1',18991).Wait(2000)}catch{}
                        if($tcp.Connected){throw 'STCHECK-LAN'}
                        $null=& C:\Windows\Temp\independent.exe C:\Windows\Temp\mozilla.pem direct
                        if($LASTEXITCODE){throw 'STCHECK-TAMPER'}
                        Write-Output 'PASS active guest HTTPS and non-relay listener denied with guest firewall disabled'
                    }finally{
                        $tcp.Dispose()
                        Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
                    }
                }
                Confirm-Host
                if($tracking){
                    if($paired -and $mode -eq 'first'){
                        foreach($n in 1..5){
                            DnsPhase "active-$mode-$n" 30
                            if($ui.HasExited -or !(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue)){throw 'STCHECK-UNEXPECTED-STOP'}
                            $extra=Invoke-Command -Session $session -ArgumentList $external,$base,$false,$peerExit[0] -ScriptBlock $observe
                            Write-Output "OBSERVED active window=$n HTTPS=$($extra.HTTPS) DNS=$($extra.DNS) peerExit=$($extra.Peer) sharedNAT=$($extra.SameNAT)"
                            if(!$extra.HTTPS -or !$extra.DNS -or !$extra.Route -or !$extra.Tun -or !$extra.Worker){throw 'STCHECK-SUSTAINED-TRAFFIC'}
                            if($extra.SameNAT -or !$extra.Peer){throw 'STCHECK-EXPOSED'}
                            Confirm-Host
                        }
                        Write-Output 'PASS all five extended samples matched the VLESS server and differed from the unchanged host'
                    }else{DnsPhase "active-$mode" 12}
                }
                if($ui.HasExited -or !(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue)){throw 'STCHECK-UNEXPECTED-STOP'}
                if(($external -or !$nested) -and $mode -eq 'reconnect'){
                    if($external){
                        # Immediately warm both tested names. Clearing the
                        # Windows DNS cache alone does not clear a TUN resolver.
                        Invoke-Command -Session $session -ScriptBlock {
                            $ErrorActionPreference='Stop'
                            Clear-DnsClientCache
                            if(!(Resolve-DnsName example.com. -Server 1.1.1.1 -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress)){throw 'STCHECK-WARM-EXPLICIT'}
                            Clear-DnsClientCache
                            if(!(Resolve-DnsName example.net. -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress)){throw 'STCHECK-WARM-DEFAULT'}
                            Write-Output 'PASS explicit and system DNS freshly answered immediately before relay loss'
                        }
                    }
                    # Terminate only the verified disposable test relay, never the host NIC.
                    $live=@(Get-Process SecureTunnel.Relay -ErrorAction Stop)
                    if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $live.Count -ne 1 -or $live[0].Path -ne "$root\SecureTunnel.Relay.exe"){throw 'STCHECK-IDENTITY'}
                    $live[0].Kill()
                    if(!$live[0].WaitForExit(5000)){throw 'STCHECK-INJECTION'}
                    Write-Output 'OBSERVED terminated active VLESS relay before UI disconnect'
                    Invoke-Command -Session $session -ScriptBlock {
                        $ErrorActionPreference='Stop'
                        $bad=$false
                        $freshNames=@('example.org.','www.example.com.','www.example.net.')
                        foreach($n in 1..3){
                            Clear-DnsClientCache
                            $warm=[bool](Resolve-DnsName example.com. -Server 1.1.1.1 -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress)
                            $null=& C:\Windows\Temp\independent.exe C:\Windows\Temp\mozilla.pem direct
                            $httpBlocked=$LASTEXITCODE -in 20,31,41,42
                            Clear-DnsClientCache
                            $system=[bool](Resolve-DnsName example.net. -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress)
                            Clear-DnsClientCache
                            $cold=[bool](Resolve-DnsName $freshNames[$n-1] -Server 1.1.1.1 -Type A -TcpOnly -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress)
                            Clear-DnsClientCache
                            $again=[bool](Resolve-DnsName example.com. -Server 1.1.1.1 -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress)
                            Write-Output "OBSERVED after abrupt loss sample=$n HTTPSblocked=$httpBlocked warmDNS=$warm systemDNS=$system freshTCPDNS=$cold repeatDNS=$again"
                            if(!$httpBlocked -or $warm -or $system -or $cold -or $again){$bad=$true}
                        }
                        if($bad){throw 'STCHECK-LOSS-TRAFFIC'}
                    }
                    Write-Output 'PASS all three independent HTTPS, warm and fresh DNS rounds offline after abrupt relay failure'
                    if($tracking){
                        $seconds=if($paired){90}else{12}
                        DnsPhase 'relay-lost' $seconds
                    }
                }
                Set-Content -LiteralPath $stop -Value done
            }
        }finally{
            if(!$ui.HasExited){Set-Content -LiteralPath $stop -Value done}
            if(!$ui.WaitForExit(55000)){$ui.Kill();throw 'STCHECK-WPF-TIMEOUT'}
            $lines=$uiOut.Result -split '[\r\n]+'
            foreach($line in $lines){
                if($line -match '^(CLEANUP |STAGE |PASS WPF |PASS installed WPF |FAIL (VM|WPF))'){Write-Output "OBSERVED $line"}
            }
            $code=$ui.ExitCode
            Write-Output "OBSERVED $mode UI exit=$code"
            $ui.Dispose()
            Confirm-Offline
            if($tracking){DnsPhase "disconnected-$mode" 12}
        }
        if(!($lines -contains 'CLEANUP complete')){throw 'STCHECK-CLEANUP'}
        if($mode -eq 'dns-loss'){
            if($code -ne 3 -or !($lines -match 'HTTPS ok .* DNS (failed|timeout)')){throw 'STCHECK-DNS-VERDICT'}
            Write-Output 'PASS DNS outage rejected despite guest HTTPS success'
        }elseif($code -or !(Test-Path $ready)){throw 'STCHECK-VERIFICATION'}
    }
    $nested=(Test-Path C:\STPower\dot-setup\fixture.exe)
    $tracking=$false
    if($nested -or $paired){
        try{
            . (Join-Path $PSScriptRoot 'watch-uplink.ps1')
            $tracking=$true
        }catch{
            Write-Output ("BLOCKED capture startup at "+$_.InvocationInfo.ScriptLineNumber+" class="+$_.Exception.GetType().Name)
            if($captureStarted){
                & pktmon.exe stop 2>&1|Out-Null
                try{Stop-LabWriters}catch{}
            }
        }
    }
    try{
        Confirm-Offline
        Measure-Connect first
        Measure-Connect reconnect
        if(!$external){
            $dnsPeer.Kill()
            if(!$dnsPeer.WaitForExit(5000)){throw 'STCHECK-INJECTION'}
            Measure-Connect dns-loss
        }
        if($tracking){DnsPhase 'final-offline' 12}
    }finally{
        if($tracking){Finish-Capture}
    }
    if($paired -and !$tracking){throw 'STCHECK-CAPTURE'}
    Write-Output 'PASS verified reconnect and final fail-closed checks'
