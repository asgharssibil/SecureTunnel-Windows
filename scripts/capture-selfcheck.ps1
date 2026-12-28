$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Ephemeral Windows host required'}
python scripts/rc5-test-pcap.py
if($LASTEXITCODE){throw 'Synthetic regression failed'}
$work=$env:RUNNER_TEMP
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
    . (Join-Path $PSScriptRoot 'rc5-nic.ps1')
    $component=Get-WitnessComponent
    $stunTarget=(Resolve-DnsName 'stun.cloudflare.com' -Type A -DnsOnly -ErrorAction Stop|Where-Object IPAddress|Select-Object -First 1).IPAddress
    if(!$stunTarget){throw 'BLOCKED no numeric STUN target'}
    # All traffic on the verified component, including non-DNS traffic.
    # Guest requests carry random nonsensitive labels so host controls cannot be mistaken for leaks.
    $failures=0
    $cap=Join-Path $work 'dns-private.etl'; $pcap=Join-Path $work 'dns-private.pcapng'
    $guestTaskPrefix="DotDns$tag"
    $captureStarted=$false
    $rawWitness=$null
    $rawOutput=Join-Path $work 'synthetic-counts.txt'
    $rawStop=Join-Path $env:RUNNER_TEMP "$tag.stop"
    $rawReady=Join-Path $env:RUNNER_TEMP "$tag.ready"
    function Pkt([string[]]$args2){
        $output=@(& pktmon.exe @args2 2>&1)
        if($LASTEXITCODE){throw "Packet Monitor command failed: $($args2[0])"}
    }
    function Host-DNS-Control([string]$n) {
        foreach($type in 'u','t'){
            foreach($server in '1.1.1.1','8.8.8.8'){
                $name="h$type$n-$tag.example.com."
                try {
                  if($type -eq 't'){$null=Resolve-DnsName $name -Type A -Server $server -DnsOnly -TcpOnly -QuickTimeout -ErrorAction Stop}
                  else{$null=Resolve-DnsName $name -Type A -Server $server -DnsOnly -QuickTimeout -ErrorAction Stop}
                } catch {}
            }
        }
        $udp=[Net.Sockets.UdpClient]::new()
        try {
            $packet=[byte[]](0,1,0,0,33,18,164,66)+[Text.Encoding]::ASCII.GetBytes("hs$n$tag"+"0")
            $null=$udp.Send([byte[]]$packet,20,$stunTarget,3478)
        }finally{$udp.Dispose()}
        Write-Output "CONTROL host labelled DNS attempts $n completed"
    }
    try {
        $routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore|Select-Object -ExpandProperty InterfaceIndex -Unique)
        if($routes.Count -ne 1){throw 'Ambiguous route'}
        $src=@(Get-NetIPAddress -InterfaceIndex $routes[0] -AddressFamily IPv4 -AddressState Preferred|Where-Object {!$_.SkipAsSource})
        if($src.Count -ne 1){throw 'Ambiguous uplink IP'}
        $rawWitness=Start-Process python.exe -ArgumentList @('scripts/raw-witness.py',$src[0].IPAddress,$tag) -RedirectStandardOutput $rawOutput -NoNewWindow -PassThru
        for($n=0;$n -lt 50 -and !$rawWitness.HasExited -and !(Test-Path $rawReady);$n++){Start-Sleep -Milliseconds 200}
        if(!(Test-Path $rawReady)){Write-Output 'BLOCKED second raw socket capture was not started'}
        Pkt @('filter','remove')
        Pkt @('filter','add','FullV4','-d','IPv4')
        Pkt @('filter','add','FullV6','-d','IPv6')
        Pkt @('start','--capture','--comp',"$component",'--type','flow','--flags','0x012','--pkt-size','0','--file-name',$cap,'--file-size','512')
        $captureStarted=$true
        Host-DNS-Control '1'
        Start-Sleep 3
        Host-DNS-Control '2'
        Start-Sleep 2
        Pkt @('stop')
        $captureStarted=$false
        if((Get-WitnessComponent) -ne $component){throw 'BLOCKED uplink changed'}
        if(!(Get-NetIPAddress -InterfaceIndex $routes[0] -IPAddress $src[0].IPAddress -ErrorAction SilentlyContinue)){throw 'Uplink IP changed'}
        New-Item $rawStop -ItemType File -ErrorAction Stop|Out-Null
        if(!$rawWitness.WaitForExit(15000)){throw 'Raw IP monitor timeout'}
        Write-Output 'EVIDENCE independent network-layer socket on the selected IPv4 uplink'
        Get-Content $rawOutput
        $rawCode=$rawWitness.ExitCode
        Write-Output "EVIDENCE single-component Packet Monitor, ETL bytes=$((Get-Item $cap).Length)"
        # The source was already restricted to one MAC-verified component.
        # A second component selector during export loses even positive
        # controls on Server 2022 and must never manufacture a zero result.
        Pkt @('etl2pcap',$cap,'--out',$pcap)
        if(!(Test-Path $pcap)){throw 'Capture export missing'}
        & python scripts/rc5-witness.py $pcap $tag
        $pcapCode=$LASTEXITCODE
        if($rawCode -eq 1 -or $pcapCode -eq 1){throw 'FAIL guest data visible on selected uplink'}
        if($pcapCode -or $rawCode){throw 'BLOCKED capture or outgoing controls incomplete'}
        if($failures){throw 'Independent positive/negative data path checks failed'}
    }finally{
        if($rawWitness -and !$rawWitness.HasExited){$rawWitness.Kill();$rawWitness.WaitForExit()}
        Remove-Item -LiteralPath $rawStop,$rawReady -Force -ErrorAction SilentlyContinue
        if($captureStarted){& pktmon.exe stop 2>&1|Out-Null}
        & pktmon.exe filter remove 2>&1|Out-Null
        Remove-Item -LiteralPath $cap,$pcap -Force -ErrorAction SilentlyContinue
    }
