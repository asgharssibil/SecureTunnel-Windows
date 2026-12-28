$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Ephemeral Windows host required'}
. (Join-Path $PSScriptRoot 'rc5-nic.ps1')
$component=Get-WitnessComponent
$stunTarget=(Resolve-DnsName 'stun.cloudflare.com' -Type A -DnsOnly -ErrorAction Stop|Where-Object IPAddress|Select-Object -First 1).IPAddress
$cap=Join-Path $env:RUNNER_TEMP 'ci-check.etl'
$pcap=Join-Path $env:RUNNER_TEMP 'ci-check.pcapng'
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
try{
    pktmon.exe filter remove|Out-Null
    foreach($kind in 'original','selected','raw','memory','default'){
        pktmon.exe filter remove|Out-Null
        $which="$component"
        $tag=[guid]::NewGuid().ToString('N').Substring(0,8)
        if($kind -eq 'original'){$which='nics'}
        if($kind -ne 'default'){pktmon.exe filter add TestDNS -p 53}
        if($kind -notin 'original','default'){pktmon.exe filter add TestStun -p 3478}
        Write-Output "CHOICE $kind"
        $params=@('start','--capture','--comp',$which,'--type','flow','--pkt-size','0','--file-name',$cap,'--file-size','128')
        if($kind -in 'raw','memory','default'){$params+=@('--flags','0x012')}
        if($kind -in 'memory','default'){$params+=@('--log-mode','memory')}
        & pktmon.exe @params
        if($LASTEXITCODE){throw 'Capture failed'}
        Start-Sleep 2
        Host-DNS-Control '1'
        Start-Sleep 2
        Host-DNS-Control '2'
        Start-Sleep 2
        pktmon.exe counters
        pktmon.exe stop
        foreach($filter in 'selected','all'){
            $params=@('etl2pcap',$cap,'--out',$pcap)
            if($filter -eq 'selected'){$params+=@('--component-id',"$component")}
            & pktmon.exe @params
            if($LASTEXITCODE){throw 'pcap conversion failed'}
            Write-Output ("probe at source="+$which+" export="+$filter+" ETL="+(Get-Item $cap).Length+" pcap="+(Get-Item $pcap).Length)
            & python scripts/rc5-witness.py $pcap $tag
            Remove-Item $pcap
        }
        Remove-Item $cap
    }
}finally{
    Remove-Item $pcap,$cap -ErrorAction SilentlyContinue
}
$global:LASTEXITCODE=0
