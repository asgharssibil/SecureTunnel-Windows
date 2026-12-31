if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or !(Test-Path C:\STPower\dot-setup\fixture.exe)){throw 'Disposable lab only'}
    . (Join-Path $PSScriptRoot 'rc5-nic.ps1')
    $component=Get-WitnessComponent
    $stunTarget='10.243.18.1' # UDP marker target on the lab switch only
    if(!$stunTarget){throw 'BLOCKED no numeric STUN target'}
    # All traffic on the verified component, including non-DNS traffic.
    # Guest requests carry random nonsensitive labels so host controls cannot be mistaken for leaks.
    $failures=0
    $cap=Join-Path $work 'dns-private.etl'; $pcap=Join-Path $work 'dns-private.pcapng'
    $guestTaskPrefix="DotDns$tag"
    $captureStarted=$false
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
    function Guest-DNS-Start {
        Invoke-Command -Session $session -ArgumentList $tag,$guestTaskPrefix,$stunTarget -ScriptBlock {
            param($token,$prefix,$dest)
            $payload=@'
param([string]$mode,[string]$token,[string]$dest)
$ErrorActionPreference='Continue'
$file="C:\Windows\Temp\DotDns-$token-$mode.count"
$until=(Get-Date).AddMinutes(40)
$i=0
while((Get-Date) -lt $until){
  $i++
  $name="g$mode-$token-$i.example.com."
  Add-Content -LiteralPath $file -Value ([DateTime]::UtcNow.ToString('o'))
  try {
    if($mode -eq 's'){
      $udp=[Net.Sockets.UdpClient]::new()
      try{
        $packet=[byte[]](0,1,0,0,33,18,164,66)+[Text.Encoding]::ASCII.GetBytes("gs0$token"+"0")
        $null=$udp.Send([byte[]]$packet,20,$dest,3478)
      }finally{$udp.Dispose()}
    }
    elseif($mode -eq 'd'){$null=Resolve-DnsName $name -Type A -DnsOnly -QuickTimeout -ErrorAction Stop}
    elseif($mode -eq 't'){$null=Resolve-DnsName $name -Type A -Server '1.1.1.1' -DnsOnly -TcpOnly -QuickTimeout -ErrorAction Stop}
    else{
      $server=if($i%2){'1.1.1.1'}else{'8.8.8.8'}
      $null=Resolve-DnsName $name -Type A -Server $server -DnsOnly -QuickTimeout -ErrorAction Stop
    }
  }catch{}
  Start-Sleep -Seconds 1
}
'@
            $path="C:\Windows\Temp\DotDns-$token.ps1"
            Set-Content -LiteralPath $path -Value $payload -Encoding UTF8
            foreach($kind in 'u','t','d','s'){
                $task="$prefix-$kind"
                $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy RemoteSigned -File $path -mode $kind -token $token -dest $dest"
                $trigger=New-ScheduledTaskTrigger -AtStartup
                $null=Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest -Force
                Start-ScheduledTask -TaskName $task
            }
        }
    }
    function Guest-DNS-Counts {
        $counts=Invoke-Command -Session $session -ArgumentList $tag -ScriptBlock {
            param($token)
            foreach($kind in 'u','t','d','s'){
              $file="C:\Windows\Temp\DotDns-$token-$kind.count"
              # The producer appends on a one-second clock. Share its writer
              # and retry a transient sharing violation. Never substitute zero
              # for an unreadable or truncated counter file.
              $total=0
              if(Test-Path $file){
                for($attempt=0;$attempt -lt 12;$attempt++){
                    try{
                        $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                        try{
                            $reader=[IO.StreamReader]::new($stream)
                            try{$text=$reader.ReadToEnd()}finally{$reader.Dispose()}
                        }finally{$stream.Dispose()}
                        $total=[regex]::Matches($text,'(?m)^\d{4}-\d{2}-\d{2}T[^\r\n]+Z\r?$').Count
                        if(!$total -and $text.Length){throw 'Unreadable counter format'}
                        break
                    }catch [System.IO.IOException]{
                        if($attempt -ge 11){throw}
                        Start-Sleep -Milliseconds 125
                    }
                }
              }
              [pscustomobject]@{Mode=$kind;Count=$total}
            }
        }
        return $counts
    }
    function DnsPhase([string]$name,[int]$seconds){
        $before=@(Guest-DNS-Counts)
        Start-Sleep -Seconds $seconds
        $after=@(Guest-DNS-Counts)
        if($after.Count -ne 4 -or $before.Count -ne 4){throw 'STCHECK-COVERAGE'}
        foreach($row in $after){
            # Explicitly read per-mode sample count, not array length.
            $prior=[int]($before|Where-Object Mode -eq $row.Mode|Select-Object -ExpandProperty Count)
            $delta=[int]$row.Count-$prior
            Write-Output "DETAIL $name mode=$($row.Mode) attempts=$delta"
            if($delta -lt 1){throw "DNS generator did not cover phase $name"}
        }
    }
    function Finish-Capture {
        Host-DNS-Control '2'
        foreach($row in @(Guest-DNS-Counts)){Write-Output "TOTAL generator mode=$($row.Mode) attempts=$($row.Count)"}
        Pkt @('stop')
        if((Get-WitnessComponent) -ne $component){throw 'STCHECK-UPLINK'}
        Pkt @('etl2pcap',$cap,'--out','C:\STPower\uplink.pcapng')
        Set-Content -Value $tag -Encoding ASCII -Path C:\STPower\capture-token.txt
    }
        Pkt @('filter','remove')
        Pkt @('filter','add','FullV4','-d','IPv4')
        Pkt @('filter','add','FullV6','-d','IPv6')
        Pkt @('start','--capture','--comp',"$component",'--type','flow','--flags','0x012','--pkt-size','0','--file-name',$cap,'--file-size','512')
        $captureStarted=$true
        Host-DNS-Control '1'
        Guest-DNS-Start
        DnsPhase 'before-connect' 12
