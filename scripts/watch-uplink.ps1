if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or !(Test-Path .\dot-setup\fixture.exe)){throw 'Disposable lab only'}
    . (Join-Path $PSScriptRoot 'rc5-nic.ps1')
    $component=Get-WitnessComponent
    $stunTarget='10.243.18.1' # UDP marker target on the lab switch only
    if(!$nested){
        $stunTarget=(Resolve-DnsName 'stun.cloudflare.com' -Type A -ErrorAction Stop|Where-Object IPAddress|Select-Object -First 1).IPAddress
    }
    if(!$stunTarget){throw 'BLOCKED no numeric STUN target'}
    # All traffic on the verified component, including non-DNS traffic.
    # Guest requests carry random nonsensitive labels so host controls cannot be mistaken for leaks.
    $failures=0
    $cap=Join-Path $work 'dns-private.etl'; $pcap=Join-Path $work 'dns-private.pcapng'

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
        Invoke-Command -Session $session -ArgumentList $tag,$stunTarget -ScriptBlock {
            param($token,$dest)
            $payload=@'
param([string]$mode,[string]$token,[string]$dest)
$ErrorActionPreference='Continue'
$file="C:\Windows\Temp\DotDns-$token-$mode.count"
$until=(Get-Date).AddMinutes(40)
$i=0
while((Get-Date) -lt $until){
  $i++
  $name="g$mode-$token-$i.example.com."
  [IO.File]::AppendAllText($file,([DateTime]::UtcNow.ToString('o')+"`r`n"))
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
            # These processes live only in the existing PowerShell Direct
            # session. They run with the same identity as the HTTPS witness.
            $global:stLabWriters=@{}
            foreach($kind in 'u','t','d','s'){
                $pi=[Diagnostics.ProcessStartInfo]::new()
                $pi.FileName="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
                $pi.Arguments="-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $path -mode $kind -token $token -dest $dest"
                $pi.UseShellExecute=$false
                $pi.CreateNoWindow=$true
                $global:stLabWriters[$kind]=[Diagnostics.Process]::Start($pi)
            }
        }
    }
    function Stop-LabWriters {
        Invoke-Command -Session $session -ArgumentList $tag -ScriptBlock {
            param($token)
            foreach($proc in $global:stLabWriters.Values){
                if(!$proc.HasExited){$proc.Kill();$null=$proc.WaitForExit(4000)}
                $proc.Dispose()
            }
            $global:stLabWriters=$null
            Remove-Item -Path "C:\Windows\Temp\DotDns-$token.ps1","C:\Windows\Temp\DotDns-$token-?.count" -Force -ErrorAction SilentlyContinue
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
              if(!$global:stLabWriters[$kind] -or $global:stLabWriters[$kind].HasExited){throw 'STCHECK-WRITER'}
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
              [pscustomobject]@{Mode=$kind;Attempts=$total}
            }
        }
        return $counts
    }
    function DnsPhase([string]$name,[int]$seconds){
        $before=@(Guest-DNS-Counts)
        $end=(Get-Date).AddSeconds($seconds+36)
        Start-Sleep -Seconds $seconds
        do{
            $after=@(Guest-DNS-Counts)
            if($after.Count -ne 4 -or $before.Count -ne 4){throw 'STCHECK-COVERAGE'}
            $complete=$true
            foreach($row in $after){
                $prior=[int]($before|Where-Object Mode -eq $row.Mode|Select-Object -ExpandProperty Attempts)
                $delta=[int]$row.Attempts-$prior
                if($delta -lt 1){$complete=$false}
            }
            if(!$complete){Start-Sleep -Seconds 3}
        }while(!$complete -and (Get-Date) -lt $end)
        foreach($row in $after){
            $prior=[int]($before|Where-Object Mode -eq $row.Mode|Select-Object -ExpandProperty Attempts)
            $delta=[int]$row.Attempts-$prior
            Write-Output "DETAIL $name mode=$($row.Mode) attempts=$delta total=$($row.Attempts)"
        }
        if(!$complete){throw 'STCHECK-COVERAGE'}
    }
    function Finish-Capture {
        Host-DNS-Control '2'
        foreach($row in @(Guest-DNS-Counts)){Write-Output "TOTAL generator mode=$($row.Mode) attempts=$($row.Attempts)"}
        Stop-LabWriters
        Pkt @('stop')
        if((Get-WitnessComponent) -ne $component){throw 'STCHECK-UPLINK'}
        if($nested){
            Pkt @('etl2pcap',$cap,'--out','C:\STPower\uplink.pcapng')
            Set-Content -Value $tag -Encoding ASCII -Path C:\STPower\capture-token.txt
        }else{
            Pkt @('etl2pcap',$cap,'--out',$pcap)
            & python.exe -B scripts/rc5-witness.py $pcap $tag
            if($LASTEXITCODE -eq 1){throw 'STCHECK-LEAK'}
            if($LASTEXITCODE){throw 'STCHECK-CONTROLS'}
            Remove-Item -LiteralPath $cap,$pcap -Force
        }
    }
        Pkt @('filter','remove')
        Pkt @('filter','add','FullV4','-d','IPv4')
        Pkt @('filter','add','FullV6','-d','IPv6')
        Pkt @('start','--capture','--comp',"$component",'--type','flow','--flags','0x012','--pkt-size','0','--file-name',$cap,'--file-size','512')
        $captureStarted=$true
        Host-DNS-Control '1'
        Guest-DNS-Start
        $deadline=(Get-Date).AddSeconds(60)
        do{
            Start-Sleep 3
            $running=@(Guest-DNS-Counts|Where-Object {$_.Attempts -gt 0})
        }while($running.Count -lt 4 -and (Get-Date) -lt $deadline)
        if($running.Count -ne 4){throw 'STCHECK-STARTUP'}
        Write-Output 'PASS all four guest traffic generators have started'
        DnsPhase 'before-connect' 12
