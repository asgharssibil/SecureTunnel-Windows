# The only destinations are public recursive DNS services and a STUN
# server. Return the mapped address only across PowerShell Direct.
param($stunIP)
$ErrorActionPreference='Stop'
$doh=$false;$dot=$false;$mapped='';$rtc='unavailable'
try{
    $json=& curl.exe --noproxy '*' -4 -fs --max-time 9 --ssl-no-revoke -H 'Accept: application/dns-json' 'https://1.1.1.1/dns-query?name=example.com&type=A'
    if(!$LASTEXITCODE){
        $answer=$json|ConvertFrom-Json
        $doh=($answer.Status -eq 0 -and @($answer.Answer|Where-Object type -eq 1).Count -gt 0)
    }
}catch{}
$socket=[Net.Sockets.TcpClient]::new()
try{
    if($socket.ConnectAsync('1.1.1.1',853).Wait(6000)){
        $secure=[Net.Security.SslStream]::new($socket.GetStream(),$false)
        if($secure.AuthenticateAsClientAsync('1.1.1.1').Wait(8000)){
            $secure.ReadTimeout=7000
            $id=Get-Random -Minimum 1 -Maximum 65000
            [byte[]]$msg=0,29,($id -shr 8),($id -band 255),1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1
            $secure.Write($msg,0,$msg.Length)
            $len=$secure.ReadByte()*256+$secure.ReadByte()
            if($len -ge 29 -and $len -le 4096){
                $reply=[byte[]]::new($len)
                $n=0
                while($n -lt $len){
                    $r=$secure.Read($reply,$n,$len-$n)
                    if($r -le 0){break}
                    $n+=$r
                }
                $dot=($n -eq $len -and $reply[0]*256+$reply[1] -eq $id -and ($reply[2] -band 128) -and ($reply[3] -band 15) -eq 0 -and $reply[7] -gt 0)
            }
        }
    }
}catch{}finally{$socket.Dispose()}
$edge=Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
if(!(Test-Path $edge)){$edge=Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'}
if(!(Test-Path $edge)){
    $embedded=@(Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe" -File -ErrorAction SilentlyContinue|Sort-Object LastWriteTime -Descending)
    if($embedded.Count){$edge=$embedded[0].FullName;$rtc='webview-start'}
}
if((Test-Path $edge) -and $stunIP -match '^\d{1,3}(\.\d{1,3}){3}$'){
    $tmp=Join-Path $env:TEMP ('BrowserCheck'+[guid]::NewGuid().ToString('N'))
    $listener=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,0)
    $proc=$null
    try{
        $listener.Start();$rtc="listener"
        $nonce=[guid]::NewGuid().ToString('N')
        $port=$listener.LocalEndpoint.Port
        $html=@"
<!doctype html><meta charset="utf-8"><script>
const peer=new RTCPeerConnection({iceServers:[{urls:"stun:${stunIP}:3478"}]})
peer.onicecandidate=event=>{
  if(event.candidate && event.candidate.type==="srflx")
    fetch('/$nonce/'+event.candidate.address)
}
peer.createDataChannel('probe')
peer.createOffer().then(o=>peer.setLocalDescription(o))
setTimeout(()=>fetch('/$nonce/none'),12000)
</script>
"@
        $proc=Start-Process $edge -ArgumentList ('--headless=new --disable-gpu --disable-extensions --no-first-run --no-default-browser-check --disable-background-networking --user-data-dir="'+$tmp+'" http://127.0.0.1:'+$port+'/'+$nonce) -PassThru
        $rtc="started";$deadline=(Get-Date).AddSeconds(35)
        while((Get-Date) -lt $deadline){
            if(!$listener.Pending()){Start-Sleep -Milliseconds 100;continue}
            $conn=$listener.AcceptTcpClient()
            try{
                $s=$conn.GetStream();$s.ReadTimeout=2000
                $reader=[IO.StreamReader]::new($s)
                $line=$reader.ReadLine()
                while($reader.ReadLine()){}
                $body=if($line -like "GET /$nonce HTTP*"){$rtc="page";$html}else{'ok'}
                $b=[Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/html`r`nConnection: close`r`nContent-Length: $($body.Length)`r`n`r`n$body")
                $s.Write($b,0,$b.Length)
                if($line -match "^GET /$nonce/([0-9.]+|none) HTTP"){
                    $rtc='no mapping'
                    if($Matches[1] -ne 'none'){$mapped=$Matches[1];$rtc='mapped'}
                    break
                }
            }catch{}finally{$conn.Dispose()}
        }
    }catch{}finally{
        $listener.Stop()
        if($proc -and !$proc.HasExited){$proc.Kill()}
        Get-CimInstance Win32_Process -Filter "Name='msedge.exe'"|Where-Object {$_.CommandLine -like "*$tmp*"}|ForEach-Object {Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue}
        Remove-Item -LiteralPath $tmp -Force -Recurse -ErrorAction SilentlyContinue
    }
}
[pscustomobject]@{DoH=$doh;DoT=$dot;RTC=$rtc;Mapped=$mapped}
