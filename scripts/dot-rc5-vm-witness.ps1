$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable hosted runner only'}
$path=(Resolve-Path ./source/scripts/guest-e2e.ps1).Path
$s=Get-Content -LiteralPath $path -Raw
$nl=[string][char]10
$s=$s.Replace(([string][char]13+[char]10),$nl)
$expected='4dd3a866ffb7669a099f13d110b443cd387702108a4f50a8313f8c9499a01b78'
$setup=(Resolve-Path ./source/dot-setup/SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
if((Get-FileHash $setup).Hash -ne $expected){throw 'BLOCKED unexpected original installer'}
Write-Host 'PASS exact RC5 installer hash'
function Replace-Once([string]$old,[string]$new){
   if(([regex]::Matches($script:s,[regex]::Escape($old))).Count -ne 1){throw 'BLOCKED harness source anchor changed'}
   $script:s=$script:s.Replace($old,$new)
}
Replace-Once '$scopes=@(''Guest'',''Windows'')' '$scopes=@(''Guest'')'
$witness=@'
    $dotTcp=$null;$dotUdp=$null
    New-NetFirewallRule -DisplayName 'Dot witness TCP' -Group $tag -LocalAddress 10.77.0.1 -LocalPort 19057 -RemoteAddress 10.77.0.0/24 -Protocol TCP -Direction Inbound -Action Allow|Out-Null
    New-NetFirewallRule -DisplayName 'Dot witness UDP' -Group $tag -LocalAddress 10.77.0.1 -LocalPort 19057 -RemoteAddress 10.77.0.0/24 -Protocol UDP -Direction Inbound -Action Allow|Out-Null
    $dotTcp=Start-Job -ScriptBlock {
        $l=[Net.Sockets.TcpListener]::new([IPAddress]'10.77.0.1',19057)
        $l.Start()
        try {
            while($true){
                if(!$l.Pending()){Start-Sleep -Milliseconds 40;continue}
                $c=$l.AcceptTcpClient()
                try{
                    $st=$c.GetStream();$st.ReadTimeout=2000
                    $b=New-Object byte[] 128;$n=$st.Read($b,0,$b.Length)
                    if($n){$v=[Text.Encoding]::ASCII.GetString($b,0,$n);if($v.StartsWith('G-')){Write-Output 'GUEST_TCP'}elseif($v.StartsWith('H-')){Write-Output 'HOST_TCP'}
                      $st.Write($b,0,$n)}
                }catch{}finally{$c.Dispose()}
            }
        }finally{$l.Stop()}
    }
    $dotUdp=Start-Job -ScriptBlock {
        $u=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([IPAddress]'10.77.0.1',19057))
        try{
            $remote=[Net.IPEndPoint]::new([IPAddress]::Any,0)
            while($true){
                if(!$u.Available){Start-Sleep -Milliseconds 40;continue}
                $b=$u.Receive([ref]$remote);$v=[Text.Encoding]::ASCII.GetString($b)
                if($v.StartsWith('G-')){Write-Output 'GUEST_UDP'}elseif($v.StartsWith('H-')){Write-Output 'HOST_UDP'}
                $null=$u.Send($b,$b.Length,$remote)
            }
        }finally{$u.Dispose()}
    }
    Start-Sleep 3
    function Dot-Control {
        $b=[Text.Encoding]::ASCII.GetBytes('H-'+[guid]::NewGuid().ToString('N'))
        $c=[Net.Sockets.TcpClient]::new()
        try {
          if(!$c.ConnectAsync('10.77.0.1',19057).Wait(5000) -or !$c.Connected){throw 'BLOCKED host TCP witness unavailable'}
          $st=$c.GetStream();$st.ReadTimeout=3000;$st.Write($b,0,$b.Length)
          $r=New-Object byte[] 128;$n=$st.Read($r,0,$r.Length)
          if($n -ne $b.Length -or [Text.Encoding]::ASCII.GetString($r,0,$n) -ne [Text.Encoding]::ASCII.GetString($b)){throw 'BLOCKED host TCP echo absent'}
        }finally{$c.Dispose()}
        $u=[Net.Sockets.UdpClient]::new()
        try{
          $u.Client.ReceiveTimeout=3000
          $null=$u.Send($b,$b.Length,'10.77.0.1',19057)
          $remote=[Net.IPEndPoint]::new([IPAddress]::Any,0);$r=$u.Receive([ref]$remote)
          if([Text.Encoding]::ASCII.GetString($r) -ne [Text.Encoding]::ASCII.GetString($b)){throw 'BLOCKED host UDP echo absent'}
        }finally{$u.Dispose()}
    }
    function Dot-Negative([string]$stage){
        Dot-Control
        $result=Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference='Stop'
            $ip=Get-NetIPAddress -IPAddress 10.77.0.2
            $fire=Get-NetFirewallProfile
            $route=$null
            $good=0;$tries=0
            try {
                Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False
                $route=New-NetRoute -InterfaceIndex $ip.InterfaceIndex -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
                $b=[Text.Encoding]::ASCII.GetBytes('G-'+[guid]::NewGuid().ToString('N'))
                for($i=0;$i -lt 3;$i++){
                  $c=[Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([IPAddress]'10.77.0.2',0));$tries++
                  try{try{[void]$c.ConnectAsync('10.77.0.1',19057).Wait(900)}catch{}
                      if($c.Connected){$good++;$st=$c.GetStream();$st.Write($b,0,$b.Length)}
                  }finally{$c.Dispose()}
                  $u=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([IPAddress]'10.77.0.2',0));$tries++
                  try{$u.Client.ReceiveTimeout=900
                      try{$null=$u.Send($b,$b.Length,'10.77.0.1',19057);$ep=[Net.IPEndPoint]::new([IPAddress]::Any,0);$r=$u.Receive([ref]$ep);if($r){$good++}}catch [Net.Sockets.SocketException]{}
                  }finally{$u.Dispose()}
                }
                [pscustomobject]@{Attempts=$tries;Connected=$good}
            }finally{
                if($route){$route|Remove-NetRoute -Confirm:$false}
                foreach($f in $fire){Set-NetFirewallProfile -Profile $f.Name -Enabled $f.Enabled}
            }
        }
        Dot-Control
        Start-Sleep -Milliseconds 500
        $events=@(Receive-Job $dotTcp -Keep)+@(Receive-Job $dotUdp -Keep)
        $arrivals=@($events|Where-Object {$_ -match '^GUEST_'}).Count
        Write-Host "DETAIL $stage direct guest TCP/UDP attempts=$($result.Attempts), successful=$($result.Connected), guest arrivals=$arrivals"
        if($result.Attempts -ne 6){throw 'BLOCKED negative witness incomplete'}
        if($result.Connected -or $arrivals){throw 'FAIL guest reached direct host TCP or UDP listener'}
        Write-Host "PASS $stage guest-admin direct TCP/UDP blocked, active host echo controls"
    }
    Dot-Negative 'before VPN'
'@
Replace-Once '    $failed=@()' ($witness+$nl+'    $failed=@()')
$activeOld='                Invoke-Command -Session $session -ScriptBlock $testTraffic'+$nl+$nl+'                if($scope -eq ''Guest''){'
$activeNew=$activeOld+$nl+'                    Dot-Negative "active $kind"'
Replace-Once $activeOld $activeNew
$afterOld='                    Write-Output ''PASS host IP, DNS and default route after disconnection'''
Replace-Once $afterOld ($afterOld+$nl+'                    Dot-Negative "offline $kind"')
$cleanupOld='    if($udpJob){Stop-Job $udpJob;Remove-Job $udpJob}'
Replace-Once $cleanupOld ($cleanupOld+$nl+'    if($dotTcp){Stop-Job $dotTcp;Remove-Job $dotTcp}'+$nl+'    if($dotUdp){Stop-Job $dotUdp;Remove-Job $dotUdp}')
$target=Join-Path (Split-Path -Parent $path) 'dot-rc5-independent-guest.ps1'
Set-Content -LiteralPath $target -Value $s -Encoding UTF8
$tokens=$null;$errors=$null
$null=[System.Management.Automation.Language.Parser]::ParseFile($target,[ref]$tokens,[ref]$errors)
if($errors.Count){$errors|ForEach-Object{Write-Host $_.Message};throw 'BLOCKED test harness syntax'}
Push-Location ./source
try {& $target} finally {Pop-Location}
