#Requires -RunAsAdministrator
[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,62}$')][string]$VMName,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$ProfileId,
 [Parameter(Mandatory)][ValidatePattern('^STVM[a-f0-9]{32}$')][string]$Channel
)
$ErrorActionPreference='Stop'
$root=Split-Path (Split-Path $PSScriptRoot)
$pipe=[IO.Pipes.NamedPipeClientStream]::new('.',$Channel,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
$session=$null;$gateway=$null;$writer=$null;$phase='pipe';$nic=$null
# Only read host routes. Changes invalidate the relay, never create a route
# or an allow rule. The VM adapter ACL remains installed even after exit.
function Read-Uplinks {
    $paths=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop |
        Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0' } |
        ForEach-Object { "$($_.InterfaceIndex)|$($_.NextHop)|$($_.RouteMetric)|$($_.InterfaceMetric)" } | Sort-Object)
    if(!$paths.Count){throw 'No default network'}
    return ($paths -join ',')
}
function Test-Guard([switch]$Upgrade) {
    if((Read-Uplinks) -ne $script:uplinks){$script:phase='host-network';throw 'Network changed'}
    $net=Join-Path $PSScriptRoot 'Manage-AgentNetwork.ps1'
    $opt=@()
    if($Upgrade){$opt+='-UpgradeRelay'}
    $null=& "$PSHOME\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $net -Action Verify -VMName $VMName -SwitchName AgentLAN @opt
    if($LASTEXITCODE -ne 0){throw 'Network preflight'}
    if((Get-VMSwitch AgentLAN).Notes -ne 'SecureTunnel isolated LAN v1'){throw 'Unmanaged switch'}
    if(@(Get-VMNetworkAdapter -All | Where-Object {$_.SwitchName -eq 'AgentLAN' -and !$_.IsManagementOs}).Count -ne 1){throw 'Not a dedicated switch'}
    if((Get-Service SecureTunnelWindows).Status -ne 'Running'){throw 'Service offline'}
}
try {
    $pipe.Connect(8000)
    $writer=[IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false));$writer.AutoFlush=$true
    $reader=[IO.StreamReader]::new($pipe)
    $cancel=$reader.ReadLineAsync()
    $phase='Hyper-V'
    $script:uplinks=Read-Uplinks
    $vm=Get-VM -Name $VMName
    if($vm.Notes -ne 'SecureTunnel AgentVM v1' -or $vm.State -ne 'Running'){throw 'Unsupported VM'}
    $nic=Get-VMNetworkAdapter -VM $vm
    if(@($nic).Count -ne 1){throw 'Unexpected adapter count'}
    if($nic.SwitchName -ne "AgentLAN"){throw "Wrong switch"}
    Test-Guard -Upgrade
    $phase='guest-sign-in'
    $credPath=Join-Path $env:LOCALAPPDATA ("SecureTunnelWindows\guest-"+$vm.Id+".dpapi")
    if(!(Test-Path -LiteralPath $credPath)){throw 'Automatic setup required'}
    $secure=ConvertTo-SecureString (Get-Content $credPath -Raw).Trim()
    $cred=[pscredential]::new('agent',$secure)
    $session=New-PSSession -VMId $vm.Id -Credential $cred
    $phase='engine-copy'
    $dir='C:\Program Files\SecureTunnel Guest'
    Invoke-Command -Session $session -ArgumentList $dir -ScriptBlock {
        param($dir)
        $ErrorActionPreference='Stop'
        $null=New-Item -ItemType Directory -Force -Path $dir
        if((Get-Item $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected directory'}
        if(Get-Process sing-box -ErrorAction SilentlyContinue){throw 'A guest engine is already running'}
    } | Out-Null
    foreach($name in 'sing-box.exe','wintun.dll','SecureTunnel.Profiles.exe'){
        $src=Join-Path $root $name
        $dest="$dir\$name"
        Copy-Item -LiteralPath $src -Destination $dest -ToSession $session -Force
        $hash=Invoke-Command -Session $session -ArgumentList $dest -ScriptBlock {param($path) (Get-FileHash -LiteralPath $path).Hash}
        if($hash -ne (Get-FileHash $src).Hash){throw 'Transfer error'}
    }
    $phase='VPN-check'
    $p=[Diagnostics.ProcessStartInfo]::new()
    $p.FileName=Join-Path $root 'SecureTunnel.Profiles.exe'
    $p.Arguments="vm-gateway $ProfileId"
    $p.WorkingDirectory=$root
    $p.UseShellExecute=$false;$p.CreateNoWindow=$true
    $p.RedirectStandardInput=$true;$p.RedirectStandardOutput=$true
    $gateway=[Diagnostics.Process]::Start($p)
    $ready=$gateway.StandardOutput.ReadLineAsync()
    for($i=0;$i -lt 150 -and !$ready.IsCompleted;$i++){
        if($cancel.IsCompleted){throw 'Cancelled'}
        Start-Sleep -Milliseconds 400
    }
    if(!$ready.IsCompleted -or $gateway.HasExited -or $ready.Result -notmatch '^([0-9a-f]{64}) ([0-9a-fA-F.:]+)$'){
        if($gateway.HasExited){$phase='gateway-'+$gateway.ExitCode}
        throw 'Endpoint not verified'
    }
    $token=$Matches[1];$ip=$Matches[2]
    $phase='guest-TUN'
    Test-Guard
    if($cancel.IsCompleted -or $gateway.HasExited){throw 'Stopped'}
    Invoke-Command -Session $session -ArgumentList $dir,$token -ScriptBlock {
        param($dir,$key)
        $ErrorActionPreference='Stop'
        $nic=Get-NetIPAddress -IPAddress 10.77.0.2
        # Bring forward a managed RC4 guest with its former public resolver.
        # These extra guest rules cannot replace the fail-closed Hyper-V ACL.
        if(@($nic).Count -ne 1){throw 'Ambiguous guest interface'}
        Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ResetServerAddresses
        Set-DnsClient -InterfaceIndex $nic.InterfaceIndex -RegisterThisConnectionsAddress $false
        foreach($proto in 'UDP','TCP'){
            $title="SecureTunnel underlay DNS $proto"
            if(!(Get-NetFirewallRule -DisplayName $title -ErrorAction SilentlyContinue|Where-Object {$_.Direction -eq 'Outbound' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Block'})){
                New-NetFirewallRule -DisplayName $title -InterfaceAlias $nic.InterfaceAlias -Direction Outbound -Protocol $proto -RemotePort 53 -Action Block -Profile Any|Out-Null
            }
        }
        if(!(Get-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)){
            New-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -PolicyStore ActiveStore | Out-Null
        }
        $cfg=@{
            log=@{disabled=$true}
            inbounds=@(@{type='tun';tag='guest';interface_name='STGuest';address=@('172.29.254.1/30','fd8b:80c8:42d1::1/126');auto_route=$true;strict_route=$true;stack='mixed';route_exclude_address=@('10.77.0.1/32')})
            outbounds=@(@{type='shadowsocks';tag='relay';server='10.77.0.1';server_port=7890;method='aes-256-gcm';password=$key;udp_over_tcp=$true})
            dns=@{servers=@(@{type='tcp';tag='protected';server='1.1.1.1';server_port=53;detour='relay'});final='protected'}
            route=@{auto_detect_interface=$true;final='relay';rules=@(@{port=53;action='hijack-dns'})}
        }
        # Avoid the console writer's UTF-8 preamble. Some PowerShell Direct
        # sessions have no console. Send the JSON as raw UTF-8 either way.
        try{[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)}catch{}
        $pi=[Diagnostics.ProcessStartInfo]::new()
        $pi.FileName="$dir\sing-box.exe";$pi.WorkingDirectory=$dir
        $pi.Arguments='run -c stdin';$pi.CreateNoWindow=$true;$pi.UseShellExecute=$false
        $pi.RedirectStandardInput=$true;$pi.RedirectStandardError=$true
        $global:stWorker=[Diagnostics.Process]::Start($pi)
        $bytes=[Text.Encoding]::UTF8.GetBytes(($cfg|ConvertTo-Json -Compress -Depth 10))
        $global:stWorker.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $global:stWorker.StandardInput.BaseStream.Close()
        for($i=0;$i -lt 35;$i++){
            Start-Sleep -Milliseconds 500
            if($global:stWorker.HasExited){throw 'Guest engine exited'}
            if(Get-NetAdapter -Name STGuest -ErrorAction SilentlyContinue){return}
        }
        throw 'No tunnel'
    }|Out-Null
    $phase='guest-HTTPS'
    # Share public roots only for this process. No changes to guest trust stores.
    $bundle=(Get-ChildItem Cert:\LocalMachine\Root|ForEach-Object{
        '-----BEGIN CERTIFICATE-----'
        [Convert]::ToBase64String($_.RawData,[Base64FormattingOptions]::InsertLineBreaks)
        '-----END CERTIFICATE-----'
    }) -join [char]10
    $probeGuest={
        param($dir,$roots,$tries)
        try{[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)}catch{}
        $v=[Diagnostics.ProcessStartInfo]::new()
        $v.FileName="$dir\SecureTunnel.Profiles.exe";$v.Arguments='guest-exit';$v.RedirectStandardInput=$true;$v.UseShellExecute=$false
        $v.RedirectStandardOutput=$true;$v.RedirectStandardError=$true;$v.CreateNoWindow=$true
        for($i=0;$i -lt $tries;$i++){
            $c=[Diagnostics.Process]::Start($v)
            $bytes=[Text.Encoding]::UTF8.GetBytes($roots)
            $c.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
            $c.StandardInput.BaseStream.Close()
            try{
                if(!$c.WaitForExit(10000)){$c.Kill()}
                elseif($c.ExitCode -eq 0){return $c.StandardOutput.ReadToEnd()}
                else{
                    $code=$c.StandardError.ReadToEnd()
                    if($code -in 'certificate','roots'){return "ERROR-$code"}
                    if($i -eq $tries-1 -and $code -in 'route','adapter','transport','dns','timeout','http','body'){return "ERROR-$code"}
                }
            }finally{$c.Dispose()}
            Start-Sleep 1
        }
    }
    $visible=Invoke-Command -Session $session -ArgumentList $dir,$bundle,5 -ScriptBlock $probeGuest
    if($visible -match '^ERROR-([a-z]+)$'){$phase='guest-'+$Matches[1];throw 'Guest probe failure'}
    if(!$visible -or $visible -ne $ip){throw 'Guest exit unverified'}
    Test-Guard
    if($cancel.IsCompleted -or $gateway.HasExited){throw 'Stopped'}
    $phase='monitor'
    $n=0
    while(!$cancel.IsCompleted -and !$gateway.HasExited){
        if($n%6 -eq 0){
            Test-Guard
            $live=Invoke-Command -Session $session -ScriptBlock { !$global:stWorker.HasExited }
            if(!$live){throw 'Guest offline'}
        }
        if($n -gt 0 -and $n%18 -eq 0){
            $writer.WriteLine('CHECKING')
            $phase='guest-HTTPS'
            $visible=Invoke-Command -Session $session -ArgumentList $dir,$bundle,1 -ScriptBlock $probeGuest
            if($visible -match '^ERROR-([a-z]+)$'){$phase='guest-'+$Matches[1];throw 'Guest probe failure'}
            if(!$visible -or $visible -ne $ip){throw 'Guest check failed'}
            $phase='monitor'
        }
        if($cancel.IsCompleted){break}
        if($gateway.HasExited){throw 'Stopped'}
        $writer.WriteLine("VERIFIED $ip")
        $n++
        Start-Sleep -Seconds 1
    }
    if($gateway.HasExited){throw 'Gateway lost'}
} catch {
    try{if($writer){$writer.WriteLine("OFFLINE $phase")}}catch{}
    exit 1
} finally {
    if($gateway -and !$gateway.HasExited){
        $gateway.StandardInput.BaseStream.Close()
        if(!$gateway.WaitForExit(3000)){$gateway.Kill()}
    }
    if($session){
        try{Invoke-Command -Session $session -ScriptBlock {
            if($global:stWorker -and !$global:stWorker.HasExited){$global:stWorker.Kill();[void]$global:stWorker.WaitForExit(4000)}
            Get-NetRoute -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -ErrorAction SilentlyContinue|Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        } -ErrorAction SilentlyContinue|Out-Null}catch{}
        Remove-PSSession $session -ErrorAction SilentlyContinue
    }
    $pipe.Dispose()
}
