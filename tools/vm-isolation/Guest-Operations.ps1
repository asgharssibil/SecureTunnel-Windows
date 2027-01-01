# Runs in the private, bounded Connect-Guest runspace. $shared is held in
# memory by the supervisor. No remote output is forwarded to the desktop.
function Read-Uplinks {
    $paths=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop |
        Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0' } |
        ForEach-Object { "$($_.InterfaceIndex)|$($_.NextHop)|$($_.RouteMetric)|$($_.InterfaceMetric)" } | Sort-Object)
    if(!$paths.Count){throw 'No default network'}
    return ($paths -join ',')
}
function Test-Guard([switch]$Upgrade) {
    $shared.Error='network'
    if((Read-Uplinks) -ne $shared.Uplinks){throw 'Network changed'}
    $shared.Error='policy'
    $net=Join-Path $PSScriptRoot 'Manage-AgentNetwork.ps1'
    # Keep the host modules loaded across checks, but query every live
    # policy each time. Accept only the explicit final success marker.
    $verified=@(& $net -Action Verify -VMName $shared.Name -SwitchName AgentLAN -UpgradeRelay:$Upgrade -ConnectCheck)
    if($verified.Count -ne 1 -or $verified[0] -cne 'isolation-verified'){throw 'Network preflight'}
    $vm=Get-VM -Id $shared.Id
    if($vm.Name -ne $shared.Name -or $vm.Notes -ne 'SecureTunnel AgentVM v1' -or $vm.State -ne 'Running'){throw 'Unsupported VM'}
    $nic=@(Get-VMNetworkAdapter -VM $vm)
    if($nic.Count -ne 1 -or $nic[0].SwitchName -ne 'AgentLAN'){throw 'Unexpected adapter'}
    if((Get-VMSwitch AgentLAN).Notes -ne 'SecureTunnel isolated LAN v1'){throw 'Unmanaged switch'}
    if(@(Get-VMNetworkAdapter -All | Where-Object {$_.SwitchName -eq 'AgentLAN' -and !$_.IsManagementOs}).Count -ne 1){throw 'Not a dedicated switch'}
    $shared.Error='service'
    if((Get-Service SecureTunnelWindows).Status -ne 'Running'){throw 'Service offline'}
    $shared.Error='failed'
}
function Copy-GuestEngine {
    $shared.Error='directory'
    $dir=$shared.Dir
    $manifest=@{}
    foreach($name in 'sing-box.exe','wintun.dll','SecureTunnel.Profiles.exe'){
        $manifest[$name]=(Get-FileHash -LiteralPath (Join-Path $shared.Root $name) -Algorithm SHA256).Hash
    }
    $shared.Dirty=$true
    $missing=@(Invoke-Command -Session $session -ArgumentList $dir,$manifest,$shared.Owner -ScriptBlock {
        param($dir,$manifest,$owner)
        $ErrorActionPreference='Stop'
        $null=New-Item -ItemType Directory -Force -Path $dir
        if((Get-Item $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected directory'}
        if(Get-Process sing-box -ErrorAction SilentlyContinue){throw 'A guest engine is already running'}
        # An interrupted guest may resume after the host's cleanup window.
        # Record ownership before starting a copy or changing a route.
        $marker=Join-Path $dir 'pending.run'
        if(Test-Path -LiteralPath $marker){throw 'Guest cleanup pending'}
        [IO.File]::WriteAllText($marker,$owner)
        foreach($name in $manifest.Keys){
            $file=Join-Path $dir $name
            if(!(Test-Path -LiteralPath $file)){ $name;continue }
            if((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected file'}
            if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $manifest[$name]){$name}
        }
    })
    if(!$missing.Count){$shared.Note='cache';return}
    # Use only local, fixed basenames to construct the archive. A guest
    # cannot select host paths, even when it reports every file missing.
    $shared.Error='compress'
    Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
    $zip=$shared.Archive
    $z=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
    try{
        foreach($name in $manifest.Keys){
            if($name -in $missing){
                $null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,(Join-Path $shared.Root $name),$name,[IO.Compression.CompressionLevel]::Fastest)
            }
        }
    }finally{$z.Dispose()}
    $shared.Error='copy'
    $shared.Uploading=$true
    Copy-Item -LiteralPath $zip -Destination $shared.RemoteZip -ToSession $session -Force
    $shared.Error='hash'
    Invoke-Command -Session $session -ArgumentList $dir,$manifest,$shared.RemoteZip -ScriptBlock {
        param($dir,$manifest,$zip)
        $ErrorActionPreference='Stop'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z=[IO.Compression.ZipFile]::OpenRead($zip)
        try{
            foreach($name in $manifest.Keys){
                $dest=Join-Path $dir $name
                $entry=$z.GetEntry($name)
                if($entry){[IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$dest,$true)}
                if((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $manifest[$name]){throw 'Transfer error'}
            }
        }finally{$z.Dispose();Remove-Item -LiteralPath $zip -Force}
    }|Out-Null
    $shared.Uploading=$false
    $shared.Note='copied'
    Remove-Item -LiteralPath $zip -Force
}
function Start-GuestTunnel {
    $shared.Dirty=$true
    $shared.Error='setup'
    Invoke-Command -Session $session -ArgumentList $shared.Dir,$shared.Key,$shared.Owner -ScriptBlock {
        param($dir,$key,$owner)
        $ErrorActionPreference='Stop'
        if([IO.File]::ReadAllText((Join-Path $dir 'pending.run')) -cne $owner){throw 'Stale connection'}
        $nic=@(Get-NetIPAddress -IPAddress 10.77.0.2)
        if($nic.Count -ne 1 -or (Get-Process sing-box -ErrorAction SilentlyContinue)){throw 'Unexpected guest state'}
        $nic=$nic[0]
        Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ResetServerAddresses
        Set-DnsClient -InterfaceIndex $nic.InterfaceIndex -RegisterThisConnectionsAddress $false
        foreach($proto in 'UDP','TCP'){
            $title="SecureTunnel underlay DNS $proto"
            if(!(Get-NetFirewallRule -DisplayName $title -ErrorAction SilentlyContinue|Where-Object {$_.Direction -eq 'Outbound' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Block'})){
                New-NetFirewallRule -DisplayName $title -InterfaceAlias $nic.InterfaceAlias -Direction Outbound -Protocol $proto -RemotePort 53 -Action Block -Profile Any|Out-Null
            }
        }
        $stamp=Join-Path $dir ($owner+'.route')
        if(!(Get-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)){
            [IO.File]::WriteAllText($stamp,[string]$nic.InterfaceIndex)
            New-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -PolicyStore ActiveStore | Out-Null
        }
        $cfg=@{
            log=@{disabled=$true}
            inbounds=@(@{type='tun';tag='guest';interface_name='STGuest';address=@('172.29.254.1/30','fd8b:80c8:42d1::1/126');auto_route=$true;strict_route=$true;stack='mixed';route_exclude_address=@('10.77.0.1/32')})
            outbounds=@(@{type='shadowsocks';tag='relay';server='10.77.0.1';server_port=7890;method='aes-256-gcm';password=$key;udp_over_tcp=$true})
            # Clearing the Windows resolver does not evict sing-box answers.
            # A guest lookup must still require the protected relay if it
            # disappears before the monitor finishes retiring the guest TUN.
            dns=@{disable_cache=$true;servers=@(@{type='tcp';tag='protected';server='1.1.1.1';server_port=53;detour='relay'});final='protected'}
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
        # Record ownership before passing the configuration. Recovery via a
        # fresh session must never kill an unrelated process with a reused PID.
        $proc=$global:stWorker
        try{
            [IO.File]::WriteAllText((Join-Path $dir ($owner+'.pid')),("$($proc.Id) "+$proc.StartTime.ToUniversalTime().Ticks))
            $null=$proc.StandardError.ReadToEndAsync()
            $bytes=[Text.Encoding]::UTF8.GetBytes(($cfg|ConvertTo-Json -Compress -Depth 10))
            $proc.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
            $proc.StandardInput.BaseStream.Close()
        }catch{if(!$proc.HasExited){$proc.Kill()};throw}
    }|Out-Null
    $shared.Key=$null
}
function Wait-GuestAdapter {
    $shared.Error='session'
    $result=Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        if(!$global:stWorker){return 'engine'}
        while(!$global:stWorker.HasExited){
            $a=Get-NetAdapter -Name STGuest -ErrorAction SilentlyContinue
            if($a.Status -eq 'Up' -and (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -AddressState Preferred -ErrorAction SilentlyContinue)){return 'ready'}
            Start-Sleep -Milliseconds 250
        }
        return 'engine'
    }
    if($result -ceq 'engine'){$shared.Error='engine';throw 'Engine ended'}
    if($result -cne 'ready'){$shared.Error='adapter';throw 'No adapter'}
}
function Test-GuestExit([int]$Tries){
    $shared.Error='probe'
    $res=Invoke-Command -Session $session -ArgumentList $shared.Dir,$Tries,$shared.Owner -ScriptBlock {
        param($dir,$tries,$owner)
        $ErrorActionPreference='Stop'
        $v=[Diagnostics.ProcessStartInfo]::new()
        $v.FileName="$dir\SecureTunnel.Profiles.exe";$v.Arguments='guest-exit';$v.UseShellExecute=$false
        $v.RedirectStandardOutput=$true;$v.RedirectStandardError=$true;$v.CreateNoWindow=$true
        for($i=0;$i -lt $tries;$i++){
            if(!$global:stWorker -or $global:stWorker.HasExited){throw 'Guest offline'}
            $stamp=Join-Path $dir ($owner+'.probe')
            if([IO.File]::ReadAllText((Join-Path $dir 'pending.run')) -cne $owner){throw 'Stale connection'}
            # Process termination and redirected stream EOF are separate
            # events. Share the existing attempt deadline across both. A
            # late pipe completion must never bypass exit/response checks.
            $watch=[Diagnostics.Stopwatch]::StartNew()
            $c=[Diagnostics.Process]::Start($v)
            try{
                [IO.File]::WriteAllText($stamp,("$($c.Id) "+$c.StartTime.ToUniversalTime().Ticks))
                $output=$c.StandardOutput.ReadToEndAsync()
                $err=$c.StandardError.ReadToEndAsync()
                $left=9500-$watch.ElapsedMilliseconds
                if($left -le 0 -or !$c.WaitForExit([int]$left)){return 'timeout'}
                $left=9500-$watch.ElapsedMilliseconds
                $reads=[Threading.Tasks.Task[]]@($output,$err)
                if($left -le 0 -or ![Threading.Tasks.Task]::WaitAll($reads,[int]$left)){return 'timeout'}
                if($watch.ElapsedMilliseconds -ge 9500){return 'timeout'}
                $detail=$err.Result
                if($c.ExitCode -eq 0){return ($detail+' '+$output.Result)}
                if($detail -match 'certificate|roots' -or $i -eq $tries-1){return $detail}
            }finally{
                if(!$c.HasExited){$c.Kill();$null=$c.WaitForExit(1000)}
                if($c.HasExited -and (Test-Path -LiteralPath $stamp)){Remove-Item -LiteralPath $stamp -Force}
                $c.Dispose()
            }
            Start-Sleep -Milliseconds 400
        }
    }
    # This is untrusted guest data. The controller accepts a fixed protocol only.
    $shared.Probe=$res
}
# Only the fixed guest directory and a validated run id are used. A guest
# never supplies a host path or chooses the program that can be stopped.
function Clear-GuestRun($Connection,[bool]$Recover){
    Invoke-Command -Session $Connection -ArgumentList $shared.Dir,$shared.Owner,$Recover -ScriptBlock {
        param($dir,$owner,$recover)
        $ErrorActionPreference='Stop'
        $marker=Join-Path $dir 'pending.run'
        if(!(Test-Path -LiteralPath $marker)){return}
        if((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected directory'}
        $pending=[IO.File]::ReadAllText($marker)
        if($pending -cnotmatch '\A[a-f0-9]{32}\z'){throw 'Invalid ownership marker'}
        if(!$recover -and $pending -cne $owner){throw 'Different active session'}
        $owner=$pending
        $zip=Join-Path $dir ($owner+'.zip')
        $stamp=Join-Path $dir ($owner+'.route')
        foreach($kind in '.pid','.probe'){
            $path=Join-Path $dir ($owner+$kind)
            if(!(Test-Path -LiteralPath $path)){continue}
            $binary=if($kind -eq '.pid'){'sing-box.exe'}else{'SecureTunnel.Profiles.exe'}
            $parts=[IO.File]::ReadAllText($path).Split(' ')
            $proc=Get-Process -Id ([int]$parts[0]) -ErrorAction SilentlyContinue
            if($proc -and $proc.StartTime.ToUniversalTime().Ticks -eq [long]$parts[1] ){
                if($proc.Path -ne (Join-Path $dir $binary)){throw 'Unexpected guest process'}
                $proc.Kill()
                if(!$proc.WaitForExit(4000)){throw 'Engine retirement pending'}
            }
            Remove-Item -LiteralPath $path -Force
        }
        if(Test-Path -LiteralPath $stamp){
            $idx=[int][IO.File]::ReadAllText($stamp)
            $route=@{InterfaceIndex=$idx;DestinationPrefix='0.0.0.0/0';NextHop='10.77.0.1';PolicyStore='ActiveStore'}
            if(Get-NetRoute @route -ErrorAction SilentlyContinue){
                Remove-NetRoute @route -Confirm:$false -ErrorAction Stop
            }
            if(Get-NetRoute @route -ErrorAction SilentlyContinue){throw 'Route retirement pending'}
            Remove-Item -LiteralPath $stamp -Force
        }
        if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force}
        Remove-Item -LiteralPath $marker -Force
    }|Out-Null
}
function Remove-GuestChanges {
    if($shared.Dirty -or $shared.Uploading){
        # A pause can invalidate an otherwise Opened PowerShell Direct
        # session immediately. The host relay is already closed. Retry a
        # fresh session only while the supervisor's cleanup budget remains.
        $connection=$session
        for($try=0;$try -lt 36;$try++){
            try{
                if((Get-VM -Id $shared.Id).State -ne 'Running'){throw 'Guest unavailable'}
                if(!$connection -or $connection.State -ne 'Opened' -or $connection.Availability -ne 'Available'){
                    $connection=New-PSSession -VMId $shared.Id -Credential $shared.Cred
                }
                Clear-GuestRun $connection $false
                $shared.Dirty=$false
                $shared.Uploading=$false
                break
            }catch{
                if($connection -and $connection -ne $session){Remove-PSSession $connection -ErrorAction SilentlyContinue}
                $connection=$null
                Start-Sleep -Milliseconds 450
            }
        }
        if($shared.Dirty -or $shared.Uploading){throw 'Guest cleanup unavailable'}
        if($connection -and $connection -ne $session){Remove-PSSession $connection -ErrorAction SilentlyContinue}
    }
    if($session){Remove-PSSession $session -ErrorAction SilentlyContinue}
}
