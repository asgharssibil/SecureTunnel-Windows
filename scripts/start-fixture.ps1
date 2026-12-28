if($env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable CI only'}
    # Windows PowerShell may prepend a UTF-8 BOM when it opens redirected stdin.
    [Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
    for($i=0;$i -lt 40;$i++){
        $ip=Get-NetIPAddress -IPAddress 10.77.0.1 -InterfaceAlias 'vEthernet (AgentLAN)' -ErrorAction SilentlyContinue
        if($ip.AddressState -eq 'Preferred'){break}
        Start-Sleep -Milliseconds 500
    }
    if($ip.AddressState -ne 'Preferred'){throw 'Internal test IP not ready'}
    $key=[guid]::NewGuid().ToString('N')
    $engine=Join-Path $root 'sing-box.exe'
    $fixture=(Resolve-Path .\dot-setup\fixture.exe).Path
    $uuid=[guid]::NewGuid().ToString()
    $pair=& $engine generate reality-keypair
    if($LASTEXITCODE){throw 'Test keys unavailable'}
    $priv=($pair -match 'PrivateKey:') -replace '^.*PrivateKey:\s*',''
    $pub=($pair -match 'PublicKey:') -replace '^.*PublicKey:\s*',''
    $priv=("$priv").Trim();$pub=("$pub").Trim()
    if($priv.Length -ne 43 -or $pub.Length -ne 43){throw 'Test peer keys unavailable'}
    $peerConfig=@{
        log=@{disabled=$true}
        inbounds=@(
          @{type='shadowsocks';tag='ss-in';listen='10.77.0.1';listen_port=18991;method='aes-256-gcm';password=$key},
          @{type='vless';tag='vl';listen='10.77.0.1';listen_port=18992;users=@(@{uuid=$uuid});tls=@{enabled=$true;server_name='cloudflare-dns.com';reality=@{enabled=$true;handshake=@{server='1.1.1.1';server_port=443};private_key=$priv;short_id=@('aabbccdd')}}}
        )
        outbounds=@(@{type='direct';tag='direct'})
        route=@{rules=@(
            @{ip_cidr=@('198.18.11.7/32','2001:db8:7::1/128');port=18081;action='route';outbound='direct';override_address='127.0.0.1'},
            @{ip_cidr=@('1.1.1.1/32');port=53;action='route';outbound='direct';override_address='127.0.0.1';override_port=18053},
            @{ip_cidr=@('1.1.1.1/32');port=443;network='tcp';action='route';outbound='direct';override_address='127.0.0.1';override_port=18443},
            @{ip_cidr=@('198.18.11.7/32');port=19302;network='udp';action='route';outbound='direct';override_address='127.0.0.1';override_port=13478},
            @{action='reject'}
        )}
    }
    function Start-Tool($file,$arguments,$dir){
        $p=[Diagnostics.ProcessStartInfo]::new()
        $p.FileName=$file;$p.Arguments=$arguments;$p.WorkingDirectory=$dir
        $p.UseShellExecute=$false;$p.RedirectStandardInput=$true;$p.RedirectStandardOutput=$true;$p.RedirectStandardError=$true
        return [Diagnostics.Process]::Start($p)
    }
    $peer=Start-Tool $engine 'run -c stdin' $root
    $bytes=[Text.Encoding]::UTF8.GetBytes(($peerConfig|ConvertTo-Json -Compress -Depth 12))
    $peer.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
    $peer.StandardInput.BaseStream.Close()

    function Test-Fixture {
        if(!$peer.HasExited){return}
        $err=$peer.StandardError.ReadToEnd()+$peer.StandardOutput.ReadToEnd()
        $err=$err.Replace($priv,'***').Replace($pub,'***').Replace($key,'***').Replace($uuid,'***')
        Write-Output ("Fixture status "+$peer.ExitCode+" "+$err.Substring(0,[Math]::Min(600,$err.Length)))
        throw 'Test engine offline'
    }
    Start-Sleep 2
    Test-Fixture
