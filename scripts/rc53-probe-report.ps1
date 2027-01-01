# No network, VM or installed application is used. Reuse the real exit reader
# with a child that emits a known, fixed HTTPS-success / DNS-failure result.
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable jobs only'}
$dir=Join-Path $env:RUNNER_TEMP ('rc53-probe-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $dir|Out-Null
$root=Join-Path $PSScriptRoot '../tools/vm-isolation'
$source=Get-Content -LiteralPath (Join-Path $root 'Connect-Guest.ps1') -Raw
$a=$source.IndexOf('$gatewayErrors=@{')
$z=$source.IndexOf('    $pipe.Connect(8000)')
if($a -lt 0 -or $z -lt $a){throw 'No supervisor source'}
. ([scriptblock]::Create($source.Substring($a,$source.LastIndexOf('try {',$z)-$a)))
$owner=[guid]::NewGuid().ToString('N')
$shared=[hashtable]::Synchronized(@{Dir=$dir;Owner=$owner;Operations=(Join-Path $root 'Guest-Operations.ps1')})
$writer=[IO.StringWriter]::new()
$clock=[Diagnostics.Stopwatch]::StartNew()
$cancel=[Threading.Tasks.TaskCompletionSource[bool]]::new().Task
$gateway=$null;$monitor=$false;$retiring=$false
try{
    [IO.File]::WriteAllText("$dir\pending.run",$owner)
    Add-Type -TypeDefinition @'
using System;
public class DummyProbe {
  public static int Main(string[] args) {
    if(args.Length!=1 || args[0]!="guest-exit")return 7;
    Console.Error.Write("ok ok failed");
    return 2;
  }
}
'@ -OutputAssembly "$dir\SecureTunnel.Profiles.exe" -OutputType ConsoleApplication
    New-WorkSpace
    Start-Stage direct 20
    Invoke-Bounded {
        . $shared.Operations
        $global:stWorker=Get-Process -Id $PID
        function Invoke-Command($Session,$ArgumentList,$ScriptBlock){
            & $ScriptBlock @ArgumentList
        }
    }
    $bad=0
    foreach($i in 1..4){
        $writer.GetStringBuilder().Clear()|Out-Null
        $time=[Diagnostics.Stopwatch]::StartNew()
        $failed=$false
        try{Confirm-Exit}catch{$failed=$true}
        $status=$shared.Error
        $ok=$failed -and $status -ceq 'dns-failed' -and $writer.ToString() -match '(?m)^RESULT ok ok failed\r?$'
        if(!$ok){$bad++}
        Write-Host ("OBSERVED fixed response trial="+$i+" precise="+$ok+" stage="+$status+" duration="+$time.ElapsedMilliseconds+"ms")
    }
    if($bad){throw 'Incorrect DNS-failure diagnosis'}
    Write-Output 'PASS DNS failure reported and rejected'
}finally{
    if($space){$space.Dispose()}
    Remove-Item -LiteralPath $dir -Recurse -Force
}
