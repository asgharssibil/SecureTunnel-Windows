# No network, VM or installed application is used. Reuse the real exit reader
# with a child that emits a known, fixed HTTPS-success / DNS-failure result.
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable jobs only'}
$dir=Join-Path $env:RUNNER_TEMP ('rc53-probe-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $dir|Out-Null
$root=Join-Path $PSScriptRoot '../tools/vm-isolation'
$legacy=$env:RC53_BASELINE -eq '1'
if(!$legacy){$root=Join-Path $env:RUNNER_TEMP 'candidate-operations'}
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
    if(args.Length!=1)return 7;
    if(args[0]=="hold"){
      System.Threading.Thread.Sleep(int.Parse(Environment.GetEnvironmentVariable("ST_TEST_HOLD")));
      return 0;
    }
    if(args[0]!="guest-exit")return 7;
    string detail=Environment.GetEnvironmentVariable("ST_TEST_DETAIL");
    Console.Error.Write(detail);
    bool success=detail=="ok ok ok";
    if(success)Console.Out.Write("192.0.2.1");
    if(Environment.GetEnvironmentVariable("ST_TEST_HOLD")!="0"){
      var info=new System.Diagnostics.ProcessStartInfo(System.Reflection.Assembly.GetExecutingAssembly().Location,"hold");
      info.UseShellExecute=false;
      using(var child=System.Diagnostics.Process.Start(info)){}
    }
    return success ? 0 : 2;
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
    # Check each single probe independently of the startup retry policy.
    $monitor=$true
    $ip='192.0.2.1'
    $cases=@(
        @('ok ok failed', 0, 'dns-failed'),
        @('ok ok failed', 950, 'dns-failed'),
        @('ok ok timeout', 950, 'dns-timeout'),
        @('ok ok ok', 950, 'ok'),
        @('bad-data', 0, 'probe'),
        @('ok ok ok', 11500, 'timeout')
    )
    foreach($case in $cases){
        $env:ST_TEST_DETAIL=$case[0]
        $env:ST_TEST_HOLD=[string]$case[1]
        $expect=$case[2]
        if($legacy -and $case[1] -gt 0){$expect='timeout'}
        $writer.GetStringBuilder().Clear()|Out-Null
        $time=[Diagnostics.Stopwatch]::StartNew()
        $failed=$false
        try{Confirm-Exit}catch{$failed=$true}
        $ms=$time.ElapsedMilliseconds
        $status=if(!$failed){'ok'}else{$shared.Error}
        $ok=($status -ceq $expect)
        $log=$writer.ToString()
        if($expect -in 'ok','dns-failed','dns-timeout'){
            $ok=$ok -and ($log -match ('(?m)^RESULT '+[regex]::Escape($case[0])+'\r?$'))
        }else{$ok=$ok -and $log -notmatch 'RESULT '}
        Write-Host ("OBSERVED stock="+$legacy+" holdMs="+$case[1]+" precise="+$ok+" stage="+$status+" duration="+$ms+"ms")
        if(!$ok -or $ms -gt 10700 -or $log -match '192\.0|bad-data'){throw 'Unexpected result or unsafe logging'}
    }
    Write-Output 'PASS delayed streams, DNS failure, success, redaction and bounded timeout'
}finally{
    Remove-Item Env:ST_TEST_DETAIL,Env:ST_TEST_HOLD -ErrorAction SilentlyContinue
    if($space){$space.Dispose()}
    # Only the last synthetic child can still hold the private binary.
    for($n=0;$n -lt 14 -and (Test-Path $dir);$n++){
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        if(Test-Path $dir){Start-Sleep 1}
    }
    if(Test-Path $dir){throw 'Test resource cleanup failed'}
}
