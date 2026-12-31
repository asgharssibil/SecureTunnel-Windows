using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;

namespace SecureTunnel.Desktop;
public partial class MainWindow
{
    private CancellationTokenSource? guestCancel;
    private bool loadingScope;
    private void InvalidateConnectivity(){
        hostEpoch=null;checkSequence++;HostExit.Text="";
        if(guestCancel!=null){
            guestCancel.Cancel();
            GuestState.Text="VM connection interrupted · waiting for shutdown";
        }
    }
    private void PowerChanged(object sender,PowerModeChangedEventArgs e){
        if(e.Mode is PowerModes.Suspend or PowerModes.Resume)Dispatcher.InvokeAsync(InvalidateConnectivity);
    }
    private void AvailabilityChanged(object? sender,System.Net.NetworkInformation.NetworkAvailabilityEventArgs e){
        if(!e.IsAvailable)Dispatcher.InvokeAsync(InvalidateConnectivity);
    }
    private const string Scopes=@"Software\SecureTunnelWindows\Scopes";
    private void SelectScope(){
        if(Scope==null||guestCancel!=null)return;
        loadingScope=true;
        try{
            Scope.SelectedIndex=0;
            if(ConnectionProfile.SelectedItem is ProfileItem p && Registry.CurrentUser.OpenSubKey(Scopes)?.GetValue(p.Id) is string s && s=="Windows")Scope.SelectedIndex=1;
        }catch{Scope.SelectedIndex=0;}finally{loadingScope=false;}
    }
    private void ScopeChanged(object sender,SelectionChangedEventArgs e){
        if(loadingScope||ConnectionProfile==null||ConnectionProfile.SelectedItem is not ProfileItem p)return;
        try{using var key=Registry.CurrentUser.CreateSubKey(Scopes);key.SetValue(p.Id,Scope.SelectedIndex==1?"Windows":"Guest");}
        catch{GuestState.Text="Scope could not be saved.";}
        UpdateControls();
    }
    // The address is transient. Neither GuestState nor the copyable report
    // contains endpoint, VM, user, profile or exit identifiers.
    private IPAddress? liveGuestExit;
    private void RevealGuestExitClick(object sender,RoutedEventArgs e){
        if(liveGuestExit!=null && guestCancel is {IsCancellationRequested:false})
            MessageBox.Show(this,liveGuestExit.ToString(),"Last verified VM exit IP");
    }
    private void SetGuestExit(IPAddress? ip){
        liveGuestExit=ip;
        RevealGuestExit.IsEnabled=ip!=null;
    }
    private static readonly Dictionary<string,string> GuestStages=new(){
        ["pipe"]="Administrator helper",
        ["preflight"]="Hyper-V isolation",
        ["direct"]="PowerShell Direct",
        ["transfer"]="Engine transfer and SHA-256",
        ["gateway"]="Gateway and VPN HTTPS",
        ["policy"]="Host policy recheck",
        ["tunnel"]="Guest TUN startup",
        ["adapter"]="STGuest adapter and IPv4",
        ["guest-probe"]="VM route, HTTPS and DNS",
        ["final"]="Final isolation check",
        ["monitor"]="Session health",
        ["cleanup"]="Cleanup"
    };
    private static readonly HashSet<string> GuestErrors=new(
        ("failed timeout cancelled network policy vm service credentials session recovery directory compress copy hash setup engine "+
         "pipe vault profile bootstrap resolve config random listener binary busy wfp interface lease health certificate "+
         "transport http body exit probe adapter route roots mismatch https-skip https-certificate https-transport "+
         "https-http https-body https-timeout dns-failed dns-timeout dns-skip").Split(' '));
    private async Task ConnectGuest(ProfileItem p){
        if(guestCancel!=null||busy||profilesBusy||serviceBusy||!(serviceState=="Disconnected"||(globalGuard&&serviceState=="Guarded")))return;
        string name=VmName.Text.Trim();
        if(!Regex.IsMatch(name,@"\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}\z")){GuestState.Text="Check the VM name.";return;}
        using var lifetime=new CancellationTokenSource();
        guestCancel=lifetime;
        var token=lifetime.Token;
        var clock=Stopwatch.StartNew();
        var report=new Queue<string>();
        // Record only trusted labels and validated enum values. Never append
        // raw pipe frames, exception messages or helper output.
        void Note(string label){
            if(report.Count>=96)report.Dequeue();
            report.Enqueue($"{clock.Elapsed.TotalSeconds:F1}s  {label}");
            GuestReport.Text=string.Join(Environment.NewLine,report);
            GuestReport.ScrollToEnd();
        }
        var stage="pipe";
        GuestState.Text="Starting administrator helper…";
        Note("Starting helper");
        SetGuestExit(null);
        UpdateControls();
        Process? worker=null;
        bool verified=false;
        try{
            string channel="STVM"+Guid.NewGuid().ToString("N");
            using var pipe=new NamedPipeServerStream(channel,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
            var psi=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe")){
                UseShellExecute=true,Verb="runas",WorkingDirectory=AppContext.BaseDirectory,WindowStyle=ProcessWindowStyle.Hidden};
            foreach(var a in new[]{"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",Path.Combine(AppContext.BaseDirectory,"tools","vm-isolation","Connect-Guest.ps1"),"-VMName",name,"-ProfileId",p.Id,"-Channel",channel})psi.ArgumentList.Add(a);
            if(new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)){
                psi.Verb="";psi.UseShellExecute=false;psi.CreateNoWindow=true;
            }
            worker=await Task.Run(()=>Process.Start(psi))??throw new IOException();
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            await pipe.WaitForConnectionAsync(timeout.Token);
            // A stage's budget includes its full call, not the gap between
            // messages. Repeated notes cannot reset either startup deadline.
            var startup=clock.Elapsed+TimeSpan.FromSeconds(425);
            var deadline=clock.Elapsed+TimeSpan.FromSeconds(10);
            using var input=new StreamReader(pipe,Encoding.UTF8);
            while(true){
                var limit=!verified&&startup<deadline?startup:deadline;
                var left=limit-clock.Elapsed;
                if(left<=TimeSpan.Zero)throw new OperationCanceledException();
                timeout.CancelAfter(left);
                var line=await input.ReadLineAsync(timeout.Token);
                if(line==null||line.Length>100)throw new IOException();
                if(clock.Elapsed>=limit)throw new OperationCanceledException();
                token.ThrowIfCancellationRequested();
                var parts=line.Split(' ');
                if(parts is ["STAGE",var next,var seconds] && GuestStages.TryGetValue(next,out var title)
                    && int.TryParse(seconds,out var budget) && budget is >=1 and <=120){
                    if(!verified&&next==stage)throw new IOException();
                    stage=next;
                    deadline=clock.Elapsed+TimeSpan.FromSeconds(budget+5);
                    if(next!="monitor"){
                        SetGuestExit(null);
                        GuestState.Text=$"VM · {title} · up to {budget}s";
                        Note($"{title} ({budget}s)");
                    }
                }else if(line=="FILES cache"||line=="FILES copied"){
                    Note(line=="FILES cache"?"SHA-256 match · reused":"Transferred · SHA-256 match");
                }else if(Regex.IsMatch(line,@"\ARESULT (ok|adapter|route|roots) (ok|skip|timeout|certificate|transport|http|body) (ok|skip|failed|timeout)\z")){
                    var detail=$"Route {parts[1]} · HTTPS {parts[2]} · DNS {parts[3]}";
                    GuestState.Text="VM · "+detail;Note(detail);
                }else if(parts is ["VERIFIED",var value] && IPAddress.TryParse(value,out var ip)){
                    if(!verified)Note("Verified exit · isolation checked");
                    verified=true;
                    stage="monitor";
                    deadline=clock.Elapsed+TimeSpan.FromSeconds(40);
                    SetGuestExit(ip);
                    GuestState.Text="VM · verified exit · Hyper-V, route, HTTPS and DNS checked";
                }else if(parts is ["OFFLINE",var failed,var reason] && GuestStages.TryGetValue(failed,out var label) && GuestErrors.Contains(reason)){
                    GuestState.Text=$"VM offline · {label} · {reason}";
                    Note($"{label} · {reason}");
                    break;
                }else throw new IOException();
            }
        }catch(OperationCanceledException){
            if(token.IsCancellationRequested)Note("Stop requested");
            else{
                GuestState.Text=$"VM connection timed out · {GuestStages[stage]}";
                Note(GuestStages[stage]+" · timeout");
            }
        }catch{
            GuestState.Text=$"VM unavailable · {GuestStages[stage]} · helper communication";
            Note(GuestStages[stage]+" · helper communication");
        }finally{
            SetGuestExit(null);
            if(token.IsCancellationRequested)GuestState.Text="VM stopping · checking cleanup";
            try{
                if(worker!=null){
                    await worker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(35));
                    if(worker.ExitCode is not (0 or 1))throw new IOException();
                    Note("Helper cleanup completed");
                }
                if(token.IsCancellationRequested)GuestState.Text="VM session ended · Connect to verify again";
            }catch{
                Note("Cleanup unconfirmed");
                GuestState.Text="VM shutdown not confirmed · check Hyper-V before reconnecting";
            }
            worker?.Dispose();
            guestCancel=null;
            UpdateControls();
        }
    }
}
