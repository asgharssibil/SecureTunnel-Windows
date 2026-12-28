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
    private async Task ConnectGuest(ProfileItem p){
        if(guestCancel!=null||busy||profilesBusy||serviceBusy||!(serviceState=="Disconnected"||(globalGuard&&serviceState=="Guarded")))return;
        string name=VmName.Text.Trim();
        if(!Regex.IsMatch(name,@"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$")){GuestState.Text="Check the VM name.";return;}
        var lifetime=new CancellationTokenSource();
        guestCancel=lifetime;
        var token=lifetime.Token;
        GuestState.Text="Starting "+name+" · checking Hyper-V and VPN…";
        UpdateControls();
        Process? worker=null;bool verified=false;
        try{
            string channel="STVM"+Guid.NewGuid().ToString("N");
            using var pipe=new NamedPipeServerStream(channel,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
            var psi=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe")){
                UseShellExecute=true,Verb="runas",WorkingDirectory=AppContext.BaseDirectory,WindowStyle=ProcessWindowStyle.Hidden};
            foreach(var a in new[]{"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",Path.Combine(AppContext.BaseDirectory,"tools","vm-isolation","Connect-Guest.ps1"),"-VMName",name,"-ProfileId",p.Id,"-Channel",channel})psi.ArgumentList.Add(a);
            if(new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)){
                psi.Verb="";psi.UseShellExecute=false;psi.CreateNoWindow=true;
            }
            worker=Process.Start(psi)??throw new IOException();

            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            await pipe.WaitForConnectionAsync(timeout.Token);
            using var input=new StreamReader(pipe,Encoding.UTF8);
            while(true){
                timeout.CancelAfter(TimeSpan.FromSeconds(verified?40:170));
                var line=await input.ReadLineAsync(timeout.Token);
                if(line==null)throw new IOException();
                if(line.StartsWith("VERIFIED ")&&IPAddress.TryParse(line[9..],out var ip)){
                    verified=true;GuestState.Text=$"{name} · Hyper-V ACL + DNS checked · last verified exit {ip}";
                }else if(line=="CHECKING"){
                    GuestState.Text=name+" · verifying tunnel HTTPS and DNS…";
                }else if(Regex.IsMatch(line,@"^OFFLINE [a-zA-Z0-9-]{1,40}$")){
                    GuestState.Text="VM offline · check "+line[8..];break;
                }else throw new IOException();
            }

        }catch(OperationCanceledException){GuestState.Text=token.IsCancellationRequested?"VM stop requested · awaiting cleanup":"VM connection timed out";}
        catch{GuestState.Text="VM unavailable · check setup, account and service.";}
        finally{
            if(token.IsCancellationRequested)GuestState.Text="VM stopping · checking cleanup";
            try{
                if(worker!=null)await worker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(35));
                if(token.IsCancellationRequested)GuestState.Text="VM session ended · Connect to verify again";
            }catch{GuestState.Text="VM shutdown not confirmed · check Hyper-V before reconnecting";}
            worker?.Dispose();
            lifetime.Dispose();guestCancel=null;UpdateControls();
        }
    }
}
