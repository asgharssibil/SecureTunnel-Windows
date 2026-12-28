using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
namespace SecureTunnel.Desktop;
public partial class MainWindow : Window
{
    private bool busy;
    private bool profilesBusy;
    private bool canConnect;
    private bool routePreview,globalGuard;
    private string? pendingInfo;
    private bool labConsent;
    private bool labAvailable;
    private bool CanOperate=>routePreview||canConnect||(labConsent&&labAvailable);
    private bool serviceBusy;
    private string serviceState="Unknown";
    private readonly System.Windows.Threading.DispatcherTimer statusTimer=new(){Interval=TimeSpan.FromSeconds(2)};
    public MainWindow(){
        InitializeComponent();
        statusTimer.Tick+=async (_,_)=>await RefreshAsync();
        Loaded += async (_,_)=> {
            if(Environment.GetCommandLineArgs().Contains("--isolated-lab",StringComparer.Ordinal)){
                labConsent=MessageBox.Show("Only use this mode in a disposable isolated VM with independent recovery. System-wide VPN protection is NOT verified. Enable experimental controls?","Isolated laboratory mode",MessageBoxButton.YesNo,MessageBoxImage.Warning)==MessageBoxResult.Yes;
            }
            VmCheckAsync();
            if(Environment.GetCommandLineArgs().Contains("--resume-vm")){
                for(int i=0;i<30&&await Task.Run(HyperVState)!="running";i++)await Task.Delay(2000);
                if(!IsLoaded)return;
                VmCheckAsync();
                VmStatus.Text=HyperVState()=="running"?"Hyper-V resumed. Confirm the Windows 11 ISO and create the VM.":"Hyper-V is still starting. Check virtualization and refresh.";
            }
            await RefreshAsync(); await ProfilesAsync("list"); statusTimer.Start();
            if(Environment.GetCommandLineArgs() is [_, "--resume-workspace", var pending] && ValidPendingName(pending)){
                Sections.SelectedIndex=3; VmName.Text=pending;
                for(int i=0;i<30&&await Task.Run(HyperVState)!="running";i++)await Task.Delay(2000);
                if(IsLoaded&&HyperVState()=="running")VmResumeClick(this,new RoutedEventArgs());
            }
        };
        Microsoft.Win32.SystemEvents.PowerModeChanged+=PowerChanged;
        System.Net.NetworkInformation.NetworkChange.NetworkAvailabilityChanged+=AvailabilityChanged;
        Closed += (_,_)=>{
            Microsoft.Win32.SystemEvents.PowerModeChanged-=PowerChanged;
            System.Net.NetworkInformation.NetworkChange.NetworkAvailabilityChanged-=AvailabilityChanged;
            statusTimer.Stop();guestCancel?.Cancel();
        };
        if(Environment.GetCommandLineArgs().Contains("--resume-vm"))Sections.SelectedIndex=3;
    }
    private void UpdateControls(){
        if(ConnectButton==null||DisconnectButton==null||ConnectionProfile==null)return;
        if(Scope==null||VmName==null)return;
        bool idle=serviceState is "Disconnected" or "Guarded" or "Error";
        HostLock.IsEnabled=routePreview&&!busy&&!serviceBusy&&!profilesBusy&&idle;
        HostLock.IsChecked=routePreview?globalGuard:null;
        Scope.IsEnabled=guestCancel==null&&!serviceBusy&&idle;
        VmName.IsEnabled=guestCancel==null;
        ConnectionProfile.IsEnabled=guestCancel==null;
        if(guestCancel!=null){
            ConnectButton.IsEnabled=false;DisconnectButton.IsEnabled=true;return;
        }
        ConnectButton.IsEnabled=CanOperate&&!busy&&!serviceBusy&&!profilesBusy&&ConnectionProfile.SelectedItem is ProfileItem;
        DisconnectButton.IsEnabled=CanOperate&&!busy&&!serviceBusy&&(serviceState=="Connected"||serviceState=="Guarded"||serviceState=="Error");
        ConnectButton.Content=serviceState=="Connected"?"Switch":"Connect";
    }
    private void ConnectionProfileChanged(object sender,System.Windows.Controls.SelectionChangedEventArgs e){SelectScope();UpdateControls();}
    private async void RefreshClick(object sender,RoutedEventArgs e)=>await RefreshAsync();
    private async void ConnectClick(object sender,RoutedEventArgs e){
        if(!CanOperate||busy||serviceBusy||ConnectionProfile.SelectedItem is not ProfileItem p)return;
        // Never initiate a connection until the selected profile has been
        // accepted by the authenticated service.
        if(profilesBusy)return;
        if(Scope.SelectedIndex==0){
            if(serviceState=="Disconnected"||(globalGuard&&serviceState=="Guarded"))await ConnectGuest(p);
            else GuestState.Text="VM offline · disconnect the Windows tunnel first.";
            return;
        }
        if(Scope.SelectedIndex!=1||guestCancel!=null)return;
        if(routePreview){
            string extra=globalGuard?"Protected mode uses the bundled transport.":p.Protocol=="WireGuard"?"Requires the signed WireGuard client available in setup.":p.Protocol=="AmneziaWG"?"Uses the bundled AmneziaWG worker.":"Proxy DNS uses 1.1.1.1 via the tunnel.";
            if(MessageBox.Show(this,$"Start {p.Protocol} with this profile? Windows routes may change. IP verification uses 1.1.1.1. WireGuard and AmneziaWG require both default routes and tunnel addresses. {(globalGuard?"The host stays locked after Disconnect. Turn off Windows Kill Switch to restore direct access.":"No system-wide kill switch.")} {extra}","Native VPN preview",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
            if(busy||serviceBusy||!routePreview)return;
        }
        pendingInfo=null;
        CommandState.Text="Validating profile and network…";
        profilesBusy=true;UpdateControls();
        try{
            var provision=await ProfilesClient.RunAsync("provision",id:p.Id);
            if(provision.Error!=null){CommandState.Text=pendingInfo=provision.Error=="DUAL_STACK_REQUIRED"?"Entire Windows requires IPv4 and IPv6 tunnel addresses and AllowedIPs 0.0.0.0/0 and ::/0.":routePreview?"Profile rejected. Check endpoint, tunnel address, allowed routes and installed engine.":"Selected profile was not accepted by the service.";return;}
            if(!CanOperate||serviceBusy){CommandState.Text="Service is no longer ready.";return;}
            await SendAsync(serviceState=="Connected"?"switch":"connect",p.Id);
        }catch{CommandState.Text="Profile provisioning unavailable.";}
        finally{profilesBusy=false;UpdateControls();}
    }
    private async void ToggleHostLock(object sender,RoutedEventArgs e){
        HostLock.IsChecked=globalGuard;
        if(!routePreview||busy||serviceBusy||profilesBusy)return;
        bool enable=!globalGuard;
        string message=enable?
            "Block the entire Windows host until an Entire Windows tunnel is available? This persists across Disconnect and restart. It can interrupt LAN, remote access and VM sessions. Use a local console.":
            "Stop any VM relay and restore ordinary Windows internet access? The Hyper-V VM rules remain in place.";
        if(MessageBox.Show(this,message,"Windows Kill Switch",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        if(busy||serviceBusy||!routePreview||globalGuard==enable)return;
        pendingInfo=null;
        if(guestCancel!=null){
            guestCancel.Cancel();
            for(int i=0;i<200&&guestCancel!=null;i++)await Task.Delay(200);
            if(guestCancel!=null||busy||serviceBusy||!routePreview||globalGuard==enable){
                GuestState.Text="Wait for VM shutdown before retrying the switch.";return;
            }
        }
        await SendAsync(enable?"host-lock":"host-unlock",null);
    }
    private async void DisconnectClick(object sender,RoutedEventArgs e){
        if(guestCancel!=null){guestCancel.Cancel();return;}
        if(!CanOperate||busy||serviceBusy||profilesBusy)return;
        pendingInfo=null;

        await SendAsync("disconnect",null);
    }
    // Do not let a timer status request occupy the command slot between
    // provisioning and Connect. Await an already active refresh before
    // starting provisioning; refresh is suppressed while it is active.
    private Task RefreshAsync()=>profilesBusy?Task.CompletedTask:SendAsync("status",null);
    private async Task SendAsync(string operation,string? profileId){
        if(busy)return;
        busy=true;UpdateControls();
        try{
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var reply=await ControlClient.RequestAsync(operation,profileId,timeout.Token);
            canConnect=reply.CanConnect;routePreview=reply.RoutePreview;globalGuard=reply.GlobalGuard;
            labAvailable=reply.LabMode;
            serviceBusy=reply.Busy;
            serviceState=reply.State;
            if(reply.State=="Connected"&&!reply.Busy)CheckHostExit(reply.Engine,reply.Generation);
            else {hostEpoch=null;HostExit.Text="";}
            // The development/scoped host may report a route connection but
            // it must never be shown as a protected user VPN.
            ConnectionState.Text=reply.CanConnect?reply.State:reply.State=="Disconnected"?"Disconnected — service available":"Development state: "+reply.State;
            ProtectionState.Text=reply.LabMode?"LAB ONLY — global protection unverified":"Protection: "+reply.Protection;
            EngineState.Text=$"Engine: {(reply.Engine==""?"none":reply.Engine)} · Generation: {reply.Generation}";
            if(routePreview){
                ConnectionState.Text="Windows · "+(reply.State switch{
                    "Connected"=>"Tunnel route ready",
                    "Guarded"=>"Tunnel stopped",
                    _=>reply.State
                });
                ProtectionState.Text=reply.Busy?"Host · applying policy…":globalGuard?(reply.State=="Guarded"?"Host · Windows Kill Switch ON · direct internet blocked":reply.State=="Connected"?"Host · Windows Kill Switch ON · tunnel permitted":"Host · lock requested · filter status unverified"):"Host · Windows Kill Switch OFF";
                CommandState.Text=reply.Busy?"Operation in progress...":reply.ErrorCode!=null?"Service diagnostic: "+reply.ErrorCode:pendingInfo??"WireGuard requires the bundled signed client.";
                return;
            }
            CommandState.Text=reply.ErrorCode!=null?(operation=="status"?"Service diagnostic: ":"Service rejected the operation: ")+reply.ErrorCode:reply.Busy?"Operation in progress…":reply.CanConnect?"Service ready.":labConsent&&reply.LabMode?"Isolated lab controls enabled — not a protected user VPN.":"To test connections, select Native VPN preview during setup.";
        }catch{
            canConnect=false;labAvailable=false;routePreview=false;serviceBusy=false;serviceState="Unknown";hostEpoch=null;HostExit.Text="";EngineState.Text="Engine: unknown";
            ConnectionState.Text="Service status unknown";ProtectionState.Text="Protection: unknown";CommandState.Text="Service unavailable.";
        }finally{busy=false;UpdateControls();}
    }
    private async Task ProfilesAsync(string operation,string? input=null,string? id=null)
    {
        if(profilesBusy||guestCancel!=null)return;
        profilesBusy=true;ProfilesStatus.Text="Working…";
        try{
            var reply=await ProfilesClient.RunAsync(operation,input,id);
            if(reply.Error!=null){ProfilesStatus.Text=reply.Error switch{
                "INVALID_JSON"=>"Invalid JSON. Check syntax, duplicate keys and the outbounds array.",
                "NO_OUTBOUNDS"=>"No compatible servers. Check VLESS TLS/Reality, Shadowsocks, port, address and transport. Insecure TLS and detours are rejected.",
                "SUBSCRIPTION_FAILED"=>"Subscription failed. Check HTTPS, access token, redirects and supported server formats.",
                "IMPORT_TOO_LARGE"=>"Profile exceeds 8 MB.",
                "IMPORT_REJECTED"=>"Unsupported link or invalid WireGuard / AmneziaWG configuration.",
                _=>"Profile operation failed. Check access to the encrypted vault."
            };return;}
            var selected=(ConnectionProfile.SelectedItem as ProfileItem)?.Id;
            var items=reply.Profiles??Array.Empty<ProfileItem>();
            ProfilesList.ItemsSource=items;
            ConnectionProfile.ItemsSource=items;
            ConnectionProfile.SelectedItem=reply.Added>0&&reply.Added<=items.Length?items[^reply.Added]:items.FirstOrDefault(p=>p.Id==selected)??items.FirstOrDefault();
            UpdateControls();
            ProfilesStatus.Text=operation is "import" or "fetch"?$"Added {reply.Added}; unsupported entries skipped: {reply.Skipped}.":$"Saved profiles: {ProfilesList.Items.Count}.";
        }catch{ProfilesStatus.Text="Profile operation failed or helper unavailable.";}
        finally{profilesBusy=false;UpdateControls();}
    }
    private async void ProfilesRefreshClick(object sender,RoutedEventArgs e)=>await ProfilesAsync("list");
    private async void ClipboardClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        try{if(Clipboard.ContainsText())await ImportText(Clipboard.GetText());else ProfilesStatus.Text="Clipboard has no text.";}
        catch{ProfilesStatus.Text="Clipboard unavailable.";}
    }
    private async void FileClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        var dialog=new Microsoft.Win32.OpenFileDialog{Filter="Profile files|*.conf;*.json;*.txt;*.sub;*.vpn|All files|*.*",CheckFileExists=true};
        if(dialog.ShowDialog()!=true)return;
        try{
            await using var stream=File.OpenRead(dialog.FileName);
            if(stream.Length>8_000_000){ProfilesStatus.Text="File too large.";return;}
            using var reader=new StreamReader(stream,new UTF8Encoding(false,true),true);
            var buffer=new char[4096];var result=new StringBuilder();int n;
            while((n=await reader.ReadAsync(buffer.AsMemory()))>0){
                if(result.Length+n>8_000_000)throw new InvalidDataException();
                result.Append(buffer,0,n);
            }
            await ImportText(result.ToString());
        }catch{ProfilesStatus.Text="File cannot be imported.";}
    }
    private async void ManualImportClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        var dialog=new Window{Title="Import profile",Owner=this,Width=580,Height=380,MinWidth=380,MinHeight=240,WindowStartupLocation=WindowStartupLocation.CenterOwner};
        var panel=new System.Windows.Controls.DockPanel{Margin=new Thickness(16)};
        var note=new System.Windows.Controls.TextBlock{Text="Paste a share link or supported configuration. Contents may include credentials.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,12)};
        System.Windows.Controls.DockPanel.SetDock(note,System.Windows.Controls.Dock.Top);panel.Children.Add(note);
        var submit=new System.Windows.Controls.Button{Content="Import",Padding=new Thickness(12,6,12,6),Margin=new Thickness(0,12,0,0),IsDefault=false};
        System.Windows.Controls.DockPanel.SetDock(submit,System.Windows.Controls.Dock.Bottom);panel.Children.Add(submit);
        var entry=new System.Windows.Controls.TextBox{AcceptsReturn=true,AcceptsTab=true,TextWrapping=TextWrapping.Wrap,VerticalScrollBarVisibility=System.Windows.Controls.ScrollBarVisibility.Auto,MaxLength=8_000_000};
        panel.Children.Add(entry);dialog.Content=panel;
        submit.Click+=(_,_)=>dialog.DialogResult=true;
        var accepted=dialog.ShowDialog()==true;
        var raw=accepted?entry.Text:"";entry.Clear();
        if(accepted&&!string.IsNullOrWhiteSpace(raw))await ImportText(raw);
    }
    private async Task ImportText(string raw){
        {if(raw.Trim().StartsWith("https://",StringComparison.OrdinalIgnoreCase)){SubscriptionUrl.Password=raw.Trim();FetchClick(this,new RoutedEventArgs());}else await ProfilesAsync("import",raw);}
    }
    private async void FetchClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        if(MessageBox.Show("System-wide VPN protection is unverified. Fetch this subscription over your current network?","Subscription fetch",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
        var url=SubscriptionUrl.Password;SubscriptionUrl.Clear();
        await ProfilesAsync("fetch",url);
    }
    // "running", "stopped" (installed, not running: restart or firmware virtualization needed),
    // "missing" (Hyper-V not installed) or "unknown". Unelevated: only reads the registry and
    // queries the service state.
    private bool creatingVm;
    private static string HyperVState(){
        try{
            using var key=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\vmms");
            if(key==null)return "missing";
            return ServiceIdentity.QueryRunning("vmms") switch{true=>"running",false=>"stopped",_=>"unknown"};
        }catch{return "unknown";}
    }
    private async void VmCheckAsync(){
        var state=await Task.Run(HyperVState);
        VmHyperV.Text=state switch{
            "running"=>"Hyper-V: ready.",
            "stopped"=>"Hyper-V: installed but not running. Restart Windows once. If it still does not start, turn on virtualization (Intel VT-x or AMD-V) in the PC firmware settings.",
            "missing"=>"Hyper-V: not installed. It needs Windows Pro, Enterprise or Education. Enable Hyper-V in Windows Features and restart Windows.",
            _=>"Hyper-V: status unknown (the script will check again)."};
        VmCreate.IsEnabled=!creatingVm&&(state=="running"||state=="unknown");
        VmDetectIso();
    }
    private void VmRefreshClick(object sender,RoutedEventArgs e)=>VmCheckAsync();
    private void VmDetectIso(){
        if(VmIso.Text.Length>0)return;
        try{
            var downloads=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Downloads");
            if(!Directory.Exists(downloads))return;
            var found=Directory.EnumerateFiles(downloads,"*.iso")
                .Where(f=>System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(f),@"^Win(dows)?[ _-]?(10|11)",System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                .Take(2).ToList();
            if(found.Count==1){VmIso.Text=found[0];VmStatus.Text="Found a Windows ISO in your Downloads folder. Check that it is the one you want.";}
        }catch{}
    }
    private void VmGetIsoClick(object sender,RoutedEventArgs e){
        const string page="https://www.microsoft.com/en-us/software-download/windows11";
        try{System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo{FileName=page,UseShellExecute=true});}
        catch{VmStatus.Text="Could not open the browser. Open "+page+" yourself.";}
    }
    private void VmBrowseClick(object sender,RoutedEventArgs e){
        var d=new Microsoft.Win32.OpenFileDialog{Title="Select a Windows ISO",Filter="ISO images (*.iso)|*.iso",CheckFileExists=true};
        if(d.ShowDialog(this)==true)VmIso.Text=d.FileName;
    }
    private static bool ValidPendingName(string name)=>
        System.Text.RegularExpressions.Regex.IsMatch(name,@"\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}\z")&&!name.EndsWith('.');
    private static void ResumeAfterReboot(string name,bool pending){
        if(!ValidPendingName(name))return;
        try{
            const string entry="SecureTunnelWorkspaceResume";
            using var k=Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\RunOnce");
            var desktop=Path.Combine(AppContext.BaseDirectory,"SecureTunnel.Desktop.exe");
            var value=$"\"{desktop}\" --resume-workspace \"{name}\"";
            if(pending&&File.Exists(desktop))k.SetValue(entry,value);
            else if(k.GetValue(entry) is string saved&&saved==value)k.DeleteValue(entry,false);
        }catch(UnauthorizedAccessException){}catch(IOException){}catch(System.Security.SecurityException){}
    }
    private async void VmResumeClick(object sender,RoutedEventArgs e){
        if(creatingVm||guestCancel!=null)return;
        var name=VmName.Text.Trim();
        if(!System.Text.RegularExpressions.Regex.IsMatch(name,@"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$"))return;
        creatingVm=true;VmCreate.IsEnabled=false;
        try{
            var psi=new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe")){UseShellExecute=true,Verb="runas"};
            foreach(var a in new[]{"-NoProfile","-ExecutionPolicy","Bypass","-File",Path.Combine(AppContext.BaseDirectory,"tools","vm-isolation","New-AgentVM.ps1"),"-Action","Resume","-Role","Agent","-Name",name,"-Pause"})psi.ArgumentList.Add(a);
            using var worker=System.Diagnostics.Process.Start(psi)??throw new IOException();
            ResumeAfterReboot(name,true);
            VmStatus.Text="Verifying the existing VM and waiting for Windows setup…";
            await worker.WaitForExitAsync();
            if(worker.ExitCode!=3)ResumeAfterReboot(name,false);
            VmStatus.Text=worker.ExitCode==0?"Guest setup confirmed.":"Setup incomplete. Check the VM console and pending setup files.";
        }catch{VmStatus.Text="Cannot resume setup. Check administrator permission.";}
        finally{creatingVm=false;VmCheckAsync();}
    }
    private async void VmCreateClick(object sender,RoutedEventArgs e){
        if(creatingVm)return;
        var name=VmName.Text.Trim();
        var iso=VmIso.Text.Trim();
        if(!System.Text.RegularExpressions.Regex.IsMatch(name,@"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$")){VmStatus.Text="Use 1-63 letters, digits, space, dot, underscore or hyphen for the name.";return;}
        if(iso.Length==0||iso.Contains('"')||!iso.EndsWith(".iso",StringComparison.OrdinalIgnoreCase)||!File.Exists(iso)){VmStatus.Text="Choose an existing .iso file.";return;}
        if(!Path.IsPathFullyQualified(iso)||iso.StartsWith(@"\\")||name.EndsWith('.')||
            System.Text.RegularExpressions.Regex.IsMatch(name,@"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)",System.Text.RegularExpressions.RegexOptions.IgnoreCase)){
            VmStatus.Text="Choose a local ISO and a valid Windows folder name.";return;
        }
        var script=Path.Combine(AppContext.BaseDirectory,"tools","vm-isolation","New-AgentVM.ps1");
        if(!File.Exists(script)){VmStatus.Text="New-AgentVM.ps1 is missing from the application folder.";return;}
        var role=VmRole.SelectedIndex==1?"Lab":"Agent";
        var auto=VmAuto.IsChecked==true;
        var prompt=auto
            ?$"Windows will ask for administrator permission, then a PowerShell window creates VM '{name}' ({role}), changes Hyper-V network settings on this PC and installs Windows inside the VM by itself (20 to 40 minutes; keep the window open). Windows in the VM is not activated. Continue?"
            :$"Windows will ask for administrator permission, then a PowerShell window creates VM '{name}' ({role}) with a Hyper-V switch change. Windows inside the VM is not installed for you. Continue?";
        if(MessageBox.Show(this,prompt,"Create virtual machine",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
        creatingVm=true;VmCreate.IsEnabled=false;
        try{
            var psi=new System.Diagnostics.ProcessStartInfo{
                FileName=Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe"),
                Arguments=$"-NoProfile -ExecutionPolicy Bypass -File \"{script}\" -Action Create -Name \"{name}\" -Role {role} -IsoPath \"{iso}\"{(auto?" -Unattended":"")} -Force -Pause",
                UseShellExecute=true,Verb="runas"};
            using var runner=System.Diagnostics.Process.Start(psi)??throw new IOException();
            if(auto&&role=="Agent")ResumeAfterReboot(name,true);
            VmStatus.Text="Creating the VM. Follow the administrator window and close it when prompted.";
            await runner.WaitForExitAsync();
            if(auto&&role=="Agent"&&runner.ExitCode!=3)ResumeAfterReboot(name,false);
            VmStatus.Text=runner.ExitCode switch{
                0=>auto?"Guest setup confirmed. Keep the generated password.":"VM created. Continue Windows setup in Hyper-V Manager.",
                2=>"VM creation cancelled.",
                3=>"Setup timed out. Use Resume with the same VM name and Windows account. Protect the answer ISO.",
                _=>"Creation failed or was interrupted. Inspect Hyper-V Manager for partial resources."
            };
        }catch(System.ComponentModel.Win32Exception ex) when(ex.NativeErrorCode==1223){
            VmStatus.Text="Administrator permission declined.";
        }catch{VmStatus.Text="Cannot start or monitor PowerShell. Verify the VM state in Hyper-V Manager.";}
        finally{creatingVm=false;VmCheckAsync();}
    }
    private async void DeleteClick(object sender,RoutedEventArgs e){
        if(profilesBusy||busy||serviceBusy||ProfilesList.SelectedItem is not ProfileItem p)return;
        if((routePreview||labAvailable)&&serviceState!="Disconnected"&&serviceState!="Guarded"){ProfilesStatus.Text="Disconnect the session before deleting a profile.";return;}
        if(MessageBox.Show("Delete selected saved profile?","Delete profile",MessageBoxButton.YesNo,MessageBoxImage.Question)==MessageBoxResult.Yes)await ProfilesAsync("delete",id:p.Id);
    }
}
