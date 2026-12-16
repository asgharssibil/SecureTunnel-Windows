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
    private bool labConsent;
    private bool labAvailable;
    private bool CanOperate=>canConnect||(labConsent&&labAvailable);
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
            await RefreshAsync(); await ProfilesAsync("list"); statusTimer.Start();
        };
        Closed += (_,_)=>statusTimer.Stop();
    }
    private void UpdateControls(){
        if(ConnectButton==null||DisconnectButton==null||ConnectionProfile==null)return;
        ConnectButton.IsEnabled=CanOperate&&!busy&&!serviceBusy&&!profilesBusy&&ConnectionProfile.SelectedItem is ProfileItem;
        DisconnectButton.IsEnabled=CanOperate&&!busy&&!serviceBusy&&(serviceState=="Connected"||serviceState=="Guarded"||serviceState=="Error");
        ConnectButton.Content=serviceState=="Connected"?"Switch":"Connect";
    }
    private void ConnectionProfileChanged(object sender,System.Windows.Controls.SelectionChangedEventArgs e)=>UpdateControls();
    private async void RefreshClick(object sender,RoutedEventArgs e)=>await RefreshAsync();
    private async void ConnectClick(object sender,RoutedEventArgs e){
        if(!CanOperate||busy||serviceBusy||ConnectionProfile.SelectedItem is not ProfileItem p)return;
        // Never initiate a connection until the selected profile has been
        // accepted by the authenticated service. Development status still
        // keeps Connect disabled until the production backend is qualified.
        if(profilesBusy)return;
        profilesBusy=true;UpdateControls();
        try{
            var provision=await ProfilesClient.RunAsync("provision",id:p.Id);
            if(provision.Error!=null){CommandState.Text="Selected profile was not accepted by the service.";return;}
            if(!CanOperate||serviceBusy){CommandState.Text="Service is no longer ready.";return;}
            await SendAsync(serviceState=="Connected"?"switch":"connect",p.Id);
        }catch{CommandState.Text="Profile provisioning unavailable.";}
        finally{profilesBusy=false;UpdateControls();}
    }
    private async void DisconnectClick(object sender,RoutedEventArgs e){
        if(!CanOperate||busy||serviceBusy||profilesBusy)return;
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
            canConnect=reply.CanConnect;
            labAvailable=reply.LabMode;
            serviceBusy=reply.Busy;
            serviceState=reply.State;
            // The development/scoped host may report a route connection but
            // it must never be shown as a protected user VPN.
            ConnectionState.Text=reply.CanConnect?reply.State:reply.State=="Disconnected"?"Disconnected — service available":"Development state: "+reply.State;
            ProtectionState.Text=reply.LabMode?"LAB ONLY — global protection unverified":"Protection: "+reply.Protection;
            EngineState.Text=$"Engine: {(reply.Engine==""?"none":reply.Engine)} · Generation: {reply.Generation}";
            CommandState.Text=reply.ErrorCode!=null?(operation=="status"?"Service diagnostic: ":"Service rejected the operation: ")+reply.ErrorCode:reply.Busy?"Operation in progress…":reply.CanConnect?"Service ready.":labConsent&&reply.LabMode?"Isolated lab controls enabled — not a protected user VPN.":"Connection requires a qualified service.";
        }catch{
            canConnect=false;labAvailable=false;serviceBusy=false;serviceState="Unknown";EngineState.Text="Engine: unknown";
            ConnectionState.Text="Service status unknown";ProtectionState.Text="Protection: unknown";CommandState.Text="Service unavailable.";
        }finally{busy=false;UpdateControls();}
    }
    private async Task ProfilesAsync(string operation,string? input=null,string? id=null)
    {
        if(profilesBusy)return;
        profilesBusy=true;ProfilesStatus.Text="Working…";
        try{
            var reply=await ProfilesClient.RunAsync(operation,input,id);
            if(reply.Error!=null){ProfilesStatus.Text="Operation rejected. Existing profiles were not intentionally replaced.";return;}
            var selected=(ConnectionProfile.SelectedItem as ProfileItem)?.Id;
            var items=reply.Profiles??Array.Empty<ProfileItem>();
            ProfilesList.ItemsSource=items;
            ConnectionProfile.ItemsSource=items;
            ConnectionProfile.SelectedItem=items.FirstOrDefault(p=>p.Id==selected)??items.FirstOrDefault();
            UpdateControls();
            ProfilesStatus.Text=operation is "import" or "fetch"?$"Added {reply.Added}; unsupported entries skipped: {reply.Skipped}.":$"Saved profiles: {ProfilesList.Items.Count}.";
        }catch{ProfilesStatus.Text="Profile operation failed or helper unavailable.";}
        finally{profilesBusy=false;UpdateControls();}
    }
    private async void ProfilesRefreshClick(object sender,RoutedEventArgs e)=>await ProfilesAsync("list");
    private async void ClipboardClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        try{if(Clipboard.ContainsText())await ProfilesAsync("import",Clipboard.GetText());else ProfilesStatus.Text="Clipboard has no text.";}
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
            await ProfilesAsync("import",result.ToString());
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
        if(accepted&&!string.IsNullOrWhiteSpace(raw))await ProfilesAsync("import",raw);
    }
    private async void FetchClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        if(MessageBox.Show("VPN protection is not active. Fetch this subscription over your current network?","Subscription fetch",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
        var url=SubscriptionUrl.Password;SubscriptionUrl.Clear();
        await ProfilesAsync("fetch",url);
    }
    private void VmBrowseClick(object sender,RoutedEventArgs e){
        var d=new Microsoft.Win32.OpenFileDialog{Title="Select a Windows ISO",Filter="ISO images (*.iso)|*.iso",CheckFileExists=true};
        if(d.ShowDialog(this)==true)VmIso.Text=d.FileName;
    }
    private void VmCreateClick(object sender,RoutedEventArgs e){
        var name=VmName.Text.Trim();
        var iso=VmIso.Text.Trim();
        if(!System.Text.RegularExpressions.Regex.IsMatch(name,@"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$")){VmStatus.Text="Use 1-63 letters, digits, space, dot, underscore or hyphen for the name.";return;}
        if(iso.Length==0||iso.Contains('"')||!iso.EndsWith(".iso",StringComparison.OrdinalIgnoreCase)||!File.Exists(iso)){VmStatus.Text="Choose an existing .iso file.";return;}
        var script=Path.Combine(AppContext.BaseDirectory,"tools","vm-isolation","New-AgentVM.ps1");
        if(!File.Exists(script)){VmStatus.Text="New-AgentVM.ps1 is missing from the application folder.";return;}
        var role=VmRole.SelectedIndex==1?"Lab":"Agent";
        if(MessageBox.Show(this,$"Windows will ask for administrator permission, then a PowerShell window creates VM '{name}' ({role}) with a Hyper-V switch change. Nothing is downloaded and Windows inside the VM is not installed for you. Continue?","Create virtual machine",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
        try{
            var psi=new System.Diagnostics.ProcessStartInfo{
                FileName=Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe"),
                Arguments=$"-NoProfile -ExecutionPolicy Bypass -File \"{script}\" -Action Create -Name \"{name}\" -Role {role} -IsoPath \"{iso}\" -Pause",
                UseShellExecute=true,Verb="runas"};
            System.Diagnostics.Process.Start(psi);
            VmStatus.Text="Started in an administrator PowerShell window. Follow its messages; this app does not see the result.";
        }catch(System.ComponentModel.Win32Exception){VmStatus.Text="Administrator permission was declined; nothing was changed.";}
    }
    private async void DeleteClick(object sender,RoutedEventArgs e){
        if(profilesBusy||busy||serviceBusy||ProfilesList.SelectedItem is not ProfileItem p)return;
        if(labAvailable&&serviceState!="Disconnected"&&serviceState!="Guarded"){ProfilesStatus.Text="Disconnect the laboratory session before deleting a profile.";return;}
        if(MessageBox.Show("Delete selected saved profile?","Delete profile",MessageBoxButton.YesNo,MessageBoxImage.Question)==MessageBoxResult.Yes)await ProfilesAsync("delete",id:p.Id);
    }
}
