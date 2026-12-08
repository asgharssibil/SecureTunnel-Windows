using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Windows;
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
        if(!CanOperate||serviceBusy||ConnectionProfile.SelectedItem is not ProfileItem p)return;
        // Never initiate a connection until the selected profile has been
        // accepted by the authenticated service. Development status still
        // keeps Connect disabled until the production backend is qualified.
        if(profilesBusy)return;
        profilesBusy=true;UpdateControls();
        try{
            var provision=await ProfilesClient.RunAsync("provision",id:p.Id);
            if(provision.Error!=null){CommandState.Text="Selected profile was not accepted by the service.";return;}
            await SendAsync(serviceState=="Connected"?"switch":"connect",p.Id);
        }catch{CommandState.Text="Profile provisioning unavailable.";}
        finally{profilesBusy=false;UpdateControls();}
    }
    private async void DisconnectClick(object sender,RoutedEventArgs e){
        if(!CanOperate||serviceBusy)return;
        await SendAsync("disconnect",null);
    }
    private Task RefreshAsync()=>SendAsync("status",null);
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
            CommandState.Text=reply.ErrorCode!=null?"Service rejected the operation: "+reply.ErrorCode:reply.Busy?"Operation in progress…":reply.CanConnect?"Service ready.":labConsent&&reply.LabMode?"Isolated lab controls enabled — not a protected user VPN.":"Connection requires a qualified service.";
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
    private async void FetchClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        if(MessageBox.Show("VPN protection is not active. Fetch this subscription over your current network?","Subscription fetch",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
        var url=SubscriptionUrl.Password;SubscriptionUrl.Clear();
        await ProfilesAsync("fetch",url);
    }
    private async void DeleteClick(object sender,RoutedEventArgs e){
        if(profilesBusy||ProfilesList.SelectedItem is not ProfileItem p)return;
        if(MessageBox.Show("Delete selected saved profile?","Delete profile",MessageBoxButton.YesNo,MessageBoxImage.Question)==MessageBoxResult.Yes)await ProfilesAsync("delete",id:p.Id);
    }
}
