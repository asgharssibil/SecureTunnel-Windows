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
    public MainWindow(){InitializeComponent();Loaded += async (_,_)=> { await RefreshAsync(); await ProfilesAsync("list"); };}
    private async void RefreshClick(object sender,RoutedEventArgs e)=>await RefreshAsync();
    private async Task RefreshAsync()
    {
        if(busy)return;
        busy=true;
        try{
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await using var pipe=new NamedPipeClientStream(".", "SecureTunnel.Windows.Control.v1", PipeDirection.InOut, PipeOptions.Asynchronous, System.Security.Principal.TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(timeout.Token);
            if(!ServiceIdentity.IsExpectedServer(pipe))throw new InvalidDataException();
            var bytes=Encoding.UTF8.GetBytes("{\"version\":1,\"operation\":\"status\"}\n");
            await pipe.WriteAsync(bytes,timeout.Token);
            using var memory=new MemoryStream();
            var buffer=new byte[512];
            while(memory.Length<4096){
                int count=await pipe.ReadAsync(buffer,timeout.Token);
                if(count==0)break;
                memory.Write(buffer,0,count);
                if(Array.IndexOf(buffer,(byte)'\n',0,count)>=0)break;
            }
            if(memory.Length>=4096)throw new InvalidDataException();
            using var doc=JsonDocument.Parse(memory.ToArray());
            var root=doc.RootElement;
            if(root.GetProperty("version").GetInt32()!=1 || root.GetProperty("canConnect").GetBoolean() || root.GetProperty("state").GetString()!="Disconnected" || root.GetProperty("protection").GetString()!="Not implemented")
                throw new InvalidDataException();
            ConnectionState.Text="Disconnected — service available";
            ProtectionState.Text="Protection: not implemented";
        }
        catch(Exception){ConnectionState.Text="Service status unknown";ProtectionState.Text="Protection: unknown";}
        finally{busy=false;}
    }
    private async Task ProfilesAsync(string operation,string? input=null,string? id=null)
    {
        if(profilesBusy)return;
        profilesBusy=true;ProfilesStatus.Text="Working…";
        try{
            var reply=await ProfilesClient.RunAsync(operation,input,id);
            if(reply.Error!=null){ProfilesStatus.Text="Operation rejected. Existing profiles were not intentionally replaced.";return;}
            ProfilesList.ItemsSource=reply.Profiles??Array.Empty<ProfileItem>();
            ProfilesStatus.Text=operation is "import" or "fetch"?$"Added {reply.Added}; unsupported entries skipped: {reply.Skipped}.":$"Saved profiles: {ProfilesList.Items.Count}.";
        }catch{ProfilesStatus.Text="Profile operation failed or helper unavailable.";}
        finally{profilesBusy=false;}
    }
    private async void ProfilesRefreshClick(object sender,RoutedEventArgs e)=>await ProfilesAsync("list");
    private async void ClipboardClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        try{if(Clipboard.ContainsText())await ProfilesAsync("import",Clipboard.GetText());else ProfilesStatus.Text="Clipboard has no text.";}
        catch{ProfilesStatus.Text="Clipboard unavailable.";}
    }
    private async void FileClick(object sender,RoutedEventArgs e){
        if(profilesBusy)return;
        var dialog=new Microsoft.Win32.OpenFileDialog{Filter="Profile files|*.conf;*.json;*.txt;*.sub|All files|*.*",CheckFileExists=true};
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
