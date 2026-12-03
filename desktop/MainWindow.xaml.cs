using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Windows;
namespace SecureTunnel.Desktop;
public partial class MainWindow : Window
{
    private bool busy;
    public MainWindow(){InitializeComponent();Loaded += async (_,_)=> await RefreshAsync();}
    private async void RefreshClick(object sender,RoutedEventArgs e)=>await RefreshAsync();
    private async Task RefreshAsync()
    {
        if(busy)return;
        busy=true;
        try{
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await using var pipe=new NamedPipeClientStream(".", "SecureTunnel.Windows.Control.v1", PipeDirection.InOut, PipeOptions.Asynchronous, System.Security.Principal.TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(timeout.Token);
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
}
