using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Windows;
using System.Windows.Controls;

namespace SecureTunnel.Desktop;
public partial class MainWindow
{
    private ulong? hostEpoch;
    private DateTime nextCheck;
    private async void CheckHostExit(string engine,ulong generation){
        if(hostEpoch==generation && DateTime.UtcNow<nextCheck)return;
        hostEpoch=generation;nextCheck=DateTime.UtcNow.AddSeconds(35);
        HostExit.Text="Checking the Windows tunnel…";
        try{
            var info=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"SecureTunnel.Profiles.exe")){
                UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true
            };
            info.ArgumentList.Add("host-exit");info.ArgumentList.Add(engine);
            using var p=Process.Start(info)??throw new IOException();
            await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(12));
            if(p.ExitCode!=0||!IPAddress.TryParse(await p.StandardOutput.ReadToEndAsync(),out var ip))throw new IOException();
            if(hostEpoch==generation)HostExit.Text="Windows tunnel HTTPS exit · "+ip;
        }catch{if(hostEpoch==generation)HostExit.Text="Windows exit unverified · check VPN and allowed routes";}
    }
    private async void DownloadEvaluation(object sender,RoutedEventArgs e){
        if(sender is not Button button||creatingVm)return;
        if(MessageBox.Show(this,"Download the English Windows 11 Enterprise LTSC evaluation ISO from Microsoft? Requires several GB and a compatible evaluation license.","Windows evaluation",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
        button.IsEnabled=false;
        var folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Downloads");
        var target=Path.Combine(folder,"Win11-Evaluation-"+Guid.NewGuid().ToString("N")+".iso");
        var partial=target+".part";
        try{
            Directory.CreateDirectory(folder);
            using var handler=new HttpClientHandler{AllowAutoRedirect=false};
            using var http=new HttpClient(handler){Timeout=TimeSpan.FromHours(2)};
            var uri=new Uri("https://go.microsoft.com/fwlink/?clcid=0x409&country=us&culture=en-us&linkid=2289029");
            for(int i=0;i<6;i++){
                if(uri.Scheme!="https"||!uri.Host.EndsWith(".microsoft.com",StringComparison.OrdinalIgnoreCase)||!uri.IsDefaultPort)throw new IOException();
                using var reply=await http.GetAsync(uri,HttpCompletionOption.ResponseHeadersRead);
                if((int)reply.StatusCode is >=300 and <400){uri=new Uri(uri,reply.Headers.Location??throw new IOException());continue;}
                reply.EnsureSuccessStatusCode();
                await using(var stream=new FileStream(partial,FileMode.CreateNew,FileAccess.Write,FileShare.None,131072,true)){
                    using var input=await reply.Content.ReadAsStreamAsync();
                    var buf=new byte[262144];long size=0;int n;
                    while((n=await input.ReadAsync(buf.AsMemory()).AsTask().WaitAsync(TimeSpan.FromMinutes(2)))>0){
                        size+=n;if(size>(12L<<30))throw new IOException();
                        await stream.WriteAsync(buf.AsMemory(0,n));
                        VmStatus.Text=$"Downloaded {size>>20} MiB";
                    }
                    if(size<(2L<<30)||reply.Content.Headers.ContentLength is long length&&length!=size)throw new IOException();
                }
                File.Move(partial,target);VmIso.Text=target;VmStatus.Text="ISO downloaded. Setup checks the Microsoft publisher.";return;
            }
            throw new IOException();
        }catch{VmStatus.Text="Download failed. Choose an existing Windows ISO.";}
        finally{button.IsEnabled=true;try{File.Delete(partial);}catch{}}
    }
}
