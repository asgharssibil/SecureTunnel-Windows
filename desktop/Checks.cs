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
    private long checkSequence;
    private async void CheckHostExit(string engine,ulong generation){
        if(hostEpoch==generation && DateTime.UtcNow<nextCheck)return;
        long check=++checkSequence;string failure="probe";
        hostEpoch=generation;nextCheck=DateTime.UtcNow.AddSeconds(22);
        HostExit.Text="Checking the Windows tunnel…";
        try{
            var info=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"SecureTunnel.Profiles.exe")){
                UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true
            };
            info.ArgumentList.Add("host-exit");info.ArgumentList.Add(engine);
            using var p=Process.Start(info)??throw new IOException();
            try{await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(12));}
            finally{if(!p.HasExited)p.Kill();}
            var code=await p.StandardError.ReadToEndAsync();
            if(code is "adapter" or "roots" or "route" or "certificate" or "timeout" or "transport" or "http" or "body" or "dns")failure=code;
            if(p.ExitCode!=0||!IPAddress.TryParse(await p.StandardOutput.ReadToEndAsync(),out var ip))throw new IOException();
            if(check==checkSequence&&hostEpoch==generation)HostExit.Text="Windows tunnel DNS checked · HTTPS exit · "+ip;
        }catch{if(check==checkSequence&&hostEpoch==generation){
            nextCheck=DateTime.UtcNow.AddSeconds(3);
            HostExit.Text=$"Windows exit unverified · {failure} · retrying";
        }}
    }
    private async void DownloadEvaluation(object sender,RoutedEventArgs e){
        if(sender is not Button button||creatingVm)return;
        if(MessageBox.Show(this,"Download the English Windows 11 Enterprise LTSC evaluation ISO from Microsoft? Requires several GB and a compatible evaluation license.","Windows evaluation",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
        button.IsEnabled=false;
        var folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Downloads");
        var target=Path.Combine(folder,"Win11-Evaluation-"+Guid.NewGuid().ToString("N")+".iso");
        try{
            Directory.CreateDirectory(folder);
            await EvaluationMedia.Download(target,new Progress<long>(size=>VmStatus.Text=$"Downloaded {size>>20} MiB"));
            VmIso.Text=target;VmStatus.Text="Windows 11 ISO verified by SHA-256. Setup will also verify the publisher.";
        }catch{VmStatus.Text="Microsoft download or SHA-256 check failed. Check free space and connection or select your Windows 11 ISO.";}
        finally{button.IsEnabled=true;}
    }
}
