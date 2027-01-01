using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using SecureTunnel.Desktop;
class Program {
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr FindWindow(string cls,string title);
 [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr handle,uint command);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr handle,out uint pid);
 [DllImport("user32.dll")] static extern bool PostMessage(IntPtr handle,uint msg,IntPtr wp,IntPtr lp);
 [STAThread] static int Main(string[] args){
  if(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted"||args.Length!=4){Console.WriteLine("FAIL test process environment");return 2;}
  if(args[3]=="Media"){
   EvaluationMedia.Download(args[0]).GetAwaiter().GetResult();
   Console.WriteLine("PASS installed Windows 11 downloader and ISO SHA256");return 0;
  }
  bool toggle=args[3] is "LockOn" or "LockOff";
  bool locked=args[3]=="Locked";
  bool host=args[3]=="Windows"||locked||toggle;
  if(host&&Environment.GetEnvironmentVariable("ST_DISPOSABLE_GUEST")!="1"){Console.WriteLine("FAIL disposable guest check");return 2;}

  Console.WriteLine("WPF startup "+args[3]);
  var app=new Application();
  var w=new MainWindow();
  T Find<T>(string name)=>(T)w.FindName(name);
  void Click(Button b){if(!b.IsEnabled)throw new Exception("button disabled");b.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));}
  async Task Until(Func<bool> ok,int seconds=40){
   for(var n=0;n<seconds*5;n++){if(ok())return;await Task.Delay(200);}
   throw new TimeoutException();
  }
  w.Loaded+=async (_,_)=>{
   var stage="startup";
   try{
    await Until(()=>Find<TextBlock>("ProfilesStatus").Text.StartsWith("Saved profiles"));
    if(args[3]=="Feature"){
     stage="verify resume";
     await Until(()=>Find<TabControl>("Sections").SelectedIndex==3
        && Find<TextBlock>("VmStatus").Text.StartsWith("Hyper-V resumed.")
        && Find<TextBlock>("VmHyperV").Text=="Hyper-V: ready."
        && Find<Button>("VmCreate").IsEnabled && Find<CheckBox>("VmAuto").IsChecked==true);
     Console.WriteLine("PASS WPF resume selects VM, detects Hyper-V and enables automatic installation");
     app.Shutdown(0);return;
    }
    if(toggle){
     stage="switch";
     var check=Find<CheckBox>("HostLock");
     bool target=args[3]=="LockOn";
     await Until(()=>check.IsEnabled&&check.IsChecked==!target);
     var window=new WindowInteropHelper(w).Handle;
     _=Task.Run(async ()=>{
      for(int n=0;n<100;n++){
       await Task.Delay(100);
       var dialog=FindWindow("#32770","Windows Kill Switch");
       if(dialog==IntPtr.Zero||GetWindow(dialog,4)!=window)continue;
       GetWindowThreadProcessId(dialog,out var pid);
       if(pid==Environment.ProcessId){PostMessage(dialog,0x111,(IntPtr)6,IntPtr.Zero);return;}
      }
     });
     check.RaiseEvent(new RoutedEventArgs(CheckBox.ClickEvent));
     await Until(()=>check.IsEnabled&&check.IsChecked==target&&Find<TextBlock>("ProtectionState").Text.Contains(target?"direct internet blocked":"OFF"));
     Console.WriteLine("PASS WPF Windows Kill Switch "+args[3]);
     app.Shutdown(0);return;
    }
    stage="import";
    Find<TabControl>("Sections").SelectedIndex=1;
    var server=Console.In.ReadToEnd().Trim();
    var profiles=Find<ComboBox>("ConnectionProfile");
    var old=profiles.Items.Cast<ProfileItem>().Select(p=>p.Id).ToHashSet();
    ProfileItem added;
    if(args[3] is "Reuse" or "Cancel"){
     added=profiles.Items.Cast<ProfileItem>().Single(p=>p.Protocol=="vless");
    }else{
    _=w.Dispatcher.BeginInvoke(new Action(()=>{
     var dialog=app.Windows.OfType<Window>().Single(x=>x.Title=="Import profile");
     var controls=((DockPanel)dialog.Content).Children;
     controls.OfType<TextBox>().Single().Text=server;
     Click(controls.OfType<Button>().Single());
    }));
    Click(Find<Button>("PasteProfile"));
    await Until(()=>profiles.Items.Count>old.Count);
    added=profiles.Items.Cast<ProfileItem>().Where(p=>!old.Contains(p.Id)).OrderByDescending(p=>p.Protocol=="vless").First();
    }
    profiles.SelectedItem=added;
    Find<TabControl>("Sections").SelectedIndex=0;
    Find<TextBox>("VmName").Text=args[0];
    Find<ComboBox>("Scope").SelectedIndex=host?1:0;
    await Until(()=>Find<Button>("ConnectButton").IsEnabled);
    Console.WriteLine("PASS WPF imported "+added.Protocol+" and enabled "+args[3]);
    if(args[3]=="Smoke"){app.Shutdown(0);return;}
    stage="connect";
    if(host){
     var owner=new WindowInteropHelper(w).Handle;
     _=Task.Run(async ()=>{
      for(int n=0;n<100;n++){
       await Task.Delay(100);
       var confirm=FindWindow("#32770","Native VPN preview");
       if(confirm==IntPtr.Zero||GetWindow(confirm,4)!=owner)continue;
       GetWindowThreadProcessId(confirm,out var pid);
       if(pid==Environment.ProcessId){PostMessage(confirm,0x111,(IntPtr)6,IntPtr.Zero);return;}
      }
     });
    }
    var previous=Find<TextBlock>("CommandState").Text;
    if(args[3]=="Stall"){
     var report=Find<TextBox>("GuestReport");
     report.TextChanged+=(_,_)=>{
      if(report.Text.Contains("STGuest adapter and IPv4 (22s)")&&!File.Exists(args[1]+".pause"))
       File.WriteAllText(args[1]+".pause","hold");
     };
    }
    Click(Find<Button>("ConnectButton"));
    void ReportCleanup(){
     var text=Find<TextBox>("GuestReport").Text;
     Console.WriteLine(text.Contains("Helper cleanup completed")?"CLEANUP complete":"CLEANUP unconfirmed");
    }
    if(args[3]=="Cancel"){
     await Until(()=>Find<TextBox>("GuestReport").Text.Contains("Guest TUN startup"),360);
     Click(Find<Button>("DisconnectButton"));
     await Until(()=>Find<Button>("ConnectButton").IsEnabled,42);
     if(!Find<TextBox>("GuestReport").Text.Contains("Stop requested"))throw new IOException();
     Console.WriteLine("PASS WPF cancellation");
     ReportCleanup();app.Shutdown(0);return;
    }
    var status=Find<TextBlock>(host?"ConnectionState":"GuestState");
    if(host){
     await Until(()=>status.Text.Contains("Tunnel route ready")||(!locked&&status.Text.Contains("stopped"))||status.Text.Contains("Error")||(Find<TextBlock>("CommandState").Text!=previous&&Find<TextBlock>("CommandState").Text.Contains("diagnostic")),90);
     if(!status.Text.Contains("Tunnel route ready"))throw new IOException();
     await Until(()=>Find<TextBlock>("HostExit").Text.Contains("HTTPS exit"),45);
    }else{
     await Until(()=>status.Text.Contains("verified exit")||status.Text.StartsWith("VM offline")||status.Text.StartsWith("VM unavailable")||status.Text.Contains("timed out")||status.Text.StartsWith("VM shutdown"),490);
     var log=Find<TextBox>("GuestReport");
     if(log!=null){
      foreach(var line in log.Text.Split('\n')){
       if(System.Text.RegularExpressions.Regex.IsMatch(line,@"^\d+[.,]\d+s  [A-Za-z0-9 ,/·()+-]{1,120}\r?$"))
        Console.WriteLine("STAGE "+line.Trim());
      }
     }
     if(!status.Text.Contains("verified exit")){
      Console.WriteLine("FAIL VM connection not verified");
      await Until(()=>Find<Button>("ConnectButton").IsEnabled,40);
      ReportCleanup();app.Shutdown(3);return;
     }
    }
    Console.WriteLine("PASS installed WPF "+args[3]+" connection");
    File.WriteAllText(args[1],"ready");
    stage="stop";
    await Until(()=>File.Exists(args[2]),700);
    // Include the trusted stage labels recorded after the initial
    // connection. Never log the exit field, a profile, or helper frames.
    if(!host){
     var tail=Find<TextBox>("GuestReport");
     if(tail!=null){
      foreach(var line in tail.Text.Split('\n')){
       if(System.Text.RegularExpressions.Regex.IsMatch(line,@"^\d+[.,]\d+s  (Route |VM route, |Gateway and VPN |Host policy |Connection |Session |Engine |Helper |Network |Guest |Hyper-V |STGuest |PowerShell |Monitor)[A-Za-z0-9 ,/·()+-]{1,120}\r?$"))
        Console.WriteLine("STAGE monitor "+line.Trim());
      }
     }
    }
    if(host){
     for(int i=0;i<200&&!Find<TextBlock>("HostExit").Text.Contains("HTTPS exit");i++)await Task.Delay(200);
     var result=Find<TextBlock>("HostExit").Text;
     bool verified=result.Contains("HTTPS exit")&&System.Net.IPAddress.TryParse(result.Split(' ').Last(),out _);
     Console.WriteLine("Windows HTTPS checked = "+verified);
     if(!verified)Console.WriteLine("FAIL "+result);
    }
    if(Find<Button>("DisconnectButton").IsEnabled)Click(Find<Button>("DisconnectButton"));
    if(host)await Until(()=>status.Text.Contains(locked?"stopped":"Disconnected"),30);
    if(!host)await Until(()=>Find<Button>("ConnectButton").IsEnabled,40);
    if(!host)ReportCleanup();
    await Task.Delay(1000);app.Shutdown(0);
   }catch(Exception e){
    var safe=Find<TextBlock>("CommandState").Text;
    if(System.Text.RegularExpressions.Regex.IsMatch(safe,@"^Service diagnostic: [A-Z_0-9]+$"))Console.WriteLine(safe);
    Console.WriteLine("FAIL WPF "+stage+" "+e.GetType().Name);app.Shutdown(2);}
  };
  return app.Run(w);
 }
}
