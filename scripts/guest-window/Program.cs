using System.IO;
using System.Windows;
using System.Windows.Controls;
using SecureTunnel.Desktop;
class Program {
 [STAThread] static int Main(string[] args){
  if(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")return 2;
  Application.ResourceAssembly=typeof(MainWindow).Assembly;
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
    stage="import";
    Find<TabControl>("Sections").SelectedIndex=1;
    var server=Console.ReadLine();
    w.Dispatcher.BeginInvoke(new Action(()=>{
     var dialog=app.Windows.OfType<Window>().Single(x=>x.Title=="Import profile");
     var controls=((DockPanel)dialog.Content).Children;
     controls.OfType<TextBox>().Single().Text=server;
     Click(controls.OfType<Button>().Single());
    }));
    Click(Find<Button>("PasteProfile"));
    var profiles=Find<ComboBox>("ConnectionProfile");
    await Until(()=>profiles.Items.Count>0);
    profiles.SelectedIndex=profiles.Items.Count-1;
    Find<TabControl>("Sections").SelectedIndex=0;
    Find<TextBox>("VmName").Text=args[0];
    Find<ComboBox>("Scope").SelectedIndex=0;
    await Until(()=>Find<Button>("ConnectButton").IsEnabled);
    Console.WriteLine("PASS WPF window imported profile and enabled VM only");
    stage="connect";
    Click(Find<Button>("ConnectButton"));
    var status=Find<TextBlock>("GuestState");
    await Until(()=>status.Text.Contains("verified exit")||status.Text.StartsWith("VM offline")||status.Text.StartsWith("VM unavailable"),190);
    if(!status.Text.Contains("verified exit")){Console.WriteLine("FAIL "+status.Text);app.Shutdown(3);return;}
    Console.WriteLine("PASS installed WPF guest connection");
    File.WriteAllText(args[1],"ready");
    stage="stop";
    await Until(()=>File.Exists(args[2]),350);
    if(Find<Button>("DisconnectButton").IsEnabled)Click(Find<Button>("DisconnectButton"));
    await Task.Delay(3000);app.Shutdown(0);
   }catch(Exception e){Console.WriteLine("FAIL WPF "+stage+" "+e.GetType().Name);app.Shutdown(2);}
  };
  return app.Run(w);
 }
}
