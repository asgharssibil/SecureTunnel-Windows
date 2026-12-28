using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
namespace SecureTunnel.Desktop;
internal record ControlReply(string State,string Protection,bool CanConnect,bool Busy,string? ErrorCode,bool LabMode,bool RoutePreview,string Engine,ulong Generation,bool GlobalGuard);
internal static class ControlClient
{
    public static async Task<ControlReply> RequestAsync(string operation,string? id,CancellationToken token){
        if(operation is not ("status" or "connect" or "switch" or "disconnect" or "host-lock" or "host-unlock"))throw new InvalidDataException();
        if(operation is "connect" or "switch"){
            if(id==null||id.Length!=32||id.Any(c=>!(c is >= '0' and <= '9' or >= 'a' and <= 'f')))throw new InvalidDataException();
        }else if(id!=null)throw new InvalidDataException();
        await using var pipe=new NamedPipeClientStream(".", "SecureTunnel.Windows.Control.v1", PipeDirection.InOut, PipeOptions.Asynchronous, System.Security.Principal.TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(token);
        if(!ServiceIdentity.IsExpectedServer(pipe))throw new InvalidDataException();
        var request=new Dictionary<string,object>{{"version",1},{"operation",operation}};
        if(id!=null)request.Add("profileId",id);
        var bytes=Encoding.UTF8.GetBytes(JsonSerializer.Serialize(request)+"\n");
        await pipe.WriteAsync(bytes,token);
        using var memory=new MemoryStream();
        var buffer=new byte[512];bool ended=false;
        while(memory.Length<4096){
            int count=await pipe.ReadAsync(buffer,token);
            if(count==0)break;
            int nl=Array.IndexOf(buffer,(byte)'\n',0,count);
            if(nl>=0&&nl!=count-1)throw new InvalidDataException();
            memory.Write(buffer,0,count);
            if(nl>=0){ended=true;break;}
        }
        if(!ended||memory.Length>=4096)throw new InvalidDataException();
        using var doc=JsonDocument.Parse(memory.ToArray());
        var root=doc.RootElement;
        if(root.GetProperty("version").GetInt32()!=1)throw new InvalidDataException();
        string state=root.GetProperty("state").GetString()??throw new InvalidDataException();
        if(state is not ("Disconnected" or "Connecting" or "Switching" or "Connected" or "Guarded" or "Error" or "Disconnecting" or "Unknown"))throw new InvalidDataException();
        string protection=root.GetProperty("protection").GetString()??throw new InvalidDataException();
        bool can=root.GetProperty("canConnect").GetBoolean();
        bool busy=root.TryGetProperty("busy",out var b)&&b.GetBoolean();
        string? error=root.TryGetProperty("errorCode",out var code)?code.GetString():null;
        if(error!=null&&(error.Length>80||error.Any(c=>!(c is >= 'A' and <= 'Z' or '_' or >= '0' and <= '9'))))throw new InvalidDataException();
        if(can)throw new InvalidDataException(); // No qualified production backend yet.
        if(protection is not ("Not implemented" or "Unverified" or "Unknown"))throw new InvalidDataException();
        bool lab=root.TryGetProperty("labMode",out var labValue)&&labValue.GetBoolean();
        string engine=root.TryGetProperty("engine",out var en)?en.GetString()??"": "";
        ulong generation=root.TryGetProperty("generation",out var gen)?gen.GetUInt64():0;
        if(engine is not ("" or "AmneziaWG" or "WireGuard" or "sing-box"))throw new InvalidDataException();
        if(lab&&protection!="Unverified")throw new InvalidDataException();
        bool preview=root.TryGetProperty("routePreview",out var pv)&&pv.GetBoolean();
        if(preview&&(lab||can||protection!="Unverified"))throw new InvalidDataException();
        return new(state,protection,can,busy,error,lab,preview,engine,generation,preview&&root.TryGetProperty("globalGuard",out var gg)&&gg.GetBoolean());
    }
}
