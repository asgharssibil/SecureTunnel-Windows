using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
namespace SecureTunnel.Desktop;
public sealed record ProfileItem([property:JsonPropertyName("id")] string Id,[property:JsonPropertyName("protocol")] string Protocol)
{
    public string Label => $"{Protocol} — {Id[..8]}";
}
public sealed record ProfileReply([property:JsonPropertyName("profiles")] ProfileItem[]? Profiles,
 [property:JsonPropertyName("added")] int Added,[property:JsonPropertyName("skipped")] int Skipped,
 [property:JsonPropertyName("error")] string? Error);
internal static class ProfilesClient
{
    public static async Task<ProfileReply> RunAsync(string operation,string? input=null,string? id=null)
    {
        if(operation is not ("list" or "import" or "fetch" or "delete" or "provision"))throw new InvalidDataException();
        if(input!=null && Encoding.UTF8.GetByteCount(input)>8_000_000)throw new InvalidDataException();
        if(id!=null && (id.Length!=32 || !id.All(Uri.IsHexDigit)))throw new InvalidDataException();
        var info=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"SecureTunnel.Profiles.exe")){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,
            StandardInputEncoding=new UTF8Encoding(false),StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8,
            WorkingDirectory=AppContext.BaseDirectory
        };
        info.ArgumentList.Add(operation);
        if(id!=null)info.ArgumentList.Add(id);
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(35));
        using var process=Process.Start(info)??throw new IOException();
        try{
            // Consume both streams concurrently; never display stderr.
            var output=ReadBoundedAsync(process.StandardOutput,262144,timeout.Token);
            var stderr=ReadBoundedAsync(process.StandardError,262144,timeout.Token);
            if(input!=null)await process.StandardInput.WriteAsync(input.AsMemory(),timeout.Token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(timeout.Token);
            await stderr;
            var result=JsonSerializer.Deserialize<ProfileReply>(await output);
            if(process.ExitCode!=0||result==null)throw new InvalidDataException();
            if(result.Profiles?.Any(p=>p.Id==null||p.Id.Length!=32||!p.Id.All(Uri.IsHexDigit)||p.Protocol==null||p.Protocol.Length>64)==true)throw new InvalidDataException();
            return result;
        }finally{if(!process.HasExited){try{process.Kill(entireProcessTree:true);}catch{}}}
    }
    private static async Task<string> ReadBoundedAsync(StreamReader reader,int max,CancellationToken token){
        var b=new char[4096];var result=new StringBuilder();
        int n;
        while((n=await reader.ReadAsync(b.AsMemory(),token))>0){
            if(result.Length+n>max)throw new InvalidDataException();result.Append(b,0,n);
        }
        return result.ToString();
    }
}
