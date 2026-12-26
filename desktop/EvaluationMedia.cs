using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;

namespace SecureTunnel.Desktop;

// Pinned Windows 11 Enterprise LTSC 2024 evaluation, English x64.
// The setup publisher is checked again inside New-AgentVM after mounting.
public static class EvaluationMedia {
    public const string Digest="67cec5865eaa037a72ddc633a717a10a2bed50778862267223ddb9c60ef5da68";
    const long Length=5112850432;
    const string Source="https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26100.1742.240906-0331.ge_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso";
    public static async Task Download(string target,IProgress<long>? progress=null){
        using var handler=new HttpClientHandler{AllowAutoRedirect=false};
        using var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(90)};
        using var deadline=new CancellationTokenSource(TimeSpan.FromHours(3));
        var token=deadline.Token;
        string partial=target+"."+Guid.NewGuid().ToString("N")+".part";
        await using(var file=new FileStream(partial,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,131072,true)){
            try{
                var buffer=new byte[262144];
                for(int attempt=0;;attempt++){
                    try{
                        long start=file.Length;
                        if(start<Length){
                            using var request=new HttpRequestMessage(HttpMethod.Get,Source);
                            if(start>0)request.Headers.Range=new RangeHeaderValue(start,null);
                            using var reply=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,token);
                            if(reply.StatusCode==HttpStatusCode.OK){
                                file.SetLength(0);start=0;
                            }else if(reply.StatusCode==HttpStatusCode.PartialContent){
                                var range=reply.Content.Headers.ContentRange;
                                if(range?.Unit!="bytes"||range.From!=start||range.Length!=Length||range.To!=Length-1)throw new IOException("Unexpected range");
                            }else throw new IOException("Download unavailable");
                            if(reply.Content.Headers.ContentLength is long n&&n!=Length-start)throw new IOException("Unexpected length");
                            file.Position=start;
                            using var input=await reply.Content.ReadAsStreamAsync(token);
                            using var idle=CancellationTokenSource.CreateLinkedTokenSource(token);
                            long last=start;
                            while(file.Position<Length){
                                idle.CancelAfter(TimeSpan.FromSeconds(90));
                                int read=await input.ReadAsync(buffer.AsMemory(),idle.Token);
                                if(read==0||file.Position+read>Length)throw new IOException("Incomplete media");
                                await file.WriteAsync(buffer.AsMemory(0,read),token);
                                if(file.Position-last>=8388608){last=file.Position;progress?.Report(last);}
                            }
                        }
                        file.Position=0;
                        if(!Convert.ToHexString(await SHA256.HashDataAsync(file,token)).Equals(Digest,StringComparison.OrdinalIgnoreCase)){
                            file.SetLength(0);throw new IOException("Media digest mismatch");
                        }
                        break;
                    }catch(Exception e) when(attempt<4&&!token.IsCancellationRequested&&(e is IOException or HttpRequestException or OperationCanceledException)){
                        await Task.Delay(TimeSpan.FromSeconds(2<<attempt),token);
                    }
                }
                await file.DisposeAsync();
                File.Move(partial,target);
            }finally{
                await file.DisposeAsync();
                File.Delete(partial);
            }
        }
    }
}
