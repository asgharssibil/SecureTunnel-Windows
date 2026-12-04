#include "policy.h"
#include <objbase.h>
#include <iphlpapi.h>
#pragma comment(lib,"iphlpapi.lib")
#include <cstdio>
#pragma comment(lib,"ole32.lib")
struct Socket {SOCKET s=INVALID_SOCKET;~Socket(){if(s!=INVALID_SOCKET)closesocket(s);}};
static bool Listen4(Socket& s,sockaddr_in& addr){
 s.s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 if(s.s==INVALID_SOCKET||bind(s.s,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))||listen(s.s,16))return false;
 int n=sizeof(addr);return getsockname(s.s,reinterpret_cast<sockaddr*>(&addr),&n)==0;
}
static bool Connect4(const sockaddr_in& addr){
 Socket s;s.s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(s.s==INVALID_SOCKET)return false;
 u_long nb=1;if(ioctlsocket(s.s,FIONBIO,&nb))return false;
 if(connect(s.s,reinterpret_cast<const sockaddr*>(&addr),sizeof(addr))==0)return true;
 if(WSAGetLastError()!=WSAEWOULDBLOCK)return false;
 fd_set w;FD_ZERO(&w);FD_SET(s.s,&w);timeval tv{2,0};
 if(select(0,nullptr,&w,nullptr,&tv)<=0)return false;
 int e=0,n=sizeof(e);return getsockopt(s.s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&n)==0&&e==0;
}
int wmain(){
 WSADATA data{};if(WSAStartup(MAKEWORD(2,2),&data))return 1;
 wchar_t path[32768]{};DWORD n=GetModuleFileNameW(nullptr,path,32768);if(!n||n>=32768)return 2;
 Socket a,b;sockaddr_in aa{},bb{};if(!Listen4(a,aa)||!Listen4(b,bb)||!Connect4(aa)||!Connect4(bb))return 3;
 st::TunnelKeys k{};
 GUID* ids[]={&k.base.sublayer,&k.base.block4,&k.base.block6,&k.base.permit4,&k.base.permit6,&k.tunnel4,&k.tunnel6};
 for(auto id:ids)if(FAILED(CoCreateGuid(id)))return 4;
 DWORD index=0;st::InterfaceIdentity loop{};
 if(GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&aa),&index)||ConvertInterfaceIndexToLuid(index,&loop.luid)||ConvertInterfaceLuidToGuid(&loop.luid,&loop.guid))return 5;
 DWORD hold=st::ApplyTunnelPolicy(k,path,nullptr,nullptr,nullptr);
 DWORD holdRead=st::VerifyTunnelPolicy(k,path,nullptr,nullptr,nullptr);
 bool holdA=Connect4(aa),holdB=Connect4(bb);
 bool blocked=!hold&&!holdRead&&!holdA&&!holdB;
 std::printf("Hold: apply=0x%08lx verify=0x%08lx connectA=%d connectB=%d\n",hold,holdRead,holdA,holdB);
 st::Endpoint ep{};ep.executable=path;ep.family=AF_INET;ep.protocol=IPPROTO_TCP;ep.port=ntohs(aa.sin_port);ep.ipv4=aa.sin_addr;
 DWORD narrow=st::ApplyTunnelPolicy(k,path,&ep,&loop,nullptr);
 DWORD endpointRead=st::VerifyTunnelPolicy(k,path,&ep,&loop,nullptr);
 bool endpointA=Connect4(aa),endpointB=Connect4(bb);
 bool endpoint=!narrow&&!endpointRead&&endpointA&&!endpointB;
 std::printf("Endpoint: apply=0x%08lx verify=0x%08lx connectA=%d connectB=%d\n",narrow,endpointRead,endpointA,endpointB);
 // Deliberately request readback for incorrect conditions without editing
 // the existing policy. A condition-count-only implementation accepts them.
 st::Endpoint altered=ep;altered.port=ntohs(bb.sin_port);
 bool badPort=st::VerifyTunnelPolicy(k,path,&altered,&loop,nullptr)!=0;
 altered=ep;altered.protocol=IPPROTO_UDP;
 bool badProtocol=st::VerifyTunnelPolicy(k,path,&altered,&loop,nullptr)!=0;
 altered=ep;InetPtonW(AF_INET,L"127.0.0.2",&altered.ipv4);
 bool badIP=st::VerifyTunnelPolicy(k,path,&altered,&loop,nullptr)!=0;
 wchar_t systemDir[MAX_PATH]{},wrongExe[MAX_PATH]{};
 UINT sn=GetSystemDirectoryW(systemDir,MAX_PATH);
 bool badScope=false;
 if(sn&&sn<MAX_PATH&&swprintf_s(wrongExe,MAX_PATH,L"%ls\\cmd.exe",systemDir)>0){
  altered=ep;altered.executable=wrongExe;
  badScope=st::VerifyTunnelPolicy(k,wrongExe,&altered,&loop,nullptr)!=0;
 }
 bool exact=badPort&&badProtocol&&badIP&&badScope&&Connect4(aa)&&!Connect4(bb);
 std::printf("Exact policy readback rejects wrong port=%s protocol=%s IP=%s executable=%s\n",badPort?"PASS":"FAIL",badProtocol?"PASS":"FAIL",badIP?"PASS":"FAIL",badScope?"PASS":"FAIL");
 // Invalid identity must not disturb the previous policy.
 st::InterfaceIdentity wrong=loop;CoCreateGuid(&wrong.guid);
 bool rejected=st::ApplyTunnelPolicy(k,path,&ep,&wrong,nullptr)==ERROR_INVALID_PARAMETER&&Connect4(aa)&&!Connect4(bb);
 DWORD tunnel=st::ApplyTunnelPolicy(k,path,nullptr,nullptr,&loop);
 DWORD tunnelRead=st::VerifyTunnelPolicy(k,path,nullptr,nullptr,&loop);
 bool tunnelA=Connect4(aa),tunnelB=Connect4(bb);
 bool permit=!tunnel&&!tunnelRead&&tunnelA&&tunnelB;
 std::printf("Tunnel: apply=0x%08lx verify=0x%08lx connectA=%d connectB=%d\n",tunnel,tunnelRead,tunnelA,tunnelB);
 DWORD rehold=st::ApplyTunnelPolicy(k,path,nullptr,nullptr,nullptr);
 bool heldAgain=!rehold&&!Connect4(aa)&&!Connect4(bb);
 DWORD clean=st::RemoveTunnelPolicy(k);
 bool restored=!clean&&Connect4(aa)&&Connect4(bb);
 std::printf("Interface policy: hold=%s endpoint=%s reject stale identity=%s tunnel=%s rehold=%s release=%s (errors %lu,%lu,%lu,%lu,%lu)\n",blocked?"PASS":"FAIL",endpoint?"PASS":"FAIL",rejected?"PASS":"FAIL",permit?"PASS":"FAIL",heldAgain?"PASS":"FAIL",restored?"PASS":"FAIL",hold,narrow,tunnel,rehold,clean);
 return blocked&&endpoint&&exact&&rejected&&permit&&heldAgain&&restored?0:6;
}
