#include "policy.h"
#include <objbase.h>
#include <iphlpapi.h>
#include <cstdio>
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"iphlpapi.lib")
struct Sock {SOCKET s=INVALID_SOCKET;~Sock(){if(s!=INVALID_SOCKET)closesocket(s);}};
static bool TCPListen(Sock& s,sockaddr_in& a){
 s.s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 if(s.s==INVALID_SOCKET||bind(s.s,reinterpret_cast<sockaddr*>(&a),sizeof(a))||listen(s.s,16))return false;
 int len=sizeof(a);return getsockname(s.s,reinterpret_cast<sockaddr*>(&a),&len)==0;
}
static bool UDPListen(Sock& s,const sockaddr_in& a){
 s.s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
 DWORD ms=500;return s.s!=INVALID_SOCKET&&bind(s.s,reinterpret_cast<const sockaddr*>(&a),sizeof(a))==0&&setsockopt(s.s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&ms),sizeof(ms))==0;
}
static bool TCP(const sockaddr_in& a){
 Sock s;s.s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(s.s==INVALID_SOCKET)return false;
 u_long nb=1;if(ioctlsocket(s.s,FIONBIO,&nb))return false;
 if(connect(s.s,reinterpret_cast<const sockaddr*>(&a),sizeof(a))==0)return true;
 if(WSAGetLastError()!=WSAEWOULDBLOCK)return false;
 fd_set w;FD_ZERO(&w);FD_SET(s.s,&w);timeval tv{1,0};
 if(select(0,nullptr,&w,nullptr,&tv)<=0)return false;
 int e=0,n=sizeof(e);return getsockopt(s.s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&n)==0&&e==0;
}
static bool UDP(const sockaddr_in& a,Sock& listener,char token){
 Sock s;s.s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(s.s==INVALID_SOCKET)return false;
 if(sendto(s.s,&token,1,0,reinterpret_cast<const sockaddr*>(&a),sizeof(a))!=1)return false;
 char got=0;return recv(listener.s,&got,1,0)==1&&got==token;
}
int wmain(){
 WSADATA data{};int startup=WSAStartup(MAKEWORD(2,2),&data);if(startup){std::printf("WSAStartup failed: %d\n",startup);return 1;}
 wchar_t path[32768]{};DWORD n=GetModuleFileNameW(nullptr,path,32768);if(!n||n>=32768){std::printf("Module path failed: %lu\n",GetLastError());return 2;}
 Sock a,b,ua,ub;sockaddr_in aa{},bb{};// TCP ephemeral ports may already be occupied in the independent UDP namespace.
 // Allocate both protocols as a pair; retry only fixture allocation, never policy assertions.
 auto pair=[](Sock& tcp,Sock& udp,sockaddr_in& addr){
  for(int attempt=0;attempt<16;attempt++){
   if(TCPListen(tcp,addr)&&UDPListen(udp,addr))return true;
   std::printf("Fixture allocation attempt %d failed: %d\n",attempt+1,WSAGetLastError());
   if(tcp.s!=INVALID_SOCKET)closesocket(tcp.s);
   if(udp.s!=INVALID_SOCKET)closesocket(udp.s);
   tcp.s=udp.s=INVALID_SOCKET;addr={};
  }
  return false;
 };
 if(!pair(a,ua,aa)||!pair(b,ub,bb))return 3;
 bool baseTA=TCP(aa),baseTB=TCP(bb),baseUA=UDP(aa,ua,'a'),baseUB=UDP(bb,ub,'b');
 std::printf("Dual baseline TCP=%d/%d UDP=%d/%d\n",baseTA,baseTB,baseUA,baseUB);
 if(!baseTA||!baseTB||!baseUA||!baseUB)return 4;
 st::DualTunnelKeys k{};
 GUID* ids[]={&k.base.base.sublayer,&k.base.base.block4,&k.base.base.block6,&k.base.base.permit4,&k.base.base.permit6,&k.base.tunnel4,&k.base.tunnel6,&k.udp4,&k.udp6};
 for(auto id:ids){HRESULT hr=CoCreateGuid(id);if(FAILED(hr)){std::printf("GUID creation failed: 0x%08lx\n",static_cast<unsigned long>(hr));return 5;}}
 struct Cleanup{st::DualTunnelKeys& k;~Cleanup(){st::RemoveDualTunnelPolicy(k);}}cleanup{k};
 DWORD index=0;st::InterfaceIdentity loop{};
 DWORD route=GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&aa),&index);if(!route)route=ConvertInterfaceIndexToLuid(index,&loop.luid);if(!route)route=ConvertInterfaceLuidToGuid(&loop.luid,&loop.guid);if(route){std::printf("Loopback identity failed: %lu\n",route);return 6;}
 st::Endpoint ep{};ep.executable=path;ep.family=AF_INET;ep.protocol=IPPROTO_TCP;ep.port=ntohs(aa.sin_port);ep.ipv4=aa.sin_addr;
 auto phase=[&](UINT32 mask,bool tcp,bool udp,char token){
  auto* e=mask?&ep:nullptr;auto* i=mask?&loop:nullptr;
  DWORD apply=st::ApplyDualTunnelPolicy(k,path,e,mask,i,nullptr);
  DWORD read=st::VerifyDualTunnelPolicy(k,path,e,mask,i,nullptr);
  bool ta=TCP(aa),tb=TCP(bb),da=UDP(aa,ua,token),db=UDP(bb,ub,token);
  std::printf("Dual transport mask=%u apply=%lu verify=%lu TCP=%d/%d UDP=%d/%d\n",mask,apply,read,ta,tb,da,db);
  return !apply&&!read&&ta==tcp&&da==udp&&!tb&&!db;
 };
 bool ok=phase(0,false,false,'c');
 ok=phase(1,true,false,'d')&&ok;
 ok=phase(3,true,true,'e')&&ok;
 bool mismatch=st::VerifyDualTunnelPolicy(k,path,&ep,1,&loop,nullptr)!=0;
 ok=phase(2,false,true,'f')&&ok;
 ok=phase(0,false,false,'g')&&ok;
 DWORD clean=st::RemoveDualTunnelPolicy(k);
 bool restored=!clean&&TCP(aa)&&TCP(bb)&&UDP(aa,ua,'h')&&UDP(bb,ub,'i');
 std::printf("Dual transport exact readback=%s restore=%s\n",mismatch?"PASS":"FAIL",restored?"PASS":"FAIL");
 return ok&&mismatch&&restored?0:7;
}
