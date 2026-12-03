#include "policy.h"
#include <objbase.h>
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
 st::Keys k{};GUID* ids[]={&k.sublayer,&k.block4,&k.block6,&k.permit4,&k.permit6};for(auto id:ids)if(FAILED(CoCreateGuid(id)))return 4;
 DWORD error=st::ApplyScoped(k,path,nullptr);
 bool blocked=!error&&!st::VerifyScoped(k,false,0)&&!Connect4(aa)&&!Connect4(bb);
 st::Endpoint ep{};ep.executable=path;ep.family=AF_INET;ep.protocol=IPPROTO_TCP;ep.port=ntohs(aa.sin_port);ep.ipv4=aa.sin_addr;
 DWORD transition=st::ApplyScoped(k,path,&ep);
 bool narrow=!transition&&!st::VerifyScoped(k,true,AF_INET)&&Connect4(aa)&&!Connect4(bb);
 ep.port=ntohs(bb.sin_port);
 DWORD switched=st::ApplyScoped(k,path,&ep);
 bool changed=!switched&&!st::VerifyScoped(k,true,AF_INET)&&!Connect4(aa)&&Connect4(bb);
 DWORD clean=st::RemoveScoped(k);
 bool restored=!clean&&Connect4(aa)&&Connect4(bb);
 std::printf("Scoped hold=%s narrow endpoint=%s atomic switch=%s release=%s (errors %lu,%lu,%lu,%lu)\n",blocked?"PASS":"FAIL",narrow?"PASS":"FAIL",changed?"PASS":"FAIL",restored?"PASS":"FAIL",error,transition,switched,clean);
 return blocked&&narrow&&changed&&restored?0:5;
}
