// Scoped real persistent WFP integration test.
// Uses randomly generated filter IDs and only this test executable's AppId.
// No global network block. Cleanup uses exactly the keys this test owns.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <objbase.h>
#include <cstdio>
#pragma comment(lib,"fwpuclnt.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"ws2_32.lib")

struct Socket {
 SOCKET value=INVALID_SOCKET;
 ~Socket(){if(value!=INVALID_SOCKET)closesocket(value);}
};
static bool CanConnect(const sockaddr* address,int length){
 Socket s;s.value=socket(address->sa_family,SOCK_STREAM,IPPROTO_TCP);
 if(s.value==INVALID_SOCKET)return false;
 u_long nonblocking=1;
 if(ioctlsocket(s.value,FIONBIO,&nonblocking))return false;
 if(connect(s.value,address,length)==0)return true;
 if(WSAGetLastError()!=WSAEWOULDBLOCK)return false;
 fd_set wf,ef;FD_ZERO(&wf);FD_ZERO(&ef);FD_SET(s.value,&wf);FD_SET(s.value,&ef);
 timeval wait{2,0};
 if(select(0,nullptr,&wf,&ef,&wait)<=0)return false;
 int err=0,len=sizeof(err);
 return getsockopt(s.value,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&err),&len)==0&&err==0;
}
static bool CreateListener(int family,Socket& s,sockaddr_storage& addr,int& len){
 s.value=socket(family,SOCK_STREAM,IPPROTO_TCP);if(s.value==INVALID_SOCKET)return false;
 if(family==AF_INET){sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);if(bind(s.value,reinterpret_cast<sockaddr*>(&a),sizeof(a)))return false;}
 else{sockaddr_in6 a{};a.sin6_family=AF_INET6;a.sin6_addr=in6addr_loopback;if(bind(s.value,reinterpret_cast<sockaddr*>(&a),sizeof(a)))return false;}
 len=sizeof(addr);
 return listen(s.value,16)==0&&getsockname(s.value,reinterpret_cast<sockaddr*>(&addr),&len)==0;
}
static DWORD Open(HANDLE* h){FWPM_SESSION0 s{};s.txnWaitTimeoutInMSec=5000;return FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&s,h);}
int main(){
 WSADATA ws{};if(WSAStartup(MAKEWORD(2,2),&ws))return 1;
 // Baseline local endpoints; no external traffic.
 Socket listeners[2];sockaddr_storage addresses[2]{};int lengths[2]{};
 if(!CreateListener(AF_INET,listeners[0],addresses[0],lengths[0])||!CreateListener(AF_INET6,listeners[1],addresses[1],lengths[1]))return 2;
 for(int i=0;i<2;i++)if(!CanConnect(reinterpret_cast<sockaddr*>(&addresses[i]),lengths[i]))return 3;
 GUID sub{},keys[2]{};
 if(FAILED(CoCreateGuid(&sub))||FAILED(CoCreateGuid(&keys[0]))||FAILED(CoCreateGuid(&keys[1])))return 4;
 wchar_t path[32768]{};
 DWORD n=GetModuleFileNameW(nullptr,path,32768);
 if(!n||n>=32768)return 5;
 FWP_BYTE_BLOB* app=nullptr;
 if(FwpmGetAppIdFromFileName0(path,&app))return 6;
 HANDLE engine=nullptr;
 DWORD rc=Open(&engine);
 if(rc){FwpmFreeMemory0(reinterpret_cast<void**>(&app));return 7;}
 bool begun=false,committed=false;
 rc=FwpmTransactionBegin0(engine,0);
 if(!rc){
  begun=true;
  FWPM_SUBLAYER0 sl{};sl.subLayerKey=sub;sl.displayData.name=const_cast<wchar_t*>(L"SecureTunnel persistent scoped test");
  sl.flags=FWPM_SUBLAYER_FLAG_PERSISTENT;sl.weight=0x7fff;
  rc=FwpmSubLayerAdd0(engine,&sl,nullptr);
 }
 const GUID layers[]={FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWPM_LAYER_ALE_AUTH_CONNECT_V6};
 FWPM_FILTER_CONDITION0 cond{};cond.fieldKey=FWPM_CONDITION_ALE_APP_ID;cond.matchType=FWP_MATCH_EQUAL;cond.conditionValue.type=FWP_BYTE_BLOB_TYPE;cond.conditionValue.byteBlob=app;
 for(int i=0;!rc&&i<2;i++){
  FWPM_FILTER0 f{};f.filterKey=keys[i];f.displayData.name=const_cast<wchar_t*>(L"SecureTunnel test executable only");f.flags=FWPM_FILTER_FLAG_PERSISTENT;
  f.layerKey=layers[i];f.subLayerKey=sub;f.weight.type=FWP_UINT8;f.weight.uint8=15;
  f.numFilterConditions=1;f.filterCondition=&cond;f.action.type=FWP_ACTION_BLOCK;
  rc=FwpmFilterAdd0(engine,&f,nullptr,nullptr);
 }
 if(!rc){rc=FwpmTransactionCommit0(engine);if(!rc){committed=true;begun=false;}}
 if(begun)FwpmTransactionAbort0(engine);
 FwpmFreeMemory0(reinterpret_cast<void**>(&app));
 FwpmEngineClose0(engine);engine=nullptr;
 if(!committed){std::printf("Persistent install failed: %lu\n",rc);return 8;}
 // Reopen an unrelated management session; verify persistent rules survived.
 DWORD reopen=Open(&engine);
 bool verified=reopen==0,blocked=true;
 if(!reopen){
  for(int i=0;i<2;i++){
   FWPM_FILTER0* f=nullptr;
   DWORD e=FwpmFilterGetByKey0(engine,&keys[i],&f);
   if(e||!f||!(f->flags&FWPM_FILTER_FLAG_PERSISTENT)||f->action.type!=FWP_ACTION_BLOCK||!IsEqualGUID(f->subLayerKey,sub))verified=false;
   if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));
  }
 }
 for(int i=0;i<2;i++)if(CanConnect(reinterpret_cast<sockaddr*>(&addresses[i]),lengths[i]))blocked=false;
 // Always attempt removal, even if validation failed.
 if(reopen){reopen=Open(&engine);}
 DWORD cleanup=reopen;
 if(!cleanup){
  cleanup=FwpmTransactionBegin0(engine,0);
  if(!cleanup){
   for(int i=0;i<2&&!cleanup;i++)cleanup=FwpmFilterDeleteByKey0(engine,&keys[i]);
   if(!cleanup)cleanup=FwpmSubLayerDeleteByKey0(engine,&sub);
   if(!cleanup)cleanup=FwpmTransactionCommit0(engine);
   if(cleanup)FwpmTransactionAbort0(engine);
  }
  FwpmEngineClose0(engine);
 }
 bool restored=cleanup==0;
 for(int i=0;i<2;i++)if(!CanConnect(reinterpret_cast<sockaddr*>(&addresses[i]),lengths[i]))restored=false;
 std::printf("Persistent readback: %s; IPv4/IPv6 scoped connections blocked: %s; cleanup/restoration: %s\n",verified?"PASS":"FAIL",blocked?"PASS":"FAIL",restored?"PASS":"FAIL");
 if(cleanup)std::printf("Scoped cleanup error: %lu (ephemeral CI machine)\n",cleanup);
 return verified&&blocked&&restored?0:9;
}
