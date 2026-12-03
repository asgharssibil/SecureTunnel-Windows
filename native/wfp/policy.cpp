#include "policy.h"
#include <cstring>
#pragma comment(lib,"fwpuclnt.lib")
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"iphlpapi.lib")
namespace st {
namespace {
struct Session {
 HANDLE h=nullptr;
 DWORD Open(){FWPM_SESSION0 s{};s.txnWaitTimeoutInMSec=5000;return FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&s,&h);}
 ~Session(){if(h)FwpmEngineClose0(h);}
};
struct Blob {FWP_BYTE_BLOB* p=nullptr;~Blob(){if(p)FwpmFreeMemory0(reinterpret_cast<void**>(&p));}};
struct Tx {
 HANDLE h;bool pending=false;
 DWORD Begin(){DWORD r=FwpmTransactionBegin0(h,0);pending=r==0;return r;}
 DWORD Commit(){DWORD r=FwpmTransactionCommit0(h);if(!r)pending=false;return r;}
 ~Tx(){if(pending)FwpmTransactionAbort0(h);}
};
constexpr wchar_t owner[]=L"SecureTunnel Windows scoped policy v1";
bool nonzero(const GUID& g){GUID z{};return !IsEqualGUID(g,z);}
bool validKeys(const Keys& k){
 const GUID* a[]={&k.sublayer,&k.block4,&k.block6,&k.permit4,&k.permit6};
 for(int i=0;i<5;i++){if(!nonzero(*a[i]))return false;for(int j=0;j<i;j++)if(IsEqualGUID(*a[i],*a[j]))return false;}
 return true;
}
DWORD CheckSublayer(HANDLE h,const Keys& k,bool& exists){
 FWPM_SUBLAYER0* s=nullptr;
 DWORD e=FwpmSubLayerGetByKey0(h,&k.sublayer,&s);
 if(e==FWP_E_SUBLAYER_NOT_FOUND){exists=false;return 0;}
 if(e)return e;
 exists=true;
 bool ok=s&&(s->flags&FWPM_SUBLAYER_FLAG_PERSISTENT)&&s->displayData.name&&wcscmp(s->displayData.name,owner)==0;
 if(s)FwpmFreeMemory0(reinterpret_cast<void**>(&s));
 return ok?0:ERROR_ACCESS_DENIED;
}
DWORD DeleteOwned(HANDLE h,const Keys& k,const GUID& id){
 FWPM_FILTER0* f=nullptr;DWORD e=FwpmFilterGetByKey0(h,&id,&f);
 if(e==FWP_E_FILTER_NOT_FOUND)return 0;
 if(e)return e;
 bool ok=f&&IsEqualGUID(f->subLayerKey,k.sublayer)&&f->displayData.name&&wcscmp(f->displayData.name,owner)==0;
 if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));
 return ok?FwpmFilterDeleteByKey0(h,&id):ERROR_ACCESS_DENIED;
}
DWORD Add(HANDLE h,const Keys& k,const GUID& id,const GUID& layer,FWP_ACTION_TYPE action,uint8_t weight,FWPM_FILTER_CONDITION0* c,uint32_t n){
 FWPM_FILTER0 f{};f.filterKey=id;f.displayData.name=const_cast<wchar_t*>(owner);
 f.flags=FWPM_FILTER_FLAG_PERSISTENT;f.layerKey=layer;f.subLayerKey=k.sublayer;
 f.action.type=action;f.weight.type=FWP_UINT8;f.weight.uint8=weight;
 f.numFilterConditions=n;f.filterCondition=c;
 return FwpmFilterAdd0(h,&f,nullptr,nullptr);
}
FWPM_FILTER_CONDITION0 App(FWP_BYTE_BLOB* p){
 FWPM_FILTER_CONDITION0 c{};c.fieldKey=FWPM_CONDITION_ALE_APP_ID;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_BYTE_BLOB_TYPE;c.conditionValue.byteBlob=p;return c;
}
bool validEndpoint(const Endpoint& e){
 if(!e.executable||!*e.executable||!e.port||(e.protocol!=IPPROTO_TCP&&e.protocol!=IPPROTO_UDP))return false;
 if(e.family==AF_INET){uint32_t a=ntohl(e.ipv4.S_un.S_addr);return a&&a!=0xffffffff&&(a>>28)!=0xe;}
 if(e.family==AF_INET6)return !IN6_IS_ADDR_UNSPECIFIED(&e.ipv6)&&!IN6_IS_ADDR_MULTICAST(&e.ipv6)&&!IN6_IS_ADDR_V4MAPPED(&e.ipv6);
 return false;
}
DWORD VerifyOne(HANDLE h,const Keys& k,const GUID& id,const GUID& layer,FWP_ACTION_TYPE action,uint32_t count,bool present){
 FWPM_FILTER0* f=nullptr;DWORD e=FwpmFilterGetByKey0(h,&id,&f);
 if(!present&&e==FWP_E_FILTER_NOT_FOUND)return 0;
 if(e)return e;
 bool ok=present&&f&&IsEqualGUID(f->subLayerKey,k.sublayer)&&IsEqualGUID(f->layerKey,layer)&&f->action.type==action&&f->numFilterConditions==count&&(f->flags&FWPM_FILTER_FLAG_PERSISTENT);
 if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));
 return ok?0:ERROR_INVALID_DATA;
}
}
DWORD ApplyScoped(const Keys& k,const wchar_t* scope,const Endpoint* ep){
 if(!validKeys(k)||!scope||!*scope||(ep&&!validEndpoint(*ep)))return ERROR_INVALID_PARAMETER;
 Blob scoped,allowed;DWORD e=FwpmGetAppIdFromFileName0(scope,&scoped.p);if(e)return e;
 if(ep){e=FwpmGetAppIdFromFileName0(ep->executable,&allowed.p);if(e)return e;
  // An exception for another executable is not a scoped policy.
  if(scoped.p->size!=allowed.p->size||memcmp(scoped.p->data,allowed.p->data,scoped.p->size))return ERROR_ACCESS_DENIED;
 }
 Session s;if((e=s.Open()))return e;Tx t{s.h};if((e=t.Begin()))return e;
 bool exists=false;if((e=CheckSublayer(s.h,k,exists)))return e;
 if(!exists){FWPM_SUBLAYER0 sl{};sl.subLayerKey=k.sublayer;sl.displayData.name=const_cast<wchar_t*>(owner);sl.flags=FWPM_SUBLAYER_FLAG_PERSISTENT;sl.weight=0x7fff;if((e=FwpmSubLayerAdd0(s.h,&sl,nullptr)))return e;}
 const GUID ids[]={k.block4,k.block6,k.permit4,k.permit6};
 for(const auto& id:ids)if((e=DeleteOwned(s.h,k,id)))return e;
 auto c=App(scoped.p);
 if((e=Add(s.h,k,k.block4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_BLOCK,1,&c,1)))return e;
 if((e=Add(s.h,k,k.block6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_BLOCK,1,&c,1)))return e;
 if(ep){
  FWPM_FILTER_CONDITION0 conditions[4]{};conditions[0]=App(allowed.p);
  conditions[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;conditions[1].matchType=FWP_MATCH_EQUAL;
  FWP_BYTE_ARRAY16 addr6{};
  if(ep->family==AF_INET){conditions[1].conditionValue.type=FWP_UINT32;conditions[1].conditionValue.uint32=ntohl(ep->ipv4.S_un.S_addr);}
  else{memcpy(addr6.byteArray16,&ep->ipv6,16);conditions[1].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;conditions[1].conditionValue.byteArray16=&addr6;}
  conditions[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;conditions[2].matchType=FWP_MATCH_EQUAL;conditions[2].conditionValue.type=FWP_UINT16;conditions[2].conditionValue.uint16=ep->port;
  conditions[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;conditions[3].matchType=FWP_MATCH_EQUAL;conditions[3].conditionValue.type=FWP_UINT8;conditions[3].conditionValue.uint8=ep->protocol;
  e=ep->family==AF_INET?Add(s.h,k,k.permit4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,15,conditions,4):Add(s.h,k,k.permit6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,15,conditions,4);
  if(e)return e;
 }
 return t.Commit();
}
DWORD RemoveScoped(const Keys& k){
 if(!validKeys(k))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;Tx t{s.h};if((e=t.Begin()))return e;
 bool exists=false;if((e=CheckSublayer(s.h,k,exists)))return e;if(!exists)return t.Commit();
 const GUID ids[]={k.block4,k.block6,k.permit4,k.permit6};for(const auto& id:ids)if((e=DeleteOwned(s.h,k,id)))return e;
 if((e=FwpmSubLayerDeleteByKey0(s.h,&k.sublayer)))return e;return t.Commit();
}
DWORD VerifyScoped(const Keys& k,bool permit,uint16_t family){
 if(!validKeys(k)||(permit&&family!=AF_INET&&family!=AF_INET6))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;
 bool exists=false;if((e=CheckSublayer(s.h,k,exists)))return e;if(!exists)return ERROR_NOT_FOUND;
 if((e=VerifyOne(s.h,k,k.block4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_BLOCK,1,true)))return e;
 if((e=VerifyOne(s.h,k,k.block6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_BLOCK,1,true)))return e;
 if((e=VerifyOne(s.h,k,k.permit4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,4,permit&&family==AF_INET)))return e;
 return VerifyOne(s.h,k,k.permit6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,4,permit&&family==AF_INET6);
}
namespace {
bool validTunnelKeys(const TunnelKeys& k){
 if(!validKeys(k.base)||!nonzero(k.tunnel4)||!nonzero(k.tunnel6)||IsEqualGUID(k.tunnel4,k.tunnel6))return false;
 const GUID* old[]={&k.base.sublayer,&k.base.block4,&k.base.block6,&k.base.permit4,&k.base.permit6};
 for(auto p:old)if(IsEqualGUID(*p,k.tunnel4)||IsEqualGUID(*p,k.tunnel6))return false;
 return true;
}
bool validInterface(const InterfaceIdentity* i){
 if(!i||!i->luid.Value||!nonzero(i->guid))return false;
 GUID g{};return ConvertInterfaceLuidToGuid(&i->luid,&g)==NO_ERROR&&IsEqualGUID(g,i->guid);
}
bool validPolicy(const TunnelKeys& k,const Endpoint* ep,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 if(!validTunnelKeys(k))return false;
 if((ep==nullptr)!=(physical==nullptr))return false;
 if(ep&&(!validEndpoint(*ep)||!validInterface(physical)))return false;
 if(tunnel&&!validInterface(tunnel))return false;
 if(physical&&tunnel&&physical->luid.Value==tunnel->luid.Value)return false;
 return true;
}
FWPM_FILTER_CONDITION0 InterfaceCondition(UINT64* luid){
 FWPM_FILTER_CONDITION0 c{};c.fieldKey=FWPM_CONDITION_IP_LOCAL_INTERFACE;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_UINT64;c.conditionValue.uint64=luid;return c;
}
DWORD EnsureSublayer(HANDLE h,const Keys& k){
 bool exists=false;DWORD e=CheckSublayer(h,k,exists);if(e||exists)return e;
 FWPM_SUBLAYER0 sl{};sl.subLayerKey=k.sublayer;sl.displayData.name=const_cast<wchar_t*>(owner);sl.flags=FWPM_SUBLAYER_FLAG_PERSISTENT;sl.weight=0x7fff;
 return FwpmSubLayerAdd0(h,&sl,nullptr);
}
DWORD DeleteTunnelFilters(HANDLE h,const TunnelKeys& k){
 const GUID ids[]={k.base.block4,k.base.block6,k.base.permit4,k.base.permit6,k.tunnel4,k.tunnel6};
 for(const auto& id:ids){DWORD e=DeleteOwned(h,k.base,id);if(e)return e;}
 return 0;
}
DWORD VerifyLuid(HANDLE h,const GUID& key,UINT64 expected){
 FWPM_FILTER0* f=nullptr;DWORD e=FwpmFilterGetByKey0(h,&key,&f);if(e)return e;
 bool ok=false;
 if(f)for(UINT32 j=0;j<f->numFilterConditions;j++){
  const auto& c=f->filterCondition[j];
  if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_LOCAL_INTERFACE)&&c.matchType==FWP_MATCH_EQUAL&&
   c.conditionValue.type==FWP_UINT64&&c.conditionValue.uint64&&*c.conditionValue.uint64==expected)ok=true;
 }
 if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));return ok?0:ERROR_INVALID_DATA;
}
}
DWORD ApplyTunnelPolicy(const TunnelKeys& k,const wchar_t* scope,const Endpoint* ep,
                        const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 if(!validPolicy(k,ep,physical,tunnel)||(scope&&!*scope))return ERROR_INVALID_PARAMETER;
 Blob scoped,allowed;DWORD e=0;
 if(scope&&(e=FwpmGetAppIdFromFileName0(scope,&scoped.p)))return e;
 if(ep){
  if((e=FwpmGetAppIdFromFileName0(ep->executable,&allowed.p)))return e;
  if(scope&&(scoped.p->size!=allowed.p->size||memcmp(scoped.p->data,allowed.p->data,scoped.p->size)))return ERROR_ACCESS_DENIED;
 }
 Session s;if((e=s.Open()))return e;Tx tx{s.h};if((e=tx.Begin()))return e;
 if((e=EnsureSublayer(s.h,k.base))||(e=DeleteTunnelFilters(s.h,k)))return e;
 FWPM_FILTER_CONDITION0 block{};if(scope)block=App(scoped.p);
 auto* blockConditions=scope?&block:nullptr;UINT32 blockCount=scope?1u:0u;
 if((e=Add(s.h,k.base,k.base.block4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_BLOCK,1,blockConditions,blockCount)))return e;
 if((e=Add(s.h,k.base,k.base.block6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_BLOCK,1,blockConditions,blockCount)))return e;
 if(ep){
  UINT64 physicalLuid=physical->luid.Value;
  FWPM_FILTER_CONDITION0 c[5]{};c[0]=App(allowed.p);c[1]=InterfaceCondition(&physicalLuid);
  c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[2].matchType=FWP_MATCH_EQUAL;
  FWP_BYTE_ARRAY16 ip6{};
  if(ep->family==AF_INET){c[2].conditionValue.type=FWP_UINT32;c[2].conditionValue.uint32=ntohl(ep->ipv4.S_un.S_addr);}
  else{memcpy(ip6.byteArray16,&ep->ipv6,16);c[2].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;c[2].conditionValue.byteArray16=&ip6;}
  c[3].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[3].matchType=FWP_MATCH_EQUAL;c[3].conditionValue.type=FWP_UINT16;c[3].conditionValue.uint16=ep->port;
  c[4].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[4].matchType=FWP_MATCH_EQUAL;c[4].conditionValue.type=FWP_UINT8;c[4].conditionValue.uint8=ep->protocol;
  e=ep->family==AF_INET?Add(s.h,k.base,k.base.permit4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,15,c,5):Add(s.h,k.base,k.base.permit6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,15,c,5);
  if(e)return e;
 }
 if(tunnel){
  UINT64 tunnelLuid=tunnel->luid.Value;
  FWPM_FILTER_CONDITION0 c[2]{};UINT32 n=0;
  if(scope)c[n++]=App(scoped.p);c[n++]=InterfaceCondition(&tunnelLuid);
  if((e=Add(s.h,k.base,k.tunnel4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,14,c,n)))return e;
  if((e=Add(s.h,k.base,k.tunnel6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,14,c,n)))return e;
 }
 return tx.Commit();
}
DWORD VerifyTunnelPolicy(const TunnelKeys& k,bool scoped,const Endpoint* ep,
                         const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 if(!validPolicy(k,ep,physical,tunnel))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;
 bool exists=false;if((e=CheckSublayer(s.h,k.base,exists)))return e;if(!exists)return ERROR_NOT_FOUND;
 if((e=VerifyOne(s.h,k.base,k.base.block4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_BLOCK,scoped?1:0,true)))return e;
 if((e=VerifyOne(s.h,k.base,k.base.block6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_BLOCK,scoped?1:0,true)))return e;
 bool p4=ep&&ep->family==AF_INET,p6=ep&&ep->family==AF_INET6;
 if((e=VerifyOne(s.h,k.base,k.base.permit4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,5,p4)))return e;
 if((e=VerifyOne(s.h,k.base,k.base.permit6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,5,p6)))return e;
 if(ep&&(e=VerifyLuid(s.h,p4?k.base.permit4:k.base.permit6,physical->luid.Value)))return e;
 if((e=VerifyOne(s.h,k.base,k.tunnel4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,scoped?2:1,tunnel!=nullptr)))return e;
 if((e=VerifyOne(s.h,k.base,k.tunnel6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,scoped?2:1,tunnel!=nullptr)))return e;
 if(tunnel&&((e=VerifyLuid(s.h,k.tunnel4,tunnel->luid.Value))||(e=VerifyLuid(s.h,k.tunnel6,tunnel->luid.Value))))return e;
 return 0;
}
DWORD RemoveTunnelPolicy(const TunnelKeys& k){
 if(!validTunnelKeys(k))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;Tx tx{s.h};if((e=tx.Begin()))return e;
 bool exists=false;if((e=CheckSublayer(s.h,k.base,exists)))return e;if(!exists)return tx.Commit();
 if((e=DeleteTunnelFilters(s.h,k)))return e;
 if((e=FwpmSubLayerDeleteByKey0(s.h,&k.base.sublayer)))return e;return tx.Commit();
}
}
