#include "policy.h"
#include <cstring>
#include <cstdio>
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
// Use a deterministic 64-bit weight rather than a BFE-assigned range.
UINT64 ExactWeight(UINT8 range){return static_cast<UINT64>(range)<<60;}
DWORD Add(HANDLE h,const Keys& k,const GUID& id,const GUID& layer,FWP_ACTION_TYPE action,uint8_t weight,FWPM_FILTER_CONDITION0* c,uint32_t n,UINT32 flags=FWPM_FILTER_FLAG_PERSISTENT){
 FWPM_FILTER0 f{};f.filterKey=id;f.displayData.name=const_cast<wchar_t*>(owner);
 f.flags=flags;f.layerKey=layer;f.subLayerKey=k.sublayer;
 f.action.type=action;UINT64 exact=ExactWeight(weight);f.weight.type=FWP_UINT64;f.weight.uint64=&exact;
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
bool EqualCondition(const FWPM_FILTER_CONDITION0& a,const FWPM_FILTER_CONDITION0& b){
 if(!IsEqualGUID(a.fieldKey,b.fieldKey)||a.matchType!=b.matchType||a.conditionValue.type!=b.conditionValue.type)return false;
 const auto& x=a.conditionValue;const auto& y=b.conditionValue;
 switch(x.type){
 case FWP_UINT8:return x.uint8==y.uint8;
 case FWP_UINT16:return x.uint16==y.uint16;
 case FWP_UINT32:return x.uint32==y.uint32;
 case FWP_UINT64:return x.uint64&&y.uint64&&*x.uint64==*y.uint64;
 case FWP_BYTE_ARRAY16_TYPE:return x.byteArray16&&y.byteArray16&&memcmp(x.byteArray16->byteArray16,y.byteArray16->byteArray16,16)==0;
 case FWP_BYTE_BLOB_TYPE:return x.byteBlob&&y.byteBlob&&x.byteBlob->size==y.byteBlob->size&&
  x.byteBlob->data&&y.byteBlob->data&&memcmp(x.byteBlob->data,y.byteBlob->data,x.byteBlob->size)==0;
 default:return false;
 }
}
// Verify complete condition values, not just condition count. WFP may
// normalize the order of conditions, so compare a one-to-one set.
DWORD VerifyExact(HANDLE h,const Keys& k,const GUID& id,const GUID& layer,
 FWP_ACTION_TYPE action,UINT8 weight,const FWPM_FILTER_CONDITION0* conditions,UINT32 count,bool present,UINT32 flags=FWPM_FILTER_FLAG_PERSISTENT){
 FWPM_FILTER0* f=nullptr;DWORD e=FwpmFilterGetByKey0(h,&id,&f);
 if(!present&&e==FWP_E_FILTER_NOT_FOUND)return 0;
 if(e)return e;
 bool ok=present&&f&&count<=5&&IsEqualGUID(f->subLayerKey,k.sublayer)&&IsEqualGUID(f->layerKey,layer)&&
 f->displayData.name&&wcscmp(f->displayData.name,owner)==0&&f->action.type==action&&
 (f->flags&~FWPM_FILTER_FLAG_INDEXED)==flags&&
 f->weight.type==FWP_UINT64&&f->weight.uint64&&*f->weight.uint64==ExactWeight(weight)&&
 f->effectiveWeight.type==FWP_UINT64&&f->effectiveWeight.uint64&&*f->effectiveWeight.uint64==ExactWeight(weight)&&
 f->numFilterConditions==count&&(count==0||f->filterCondition);
 bool used[5]{};
 if(ok)for(UINT32 i=0;i<count;i++){
  bool found=false;
  for(UINT32 j=0;j<count;j++)if(!used[j]&&EqualCondition(f->filterCondition[j],conditions[i])){used[j]=true;found=true;break;}
  if(!found){ok=false;break;}
 }
 // Only non-secret metadata. No application paths or endpoint addresses.
#ifdef ST_WFP_TEST_DIAGNOSTICS
 if(!ok&&f)std::fprintf(stderr,"WFP readback mismatch: expected action=%u weight-range=%u conditions=%u; actual action=%u flags=0x%08x weight-type=%u effective-type=%u conditions=%u\n",
 static_cast<unsigned>(action),static_cast<unsigned>(weight),count,static_cast<unsigned>(f->action.type),f->flags,static_cast<unsigned>(f->weight.type),static_cast<unsigned>(f->effectiveWeight.type),f->numFilterConditions);
#endif
 if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));return ok?0:ERROR_INVALID_DATA;
}
void EndpointConditions(const Endpoint& ep,FWP_BYTE_BLOB* app,UINT64* physicalLuid,
 FWP_BYTE_ARRAY16& ip6,FWPM_FILTER_CONDITION0 (&c)[5]){
 c[0]=App(app);c[1]=InterfaceCondition(physicalLuid);
 c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[2].matchType=FWP_MATCH_EQUAL;
 if(ep.family==AF_INET){c[2].conditionValue.type=FWP_UINT32;c[2].conditionValue.uint32=ntohl(ep.ipv4.S_un.S_addr);}
 else{memcpy(ip6.byteArray16,&ep.ipv6,16);c[2].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;c[2].conditionValue.byteArray16=&ip6;}
 c[3].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[3].matchType=FWP_MATCH_EQUAL;c[3].conditionValue.type=FWP_UINT16;c[3].conditionValue.uint16=ep.port;
 c[4].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[4].matchType=FWP_MATCH_EQUAL;c[4].conditionValue.type=FWP_UINT8;c[4].conditionValue.uint8=ep.protocol;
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
  FWPM_FILTER_CONDITION0 c[5]{};FWP_BYTE_ARRAY16 ip6{};
  EndpointConditions(*ep,allowed.p,&physicalLuid,ip6,c);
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
DWORD VerifyTunnelPolicy(const TunnelKeys& k,const wchar_t* scope,const Endpoint* ep,
                         const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 if(!validPolicy(k,ep,physical,tunnel)||(scope&&!*scope))return ERROR_INVALID_PARAMETER;
 Blob scoped,allowed;DWORD e=0;
 if(scope&&(e=FwpmGetAppIdFromFileName0(scope,&scoped.p)))return e;
 if(ep){
  if((e=FwpmGetAppIdFromFileName0(ep->executable,&allowed.p)))return e;
  if(scope&&(scoped.p->size!=allowed.p->size||memcmp(scoped.p->data,allowed.p->data,scoped.p->size)))return ERROR_ACCESS_DENIED;
 }
 Session s;if((e=s.Open()))return e;
 // Keep the entire readback in a single read-only WFP transaction.
 Tx tx{s.h};e=FwpmTransactionBegin0(s.h,FWPM_TXN_READ_ONLY);if(e)return e;tx.pending=true;
 bool exists=false;if((e=CheckSublayer(s.h,k.base,exists)))return e;if(!exists)return ERROR_NOT_FOUND;
 FWPM_FILTER_CONDITION0 block{};if(scope)block=App(scoped.p);
 UINT32 blockCount=scope?1u:0u;
 if((e=VerifyExact(s.h,k.base,k.base.block4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_BLOCK,1,&block,blockCount,true)))return e;
 if((e=VerifyExact(s.h,k.base,k.base.block6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_BLOCK,1,&block,blockCount,true)))return e;
 bool p4=ep&&ep->family==AF_INET,p6=ep&&ep->family==AF_INET6;
 FWPM_FILTER_CONDITION0 endpoint[5]{};FWP_BYTE_ARRAY16 ip6{};UINT64 physicalLuid=0;
 if(ep){physicalLuid=physical->luid.Value;EndpointConditions(*ep,allowed.p,&physicalLuid,ip6,endpoint);}
 if((e=VerifyExact(s.h,k.base,k.base.permit4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,15,endpoint,5,p4)))return e;
 if((e=VerifyExact(s.h,k.base,k.base.permit6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,15,endpoint,5,p6)))return e;
 FWPM_FILTER_CONDITION0 tc[2]{};UINT32 n=0;UINT64 tunnelLuid=0;
 if(scope)tc[n++]=App(scoped.p);
 if(tunnel){tunnelLuid=tunnel->luid.Value;tc[n++]=InterfaceCondition(&tunnelLuid);}
 if((e=VerifyExact(s.h,k.base,k.tunnel4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,14,tc,n,tunnel!=nullptr)))return e;
 if((e=VerifyExact(s.h,k.base,k.tunnel6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,14,tc,n,tunnel!=nullptr)))return e;
 return tx.Commit();
}
DWORD RemoveTunnelPolicy(const TunnelKeys& k){
 if(!validTunnelKeys(k))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;Tx tx{s.h};if((e=tx.Begin()))return e;
 bool exists=false;if((e=CheckSublayer(s.h,k.base,exists)))return e;if(!exists)return tx.Commit();
 if((e=DeleteTunnelFilters(s.h,k)))return e;
 if((e=FwpmSubLayerDeleteByKey0(s.h,&k.base.sublayer)))return e;return tx.Commit();
}
// V2 extends the existing policy without changing the V1 journal/ABI.
// Both transport exceptions refer to exactly the same numeric server,
// interface, port and executable. Never permit a range of IP protocols.
namespace {
bool validDualKeys(const DualTunnelKeys& k){
 if(!validTunnelKeys(k.base)||!nonzero(k.udp4)||!nonzero(k.udp6)||IsEqualGUID(k.udp4,k.udp6))return false;
 const GUID* ids[]={&k.base.base.sublayer,&k.base.base.block4,&k.base.base.block6,&k.base.base.permit4,&k.base.base.permit6,&k.base.tunnel4,&k.base.tunnel6};
 for(auto id:ids)if(IsEqualGUID(*id,k.udp4)||IsEqualGUID(*id,k.udp6))return false;
 return true;
}
bool validDual(const DualTunnelKeys& k,const wchar_t* scope,const Endpoint* ep,UINT32 transports,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 if(!validDualKeys(k)||(scope&&!*scope)||transports>3||(ep==nullptr)!=(transports==0))return false;
 // Null scope is reserved for the separate global ALE candidate.
 return validPolicy(k.base,ep,physical,tunnel);
}
DWORD DeleteDual(HANDLE h,const DualTunnelKeys& k){
 DWORD e=DeleteTunnelFilters(h,k.base);if(e)return e;
 if((e=DeleteOwned(h,k.base.base,k.udp4)))return e;
 return DeleteOwned(h,k.base.base,k.udp6);
}
// Boot filters and BFE persistent filters cannot share a filter key or
// flag. Derive separate keys in the same journaled sublayer and include
// both in each transaction, verification and explicit removal.
GUID BootKey(const GlobalLayeredKeys& k, unsigned index){
 GUID id=k.ale.base.base.sublayer;
 id.Data1 ^= 0x53544200u + index;
 return id;
}
GUID LocalTcpKey(const GlobalLayeredKeys& k,unsigned index){
 GUID id=k.ale.base.base.sublayer;
 id.Data1 ^= 0x53544c00u + index;
 return id;
}
bool validLayeredKeys(const GlobalLayeredKeys& k){
 if(!validDualKeys(k.ale))return false;
 const GUID boot[]={BootKey(k,0),BootKey(k,1)};
 GUID local[6]{};
 const GUID* all[33]={&k.ale.base.base.sublayer,&k.ale.base.base.block4,&k.ale.base.base.block6,
  &k.ale.base.base.permit4,&k.ale.base.base.permit6,&k.ale.base.tunnel4,&k.ale.base.tunnel6,&k.ale.udp4,&k.ale.udp6};
 unsigned n=9;all[n++]=&boot[0];all[n++]=&boot[1];
 for(unsigned i=0;i<6;++i){local[i]=LocalTcpKey(k,i);all[n++]=&local[i];}
 for(const auto& row:k.transport)for(const auto& id:row)all[n++]=&id;
 for(unsigned i=0;i<n;i++){if(!nonzero(*all[i]))return false;for(unsigned j=0;j<i;j++)if(IsEqualGUID(*all[i],*all[j]))return false;}
 return true;
}
DWORD DeleteTransport(HANDLE h,const GlobalLayeredKeys& k){
 for(unsigned i=0;i<6;++i){DWORD e=DeleteOwned(h,k.ale.base.base,LocalTcpKey(k,i));if(e)return e;}
 for(unsigned i=0;i<2;++i){DWORD e=DeleteOwned(h,k.ale.base.base,BootKey(k,i));if(e)return e;}
 for(const auto& row:k.transport)for(const auto& id:row){DWORD e=DeleteOwned(h,k.ale.base.base,id);if(e)return e;}
 return 0;
}
DWORD DualPolicy(const DualTunnelKeys& k,const wchar_t* scope,const Endpoint* ep,UINT32 transports,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel,bool verify,const GlobalLayeredKeys* layered=nullptr){
 if(!validDual(k,scope,ep,transports,physical,tunnel))return ERROR_INVALID_PARAMETER;
 if(layered&&(scope||!validLayeredKeys(*layered)))return ERROR_INVALID_PARAMETER;
 const auto& base=k.base.base;
 Blob scoped,allowed;DWORD e=0;if(scope&&(e=FwpmGetAppIdFromFileName0(scope,&scoped.p)))return e;
 if(ep){
  if((e=FwpmGetAppIdFromFileName0(ep->executable,&allowed.p)))return e;
  if(scope&&(scoped.p->size!=allowed.p->size||memcmp(scoped.p->data,allowed.p->data,scoped.p->size)))return ERROR_ACCESS_DENIED;
 }
 Session s;if((e=s.Open()))return e;
 Tx tx{s.h};
 if(verify){
  e=FwpmTransactionBegin0(s.h,FWPM_TXN_READ_ONLY);if(e)return e;tx.pending=true;
  bool exists=false;if((e=CheckSublayer(s.h,base,exists)))return e;if(!exists)return ERROR_NOT_FOUND;
 }else{
  if((e=tx.Begin()))return e;
  if((e=EnsureSublayer(s.h,base))||(e=DeleteDual(s.h,k)))return e;
  if(layered&&(e=DeleteTransport(s.h,*layered)))return e;
 }
 auto rule=[&](const GUID& id,const GUID& layer,FWP_ACTION_TYPE action,UINT8 weight,FWPM_FILTER_CONDITION0* c,UINT32 n,bool present)->DWORD{
  if(verify)return VerifyExact(s.h,base,id,layer,action,weight,c,n,present);
  if(!present)return 0;
  return Add(s.h,base,id,layer,action,weight,c,n);
 };
 FWPM_FILTER_CONDITION0 app{};if(scope)app=App(scoped.p);
 UINT32 blockCount=scope?1u:0u;
 if((e=rule(base.block4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_BLOCK,1,&app,blockCount,true)))return e;
 if((e=rule(base.block6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_BLOCK,1,&app,blockCount,true)))return e;
 for(UINT32 bit=1;bit<=2;bit*=2){
  bool active=ep&&(transports&bit)!=0;
  FWPM_FILTER_CONDITION0 c[5]{};FWP_BYTE_ARRAY16 ip6{};UINT64 luid=0;
  if(active){
   Endpoint copy=*ep;copy.protocol=bit==1?IPPROTO_TCP:IPPROTO_UDP;
   luid=physical->luid.Value;EndpointConditions(copy,allowed.p,&luid,ip6,c);
  }
  const GUID& id4=bit==1?base.permit4:k.udp4;
  const GUID& id6=bit==1?base.permit6:k.udp6;
  if((e=rule(id4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,15,c,5,active&&ep->family==AF_INET)))return e;
  if((e=rule(id6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,15,c,5,active&&ep->family==AF_INET6)))return e;
 }
 FWPM_FILTER_CONDITION0 tc[2]{};UINT32 count=0;UINT64 tl=0;
 if(scope)tc[count++]=app;
 if(tunnel){tl=tunnel->luid.Value;tc[count++]=InterfaceCondition(&tl);}
 if((e=rule(k.base.tunnel4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,14,tc,count,tunnel!=nullptr)))return e;
 if((e=rule(k.base.tunnel6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_PERMIT,14,tc,count,tunnel!=nullptr)))return e;
 if(layered){
  for(unsigned i=0;i<2;++i){
   const auto& layer=i?FWPM_LAYER_OUTBOUND_IPPACKET_V6:FWPM_LAYER_OUTBOUND_IPPACKET_V4;
   auto key=BootKey(*layered,i);
   e=verify?VerifyExact(s.h,base,key,layer,FWP_ACTION_BLOCK,1,nullptr,0,true,FWPM_FILTER_FLAG_BOOTTIME):
            Add(s.h,base,key,layer,FWP_ACTION_BLOCK,1,nullptr,0,FWPM_FILTER_FLAG_BOOTTIME);
   if(e)return e;
  }
  // While the tunnel is committed, allow local TCP IPC such as the
  // socket pair used by threaded name resolvers. Require both the WFP
  // loopback flag and an exact loopback peer address. This is not a
  // bypass for LAN peers or traffic forwarded from a guest interface.
  const GUID* localLayers[]={&FWPM_LAYER_ALE_AUTH_CONNECT_V4,&FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    &FWPM_LAYER_OUTBOUND_TRANSPORT_V4,&FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
    &FWPM_LAYER_INBOUND_TRANSPORT_V4,&FWPM_LAYER_INBOUND_TRANSPORT_V6};
  for(unsigned i=0;i<6;++i){
   FWPM_FILTER_CONDITION0 c[3]{};
   c[0].fieldKey=FWPM_CONDITION_FLAGS;c[0].matchType=FWP_MATCH_FLAGS_ALL_SET;
   c[0].conditionValue.type=FWP_UINT32;c[0].conditionValue.uint32=FWP_CONDITION_FLAG_IS_LOOPBACK;
   c[1].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[1].matchType=FWP_MATCH_EQUAL;
   c[1].conditionValue.type=FWP_UINT8;c[1].conditionValue.uint8=IPPROTO_TCP;
   c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[2].matchType=FWP_MATCH_EQUAL;
   FWP_BYTE_ARRAY16 loop6{};loop6.byteArray16[15]=1;
   if(i%2){c[2].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;c[2].conditionValue.byteArray16=&loop6;}
   else{c[2].conditionValue.type=FWP_UINT32;c[2].conditionValue.uint32=0x7f000001;}
   if((e=rule(LocalTcpKey(*layered,i),*localLayers[i],FWP_ACTION_PERMIT,12,c,3,tunnel!=nullptr)))return e;
  }
  // Transport-layer rules also cover packets of already-established flows.
  // Microsoft's layer-specific condition table permits remote IP/port,
  // protocol and local interface at these four layers, but NOT ALE_APP_ID.
  // Never authorize an unconstrained physical interface or protocol range.
  const GUID* layers[]={&FWPM_LAYER_OUTBOUND_TRANSPORT_V4,&FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
                        &FWPM_LAYER_INBOUND_TRANSPORT_V4,&FWPM_LAYER_INBOUND_TRANSPORT_V6};
  for(unsigned i=0;i<4;i++){
   const auto& ids=layered->transport[i];const auto& layer=*layers[i];
   const uint16_t family=(i%2==0)?AF_INET:AF_INET6;
   if((e=rule(ids[0],layer,FWP_ACTION_BLOCK,1,nullptr,0,true)))return e;
   for(UINT32 bit=1;bit<=2;bit*=2){
    bool active=ep&&ep->family==family&&(transports&bit)!=0;
    FWPM_FILTER_CONDITION0 c[5]{};FWP_BYTE_ARRAY16 ip6{};UINT64 luid=0;
    if(active){
     Endpoint copy=*ep;copy.protocol=bit==1?IPPROTO_TCP:IPPROTO_UDP;
     luid=physical->luid.Value;EndpointConditions(copy,allowed.p,&luid,ip6,c);
    }
    // Skip only ALE_APP_ID. Four exact transport conditions remain.
    if((e=rule(ids[bit],layer,FWP_ACTION_PERMIT,15,c+1,4,active)))return e;
   }
   UINT64 tunnelLuid=tunnel?tunnel->luid.Value:0;
   auto condition=InterfaceCondition(&tunnelLuid);
   if((e=rule(ids[3],layer,FWP_ACTION_PERMIT,14,&condition,1,tunnel!=nullptr)))return e;
  }
 }
 return tx.Commit();
}
}
DWORD ApplyDualTunnelPolicy(const DualTunnelKeys& k,const wchar_t* scope,const Endpoint* ep,UINT32 transports,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 if(!scope||!*scope)return ERROR_INVALID_PARAMETER;
 return DualPolicy(k,scope,ep,transports,physical,tunnel,false);
}
DWORD VerifyDualTunnelPolicy(const DualTunnelKeys& k,const wchar_t* scope,const Endpoint* ep,UINT32 transports,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 if(!scope||!*scope)return ERROR_INVALID_PARAMETER;
 return DualPolicy(k,scope,ep,transports,physical,tunnel,true);
}
DWORD RemoveDualTunnelPolicy(const DualTunnelKeys& k){
 if(!validDualKeys(k))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;Tx tx{s.h};if((e=tx.Begin()))return e;
 bool exists=false;if((e=CheckSublayer(s.h,k.base.base,exists)))return e;if(!exists)return tx.Commit();
 if((e=DeleteDual(s.h,k)))return e;
 if((e=FwpmSubLayerDeleteByKey0(s.h,&k.base.base.sublayer)))return e;
 return tx.Commit();
}

// Read-only absence verification for the exact journaled policy keys.
DWORD VerifyDualPolicyAbsent(const DualTunnelKeys& k){
 if(!validDualKeys(k))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;
 Tx tx{s.h};e=FwpmTransactionBegin0(s.h,FWPM_TXN_READ_ONLY);if(e)return e;tx.pending=true;
 bool exists=false;if((e=CheckSublayer(s.h,k.base.base,exists)))return e;if(exists)return ERROR_ALREADY_EXISTS;
 const GUID* ids[]={&k.base.base.block4,&k.base.base.block6,&k.base.base.permit4,&k.base.base.permit6,&k.base.tunnel4,&k.base.tunnel6,&k.udp4,&k.udp6};
 for(auto id:ids){
  FWPM_FILTER0* f=nullptr;e=FwpmFilterGetByKey0(s.h,id,&f);
  if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));
  if(e!=FWP_E_FILTER_NOT_FOUND)return e?e:ERROR_ALREADY_EXISTS;
 }
 return tx.Commit();
}

// Separate global ALE candidate; never called by SCM or the hosted CI.
DWORD ApplyGlobalALECandidate(const DualTunnelKeys& k,const Endpoint* ep,UINT32 transports,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 return DualPolicy(k,nullptr,ep,transports,physical,tunnel,false);
}
DWORD VerifyGlobalALECandidate(const DualTunnelKeys& k,const Endpoint* ep,UINT32 transports,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 return DualPolicy(k,nullptr,ep,transports,physical,tunnel,true);
}

DWORD ApplyGlobalLayeredCandidate(const GlobalLayeredKeys& k,const Endpoint* ep,UINT32 transports,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 return DualPolicy(k.ale,nullptr,ep,transports,physical,tunnel,false,&k);
}
DWORD VerifyGlobalLayeredCandidate(const GlobalLayeredKeys& k,const Endpoint* ep,UINT32 transports,const InterfaceIdentity* physical,const InterfaceIdentity* tunnel){
 return DualPolicy(k.ale,nullptr,ep,transports,physical,tunnel,true,&k);
}
DWORD RemoveGlobalLayeredCandidate(const GlobalLayeredKeys& k){
 if(!validLayeredKeys(k))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;Tx tx{s.h};if((e=tx.Begin()))return e;
 bool exists=false;if((e=CheckSublayer(s.h,k.ale.base.base,exists)))return e;
 if(!exists)return tx.Commit();
 if((e=DeleteTransport(s.h,k))||(e=DeleteDual(s.h,k.ale)))return e;
 if((e=FwpmSubLayerDeleteByKey0(s.h,&k.ale.base.base.sublayer)))return e;
 return tx.Commit();
}
DWORD VerifyGlobalLayeredAbsent(const GlobalLayeredKeys& k){
 if(!validLayeredKeys(k))return ERROR_INVALID_PARAMETER;
 Session s;DWORD e=s.Open();if(e)return e;Tx tx{s.h};
 e=FwpmTransactionBegin0(s.h,FWPM_TXN_READ_ONLY);if(e)return e;tx.pending=true;
 bool exists=false;if((e=CheckSublayer(s.h,k.ale.base.base,exists)))return e;if(exists)return ERROR_ALREADY_EXISTS;
 const auto& a=k.ale;
 const GUID* ids[]={&a.base.base.block4,&a.base.base.block6,&a.base.base.permit4,&a.base.base.permit6,&a.base.tunnel4,&a.base.tunnel6,&a.udp4,&a.udp6};
 auto absent=[&](const GUID& id)->DWORD{
  FWPM_FILTER0* f=nullptr;DWORD code=FwpmFilterGetByKey0(s.h,&id,&f);
  if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));
  return code==FWP_E_FILTER_NOT_FOUND?0:(code?code:ERROR_ALREADY_EXISTS);
 };
 for(auto id:ids)if((e=absent(*id)))return e;
 for(unsigned i=0;i<2;++i)if((e=absent(BootKey(k,i))))return e;
 for(unsigned i=0;i<6;++i)if((e=absent(LocalTcpKey(k,i))))return e;
 for(const auto& row:k.transport)for(const auto& id:row)if((e=absent(id)))return e;
 return tx.Commit();
}
}

// A locked Windows host may still carry an isolated guest session.
// Keep every additional allow in a dynamic session on the existing
// installation sublayer. Closing the owner process drops the whole lease.
namespace st {
DWORD StartRelayLease(const DualTunnelKeys& k, const wchar_t* helper, const Endpoint& peer,
                      UINT32 transports, const InterfaceIdentity& physical,
                      const InterfaceIdentity* lan, UINT32 checkPort, HANDLE* output) {
 if(!output||!helper||!*helper||!validDual(k,nullptr,&peer,transports,&physical,nullptr))return ERROR_INVALID_PARAMETER;
 *output=nullptr;
 bool dns=lan==nullptr;
 if(dns){
  if(checkPort||transports!=1||peer.family!=AF_INET||ntohl(peer.ipv4.S_un.S_addr)!=0x01010101||peer.port!=443)return ERROR_INVALID_PARAMETER;
 }else if(!validInterface(lan)||checkPort<1024||checkPort>65535)return ERROR_INVALID_PARAMETER;
 Session s;
 FWPM_SESSION0 params{};params.flags=FWPM_SESSION_FLAG_DYNAMIC;params.txnWaitTimeoutInMSec=5000;
 DWORD e=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&params,&s.h);if(e)return e;
 Blob app,client;
 if((e=FwpmGetAppIdFromFileName0(peer.executable,&app.p))||
    (e=FwpmGetAppIdFromFileName0(helper,&client.p)))return e;
 Tx tx{s.h};if((e=tx.Begin()))return e;
 const auto& base=k.base.base;
 bool exists=false;if((e=CheckSublayer(s.h,base,exists)))return e;if(!exists)return ERROR_NOT_FOUND;
 // Never create a persistent grant or a grant in an unrelated sublayer.
 if((e=VerifyExact(s.h,base,base.block4,FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_BLOCK,1,nullptr,0,true))||
    (e=VerifyExact(s.h,base,base.block6,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_BLOCK,1,nullptr,0,true)))return e;
 auto permit=[&](const GUID& layer,FWPM_FILTER_CONDITION0* conditions,UINT32 count)->DWORD{
  FWPM_FILTER0 filter{};filter.layerKey=layer;filter.subLayerKey=base.sublayer;
  filter.displayData.name=const_cast<wchar_t*>(L"SecureTunnel temporary isolated relay");
  filter.action.type=FWP_ACTION_PERMIT;
  UINT64 priority=ExactWeight(13);filter.weight.type=FWP_UINT64;filter.weight.uint64=&priority;
  filter.numFilterConditions=count;filter.filterCondition=conditions;
  return FwpmFilterAdd0(s.h,&filter,nullptr,nullptr);
 };
 const bool v4=peer.family==AF_INET;
 for(UINT32 bit=1;bit<=2;bit*=2)if(transports&bit){
  Endpoint copy=peer;copy.protocol=bit==1?IPPROTO_TCP:IPPROTO_UDP;
  FWPM_FILTER_CONDITION0 c[5]{};FWP_BYTE_ARRAY16 ip6{};UINT64 luid=physical.luid.Value;
  EndpointConditions(copy,app.p,&luid,ip6,c);
  if((e=permit(v4?FWPM_LAYER_ALE_AUTH_CONNECT_V4:FWPM_LAYER_ALE_AUTH_CONNECT_V6,c,5))||
     (e=permit(v4?FWPM_LAYER_OUTBOUND_TRANSPORT_V4:FWPM_LAYER_OUTBOUND_TRANSPORT_V6,c+1,4))||
     (e=permit(v4?FWPM_LAYER_INBOUND_TRANSPORT_V4:FWPM_LAYER_INBOUND_TRANSPORT_V6,c+1,4)))return e;
 }
 if(!dns){
  auto field=[](const GUID& key,FWP_DATA_TYPE type,UINT32 value){
   FWPM_FILTER_CONDITION0 c{};c.fieldKey=key;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=type;
   if(type==FWP_UINT8)c.conditionValue.uint8=static_cast<UINT8>(value);
   else if(type==FWP_UINT16)c.conditionValue.uint16=static_cast<UINT16>(value);
   else c.conditionValue.uint32=value;
   return c;
  };
  auto tcp=field(FWPM_CONDITION_IP_PROTOCOL,FWP_UINT8,IPPROTO_TCP);
  UINT64 local=lan->luid.Value;
  FWPM_FILTER_CONDITION0 incoming[]={tcp,InterfaceCondition(&local),
    field(FWPM_CONDITION_IP_LOCAL_ADDRESS,FWP_UINT32,0x0a4d0001),
    field(FWPM_CONDITION_IP_REMOTE_ADDRESS,FWP_UINT32,0x0a4d0002),
    field(FWPM_CONDITION_IP_LOCAL_PORT,FWP_UINT16,7890)};
  if((e=permit(FWPM_LAYER_INBOUND_TRANSPORT_V4,incoming,5))||
     (e=permit(FWPM_LAYER_OUTBOUND_TRANSPORT_V4,incoming,5)))return e;
  // Only the helper can originate the IPv4 loopback health check.
  FWPM_FILTER_CONDITION0 loop[]={App(client.p),tcp,
    field(FWPM_CONDITION_IP_REMOTE_ADDRESS,FWP_UINT32,0x7f000001),
    field(FWPM_CONDITION_IP_REMOTE_PORT,FWP_UINT16,checkPort)};
  if((e=permit(FWPM_LAYER_ALE_AUTH_CONNECT_V4,loop,4)))return e;
  for(unsigned side=0;side<2;side++){
   if(side)loop[3].fieldKey=FWPM_CONDITION_IP_LOCAL_PORT;
   if((e=permit(FWPM_LAYER_INBOUND_TRANSPORT_V4,loop+1,3))||
      (e=permit(FWPM_LAYER_OUTBOUND_TRANSPORT_V4,loop+1,3)))return e;
  }
 }
 if((e=tx.Commit()))return e;
 *output=s.h;s.h=nullptr;
 return 0;
}
}
