#include "policy.h"
#include <type_traits>

// Narrow, x64 Windows ABI. Scoped entry points require executable scope.
// The distinct global ALE candidate remains unexported and is not used by SCM.
// No file or network path is accepted from unprivileged IPC.
static_assert(sizeof(st::TunnelKeys)==112,"unexpected GUID layout");
static_assert(sizeof(st::InterfaceIdentity)==24,"unexpected interface layout");
static DWORD BuildEndpoint(const wchar_t* scope,const wchar_t* ip,UINT32 port,
                           UINT32 protocol,st::Endpoint& ep){
 if(!scope||!*scope||!ip||!*ip||port==0||port>65535||
    (protocol!=IPPROTO_TCP&&protocol!=IPPROTO_UDP))return ERROR_INVALID_PARAMETER;
 ep.executable=scope;ep.port=static_cast<uint16_t>(port);ep.protocol=static_cast<uint8_t>(protocol);
 if(InetPtonW(AF_INET,ip,&ep.ipv4)==1){ep.family=AF_INET;return 0;}
 if(InetPtonW(AF_INET6,ip,&ep.ipv6)==1){ep.family=AF_INET6;return 0;}
 return ERROR_INVALID_PARAMETER;
}
extern "C" __declspec(dllexport) DWORD WINAPI STApplyScopedV1(
 const st::TunnelKeys* keys,const wchar_t* scope,const wchar_t* ip,
 UINT32 port,UINT32 protocol,const st::InterfaceIdentity* physical,
 const st::InterfaceIdentity* tunnel){
 if(!keys||!scope||!*scope)return ERROR_INVALID_PARAMETER;
 st::Endpoint ep{};if(ip){DWORD e=BuildEndpoint(scope,ip,port,protocol,ep);if(e)return e;}
 return st::ApplyTunnelPolicy(*keys,scope,ip?&ep:nullptr,physical,tunnel);
}
extern "C" __declspec(dllexport) DWORD WINAPI STVerifyScopedV1(
 const st::TunnelKeys* keys,const wchar_t* scope,const wchar_t* ip,
 UINT32 port,UINT32 protocol,const st::InterfaceIdentity* physical,
 const st::InterfaceIdentity* tunnel){
 if(!keys||!scope||!*scope)return ERROR_INVALID_PARAMETER;
 st::Endpoint ep{};if(ip){DWORD e=BuildEndpoint(scope,ip,port,protocol,ep);if(e)return e;}
 return st::VerifyTunnelPolicy(*keys,scope,ip?&ep:nullptr,physical,tunnel);
}
extern "C" __declspec(dllexport) DWORD WINAPI STRemoveScopedV1(const st::TunnelKeys* keys){
 return keys?st::RemoveTunnelPolicy(*keys):ERROR_INVALID_PARAMETER;
}

static_assert(sizeof(st::DualTunnelKeys)==144,"unexpected V2 GUID layout");
extern "C" __declspec(dllexport) DWORD WINAPI STApplyScopedV2(
 const st::DualTunnelKeys* k,const wchar_t* scope,const wchar_t* ip,UINT32 port,
 UINT32 transports,const st::InterfaceIdentity* physical,const st::InterfaceIdentity* tunnel){
 if(!k||!scope||!*scope||transports>3)return ERROR_INVALID_PARAMETER;
 st::Endpoint ep{};
 if(ip){DWORD e=BuildEndpoint(scope,ip,port,(transports&1)?IPPROTO_TCP:IPPROTO_UDP,ep);if(e)return e;}
 return st::ApplyDualTunnelPolicy(*k,scope,ip?&ep:nullptr,transports,physical,tunnel);
}
extern "C" __declspec(dllexport) DWORD WINAPI STVerifyScopedV2(
 const st::DualTunnelKeys* k,const wchar_t* scope,const wchar_t* ip,UINT32 port,
 UINT32 transports,const st::InterfaceIdentity* physical,const st::InterfaceIdentity* tunnel){
 if(!k||!scope||!*scope||transports>3)return ERROR_INVALID_PARAMETER;
 st::Endpoint ep{};
 if(ip){DWORD e=BuildEndpoint(scope,ip,port,(transports&1)?IPPROTO_TCP:IPPROTO_UDP,ep);if(e)return e;}
 return st::VerifyDualTunnelPolicy(*k,scope,ip?&ep:nullptr,transports,physical,tunnel);
}
extern "C" __declspec(dllexport) DWORD WINAPI STRemoveScopedV2(const st::DualTunnelKeys* k){
 return k?st::RemoveDualTunnelPolicy(*k):ERROR_INVALID_PARAMETER;
}

extern "C" __declspec(dllexport) DWORD WINAPI STVerifyScopedAbsentV2(const st::DualTunnelKeys* k){
 return k?st::VerifyDualPolicyAbsent(*k):ERROR_INVALID_PARAMETER;
}

// V3 has a separate ABI. Derive stable transport IDs from the random,
// protected installation sublayer. All 25 IDs are checked for collisions.
static st::GlobalLayeredKeys Layered(const st::DualTunnelKeys& base){
 st::GlobalLayeredKeys keys{};
 keys.ale=base;
 unsigned index=0;
 for(auto& row:keys.transport)for(auto& id:row){
  id=base.base.base.sublayer;
  id.Data1 ^= 0x53540000u + (++index);
 }
 return keys;
}
static DWORD Global(bool verify,const st::DualTunnelKeys* k,const wchar_t* worker,
 const wchar_t* ip,UINT32 port,UINT32 transports,const st::InterfaceIdentity* physical,
 const st::InterfaceIdentity* tunnel){
 if(!k||!worker||!*worker||transports>3||(!ip&&(port||transports||physical||tunnel)))return ERROR_INVALID_PARAMETER;
 st::Endpoint ep{};
 if(ip){
  DWORD e=BuildEndpoint(worker,ip,port,(transports&1)?IPPROTO_TCP:IPPROTO_UDP,ep);
  if(e)return e;
 }
 auto keys=Layered(*k);
 return verify?st::VerifyGlobalLayeredCandidate(keys,ip?&ep:nullptr,transports,physical,tunnel):
               st::ApplyGlobalLayeredCandidate(keys,ip?&ep:nullptr,transports,physical,tunnel);
}
extern "C" __declspec(dllexport) DWORD WINAPI STApplyGlobalV3(const st::DualTunnelKeys* k,const wchar_t* worker,const wchar_t* ip,UINT32 port,UINT32 transports,const st::InterfaceIdentity* physical,const st::InterfaceIdentity* tunnel){
 return Global(false,k,worker,ip,port,transports,physical,tunnel);
}
extern "C" __declspec(dllexport) DWORD WINAPI STVerifyGlobalV3(const st::DualTunnelKeys* k,const wchar_t* worker,const wchar_t* ip,UINT32 port,UINT32 transports,const st::InterfaceIdentity* physical,const st::InterfaceIdentity* tunnel){
 return Global(true,k,worker,ip,port,transports,physical,tunnel);
}
extern "C" __declspec(dllexport) DWORD WINAPI STRemoveGlobalV3(const st::DualTunnelKeys* k){
 return k?st::RemoveGlobalLayeredCandidate(Layered(*k)):ERROR_INVALID_PARAMETER;
}
extern "C" __declspec(dllexport) DWORD WINAPI STVerifyGlobalAbsentV3(const st::DualTunnelKeys* k){
 return k?st::VerifyGlobalLayeredAbsent(Layered(*k)):ERROR_INVALID_PARAMETER;
}

extern "C" __declspec(dllexport) DWORD WINAPI STLeaseRelayV1(
 const st::DualTunnelKeys* keys,const wchar_t* helper,const wchar_t* relay,
 const wchar_t* ip,UINT32 port,UINT32 transports,const st::InterfaceIdentity* physical,
 const st::InterfaceIdentity* lan,UINT32 probe,HANDLE* result){
 if(!keys||!ip||!physical||!result)return ERROR_INVALID_PARAMETER;
 st::Endpoint ep{};
 DWORD e=BuildEndpoint(lan?relay:helper,ip,port,(transports&1)?IPPROTO_TCP:IPPROTO_UDP,ep);
 if(e)return e;
 return st::StartRelayLease(*keys,helper,ep,transports,*physical,lan,probe,result);
}
