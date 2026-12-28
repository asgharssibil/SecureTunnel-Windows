#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <cstdint>
#include <netioapi.h>

// Persistent ALE outbound policy candidate. Not a complete system kill switch.
// Scope must be non-null: this implementation is deliberately limited to a
// single executable until global policy and boot-time behavior are qualified.
// All identifiers must be owned by the caller, generated once and journaled.
namespace st {
struct Keys { GUID sublayer; GUID block4; GUID block6; GUID permit4; GUID permit6; };
struct Endpoint {
    const wchar_t* executable;
    uint16_t family;       // AF_INET or AF_INET6
    uint8_t protocol;      // IPPROTO_TCP or IPPROTO_UDP
    uint16_t port;         // host byte order
    IN_ADDR ipv4;          // network byte order
    IN6_ADDR ipv6;
};
// Atomic transition: replace only existing rules in our dedicated sublayer.
// No endpoint (nullptr) means block both IP families for the scoped executable.
DWORD ApplyScoped(const Keys& keys,const wchar_t* scope,const Endpoint* allowed);
DWORD RemoveScoped(const Keys& keys);
DWORD VerifyScoped(const Keys& keys,bool expectPermit,uint16_t family);
// Native outbound policy candidate: persistent IPv4/IPv6 ALE rules.
// A null scope means all applications; use only in an isolated test VM
// with recovery available until global/boot-time policy is qualified.
struct TunnelKeys { Keys base; GUID tunnel4; GUID tunnel6; };
struct InterfaceIdentity { NET_LUID luid; GUID guid; };
DWORD ApplyTunnelPolicy(const TunnelKeys&,const wchar_t* scope,const Endpoint* endpoint,
                        const InterfaceIdentity* physical,const InterfaceIdentity* tunnel);
DWORD VerifyTunnelPolicy(const TunnelKeys&,const wchar_t* scope,const Endpoint* endpoint,
                         const InterfaceIdentity* physical,const InterfaceIdentity* tunnel);
DWORD RemoveTunnelPolicy(const TunnelKeys&);
// V2 scope remains mandatory; transport bits 1=TCP, 2=UDP.
struct DualTunnelKeys { TunnelKeys base; GUID udp4; GUID udp6; };
DWORD ApplyDualTunnelPolicy(const DualTunnelKeys&,const wchar_t*,const Endpoint*,UINT32,const InterfaceIdentity*,const InterfaceIdentity*);
DWORD VerifyDualTunnelPolicy(const DualTunnelKeys&,const wchar_t*,const Endpoint*,UINT32,const InterfaceIdentity*,const InterfaceIdentity*);
DWORD RemoveDualTunnelPolicy(const DualTunnelKeys&);
DWORD VerifyDualPolicyAbsent(const DualTunnelKeys&);
// Global ALE candidate, NOT complete packet/boot-time protection.
// Never apply on a non-isolated system before qualification and recovery.
DWORD ApplyGlobalALECandidate(const DualTunnelKeys&,const Endpoint*,UINT32,const InterfaceIdentity*,const InterfaceIdentity*);
DWORD VerifyGlobalALECandidate(const DualTunnelKeys&,const Endpoint*,UINT32,const InterfaceIdentity*,const InterfaceIdentity*);
// V3 combines ALE outbound authorization and inbound/outbound transport rules
// in one transaction. Each transport row has block, TCP, UDP, tunnel keys.
// No transport-layer app identity: ALE remains independently necessary.
// Candidate is intentionally not exported by the shipping bridge.
struct GlobalLayeredKeys { DualTunnelKeys ale; GUID transport[4][4]; };
DWORD ApplyGlobalLayeredCandidate(const GlobalLayeredKeys&,const Endpoint*,UINT32,const InterfaceIdentity*,const InterfaceIdentity*);
DWORD VerifyGlobalLayeredCandidate(const GlobalLayeredKeys&,const Endpoint*,UINT32,const InterfaceIdentity*,const InterfaceIdentity*);
DWORD RemoveGlobalLayeredCandidate(const GlobalLayeredKeys&);
DWORD VerifyGlobalLayeredAbsent(const GlobalLayeredKeys&);
}
namespace st {
DWORD StartRelayLease(const DualTunnelKeys&,const wchar_t*,const Endpoint&,UINT32,
                      const InterfaceIdentity&,const InterfaceIdentity*,UINT32,HANDLE*);
}
