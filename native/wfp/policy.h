#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <cstdint>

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
}
