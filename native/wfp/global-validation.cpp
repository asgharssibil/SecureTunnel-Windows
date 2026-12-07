#include "policy.h"
#include <objbase.h>
#include <cstdio>
#pragma comment(lib,"ole32.lib")
int main(){
 st::DualTunnelKeys k{};
 // Invalid identifiers must fail before opening a WFP transaction.
 if(st::ApplyGlobalALECandidate(k,nullptr,0,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 1;
 if(st::VerifyGlobalALECandidate(k,nullptr,0,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 2;
 GUID* ids[]={&k.base.base.sublayer,&k.base.base.block4,&k.base.base.block6,&k.base.base.permit4,&k.base.base.permit6,&k.base.tunnel4,&k.base.tunnel6,&k.udp4,&k.udp6};
 for(auto id:ids)if(FAILED(CoCreateGuid(id)))return 3;
 // No valid global policy is ever applied on a hosted CI runner.
 if(st::ApplyGlobalALECandidate(k,nullptr,3,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 4;
 if(st::ApplyDualTunnelPolicy(k,nullptr,nullptr,0,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 5;
 if(st::VerifyDualTunnelPolicy(k,nullptr,nullptr,0,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 6;
 st::GlobalLayeredKeys layered{};layered.ale=k;
 if(st::ApplyGlobalLayeredCandidate(layered,nullptr,0,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 7;
 if(st::VerifyGlobalLayeredCandidate(layered,nullptr,0,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 8;
 if(st::RemoveGlobalLayeredCandidate(layered)!=ERROR_INVALID_PARAMETER)return 9;
 if(st::VerifyGlobalLayeredAbsent(layered)!=ERROR_INVALID_PARAMETER)return 10;
 for(auto& row:layered.transport)for(auto& id:row)if(FAILED(CoCreateGuid(&id)))return 11;
 // Reject a cross-layer key alias and invalid transport mask, even with
 // otherwise valid unique IDs. Never apply a valid global rule on CI.
 GUID saved=layered.transport[3][3];layered.transport[3][3]=layered.ale.base.base.block4;
 if(st::ApplyGlobalLayeredCandidate(layered,nullptr,0,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 12;
 layered.transport[3][3]=saved;
 if(st::ApplyGlobalLayeredCandidate(layered,nullptr,3,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 13;
 if(st::VerifyGlobalLayeredCandidate(layered,nullptr,4,nullptr,nullptr)!=ERROR_INVALID_PARAMETER)return 14;
 std::puts("Global ALE and layered transport candidates: invalid inputs rejected; NO global policy installed");
 return 0;
}
