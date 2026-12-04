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
 std::puts("Global ALE candidate: invalid inputs and null scoped entry rejected; NO global policy installed");
 return 0;
}
