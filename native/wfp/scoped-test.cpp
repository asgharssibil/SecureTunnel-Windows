// Development integration test. Never installs a global network block.
#include <windows.h>
#include <fwpmu.h>
#include <objbase.h>
#include <cstdio>
#pragma comment(lib,"fwpuclnt.lib")
#pragma comment(lib,"ole32.lib")
int wmain(){
 HANDLE engine=nullptr;
 FWPM_SESSION0 session{};
 session.flags=FWPM_SESSION_FLAG_DYNAMIC;
 DWORD rc=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&engine);
 if(rc){std::printf("WFP engine open failed: %lu\n",rc);return 1;}
 GUID sub{}, v4{}, v6{};
 FWP_BYTE_BLOB* app=nullptr;
 wchar_t path[MAX_PATH]{};
 if(!GetModuleFileNameW(nullptr,path,MAX_PATH)){FwpmEngineClose0(engine);return 2;}
 if(FAILED(CoCreateGuid(&sub))||FAILED(CoCreateGuid(&v4))||FAILED(CoCreateGuid(&v6))){FwpmEngineClose0(engine);return 3;}
 rc=FwpmGetAppIdFromFileName0(path,&app);
 if(rc){FwpmEngineClose0(engine);return 4;}
 bool transaction=false;
 rc=FwpmTransactionBegin0(engine,0);
 if(!rc){
   transaction=true;
   FWPM_SUBLAYER0 layer{};layer.subLayerKey=sub;layer.displayData.name=const_cast<wchar_t*>(L"SecureTunnel scoped CI test");layer.weight=0x7fff;
   rc=FwpmSubLayerAdd0(engine,&layer,nullptr);
 }
 FWPM_FILTER_CONDITION0 condition{};condition.fieldKey=FWPM_CONDITION_ALE_APP_ID;condition.matchType=FWP_MATCH_EQUAL;condition.conditionValue.type=FWP_BYTE_BLOB_TYPE;condition.conditionValue.byteBlob=app;
 const GUID keys[]={v4,v6};const GUID layers[]={FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWPM_LAYER_ALE_AUTH_CONNECT_V6};
 for(int i=0;!rc&&i<2;i++){
   FWPM_FILTER0 filter{};filter.filterKey=keys[i];filter.displayData.name=const_cast<wchar_t*>(L"SecureTunnel test process only");
   filter.layerKey=layers[i];filter.subLayerKey=sub;filter.weight.type=FWP_UINT8;filter.weight.uint8=15;
   filter.numFilterConditions=1;filter.filterCondition=&condition;filter.action.type=FWP_ACTION_BLOCK;
   rc=FwpmFilterAdd0(engine,&filter,nullptr,nullptr);
 }
 if(!rc){rc=FwpmTransactionCommit0(engine);if(!rc)transaction=false;}
 if(transaction)FwpmTransactionAbort0(engine);
 if(!rc){
   for(int i=0;i<2&&!rc;i++){
     FWPM_FILTER0* f=nullptr;rc=FwpmFilterGetByKey0(engine,&keys[i],&f);
     if(!rc&&(!f||f->action.type!=FWP_ACTION_BLOCK||f->numFilterConditions!=1))rc=ERROR_INVALID_DATA;
     if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));
   }
 }
 FwpmFreeMemory0(reinterpret_cast<void**>(&app));
 DWORD closeRc=FwpmEngineClose0(engine);
 if(rc||closeRc){std::printf("WFP scoped test failed: %lu / %lu\n",rc,closeRc);return 5;}
 std::puts("WFP scoped IPv4/IPv6 filter transaction and lookup succeeded; dynamic session closed.");
 return 0;
}
