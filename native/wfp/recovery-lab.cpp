// Isolated lab harness. Default build is scoped ONLY. A separate explicit
// compile-time opt-in is required for a global ALE experiment. This is not
// a shipping service or a full packet/boot-time kill switch qualification.
#include "policy.h"
#include <objbase.h>
#include <cstdio>
#include <string>
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"advapi32.lib")
struct Handle {
 HANDLE h=nullptr;
 explicit Handle(HANDLE v=nullptr):h(v){}
 ~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
 bool ok()const{return h&&h!=INVALID_HANDLE_VALUE;}
 Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
};
#ifdef ST_ISOLATED_LAYERED_LAB
struct Journal { DWORD magic;DWORD version;st::GlobalLayeredKeys keys; };
constexpr DWORD Magic=0x53544c33; // separate V3 journal; never reinterpret V1
constexpr unsigned KeyCount=25;
#else
struct Journal { DWORD magic;DWORD version;st::DualTunnelKeys keys; };
constexpr DWORD Magic=0x53544c42; // STLB
constexpr unsigned KeyCount=9;
#endif
static GUID* keys(Journal& j,unsigned i){
#ifdef ST_ISOLATED_LAYERED_LAB
 if(i>=9)return &j.keys.transport[(i-9)/4][(i-9)%4];
 auto& k=j.keys.ale;
#else
 auto& k=j.keys;
#endif
 GUID* a[]={&k.base.base.sublayer,&k.base.base.block4,&k.base.base.block6,&k.base.base.permit4,&k.base.base.permit6,&k.base.tunnel4,&k.base.tunnel6,&k.udp4,&k.udp6};
 return a[i];
}
static bool valid(Journal& j){
 if(j.magic!=Magic||j.version!=1)return false;
 GUID zero{};
 for(unsigned i=0;i<KeyCount;i++){
  if(IsEqualGUID(*keys(j,i),zero))return false;
  for(unsigned n=0;n<i;n++)if(IsEqualGUID(*keys(j,i),*keys(j,n)))return false;
 }return true;
}
static bool safeFile(HANDLE h){
 BY_HANDLE_FILE_INFORMATION i{};
 return GetFileInformationByHandle(h,&i)&&!(i.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))&&i.nNumberOfLinks==1;
}
static bool readJournal(const wchar_t* path,Journal& j){
 Handle f(CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 if(!f.ok()||!safeFile(f.h))return false;
 LARGE_INTEGER size{};DWORD n=0;
 return GetFileSizeEx(f.h,&size)&&size.QuadPart==sizeof(j)&&ReadFile(f.h,&j,sizeof(j),&n,nullptr)&&n==sizeof(j)&&valid(j);
}
static bool createJournal(const wchar_t* path,Journal& j){
 j.magic=Magic;j.version=1;
 for(unsigned i=0;i<KeyCount;i++)if(FAILED(CoCreateGuid(keys(j,i))))return false;
 Handle f(CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 DWORD n=0;
 return f.ok()&&safeFile(f.h)&&WriteFile(f.h,&j,sizeof(j),&n,nullptr)&&n==sizeof(j)&&FlushFileBuffers(f.h);
}
static bool cleanup(const Journal& j){
#ifdef ST_ISOLATED_LAYERED_LAB
 DWORD e=st::RemoveGlobalLayeredCandidate(j.keys);
 DWORD check=st::VerifyGlobalLayeredAbsent(j.keys);
#else
 DWORD e=st::RemoveDualTunnelPolicy(j.keys);
 DWORD check=st::VerifyDualPolicyAbsent(j.keys);
#endif
 std::printf("Owned policy cleanup=%lu absence=%lu\n",e,check);std::fflush(stdout);
 return !e&&!check;
}
static int worker(const wchar_t* path,const wchar_t* behavior,bool global){
 BOOL job=FALSE;
 if(!IsProcessInJob(GetCurrentProcess(),nullptr,&job)||!job)return 20;
 Journal j{};if(!readJournal(path,j))return 21;
 wchar_t exe[32768]{};DWORD n=GetModuleFileNameW(nullptr,exe,32768);if(!n||n>=32768)return 22;
 DWORD apply=ERROR_NOT_SUPPORTED,verify=ERROR_NOT_SUPPORTED;
#ifdef ST_ISOLATED_LAYERED_LAB
 if(!global)return 24;
 apply=st::ApplyGlobalLayeredCandidate(j.keys,nullptr,0,nullptr,nullptr);
 if(!apply)verify=st::VerifyGlobalLayeredCandidate(j.keys,nullptr,0,nullptr,nullptr);
#else
 if(!global){
  apply=st::ApplyDualTunnelPolicy(j.keys,exe,nullptr,0,nullptr,nullptr);
  if(!apply)verify=st::VerifyDualTunnelPolicy(j.keys,exe,nullptr,0,nullptr,nullptr);
 }
#ifdef ST_ISOLATED_GLOBAL_LAB
 else{
  // Block-only ALE experiment: NO networking exceptions. Only in a
  // disposable offline-accessible VM with independent hypervisor recovery.
  apply=st::ApplyGlobalALECandidate(j.keys,nullptr,0,nullptr,nullptr);
  if(!apply)verify=st::VerifyGlobalALECandidate(j.keys,nullptr,0,nullptr,nullptr);
 }
#endif
#endif
 std::printf("Lab worker apply=%lu verify=%lu\n",apply,verify);std::fflush(stdout);
 if(apply||verify)return 23;
 // Deliberately leave persistent rules installed; supervisor must remove.
 if(wcscmp(behavior,L"hang")==0)Sleep(INFINITE);
 return wcscmp(behavior,L"crash")==0?77:0;
}
static int supervise(const wchar_t* path,const wchar_t* behavior,bool global){
 if(wcscmp(behavior,L"normal")&&wcscmp(behavior,L"crash")&&wcscmp(behavior,L"hang"))return 30;
 if(wcschr(path,L'"'))return 31;
 Journal j{};
#ifdef ST_ISOLATED_LAYERED_LAB
 // Prepare and back up the exact journal before the global experiment.
 // Reject a previously installed policy rather than silently replacing it.
 if(!global||!readJournal(path,j)||st::VerifyGlobalLayeredAbsent(j.keys)!=0)return 32;
#else
 if(!createJournal(path,j))return 32;
#endif
 // Journal must exist before worker launch; do not overwrite or delete it.
 Handle job(CreateJobObjectW(nullptr,nullptr));if(!job.ok())return 33;
 JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
 if(!SetInformationJobObject(job.h,JobObjectExtendedLimitInformation,&lim,sizeof(lim)))return 34;
 wchar_t exe[32768]{};DWORD n=GetModuleFileNameW(nullptr,exe,32768);if(!n||n>=32768)return 35;
 std::wstring cmd=L"\""+std::wstring(exe)+L"\" "+(global?L"--worker-global ":L"--worker-scoped ")+L"\""+path+L"\" "+behavior;
 STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
 if(!CreateProcessW(exe,cmd.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED,nullptr,nullptr,&si,&pi))return 36;
 Handle proc(pi.hProcess),thread(pi.hThread);
 if(!AssignProcessToJobObject(job.h,proc.h)||ResumeThread(thread.h)==DWORD(-1)){
  TerminateProcess(proc.h,90);WaitForSingleObject(proc.h,5000);return 37;
 }
 DWORD wait=WaitForSingleObject(proc.h,15000);
 if(wait!=WAIT_OBJECT_0){
  if(!TerminateJobObject(job.h,91)||WaitForSingleObject(proc.h,5000)!=WAIT_OBJECT_0){
   std::puts("Worker termination unconfirmed; recover VM using journal");return 38;
  }
 }
 DWORD code=0;bool exitKnown=GetExitCodeProcess(proc.h,&code)!=FALSE;
 // Presence of a sublayer alone is insufficient: require exact readback
 // of both persistent block rules and absence of every permit.
 DWORD readback=ERROR_NOT_SUPPORTED;
#ifdef ST_ISOLATED_LAYERED_LAB
 if(global)readback=st::VerifyGlobalLayeredCandidate(j.keys,nullptr,0,nullptr,nullptr);
#else
 if(!global)readback=st::VerifyDualTunnelPolicy(j.keys,exe,nullptr,0,nullptr,nullptr);
#ifdef ST_ISOLATED_GLOBAL_LAB
 else readback=st::VerifyGlobalALECandidate(j.keys,nullptr,0,nullptr,nullptr);
#endif
#endif
 bool installed=readback==0;
 // Even an exit-code query failure must not skip cleanup after confirmed termination.
 bool removed=cleanup(j);
 bool expected=exitKnown&&((wcscmp(behavior,L"hang")==0)?wait==WAIT_TIMEOUT&&code==91:
  wait==WAIT_OBJECT_0&&code==(wcscmp(behavior,L"crash")==0?77u:0u));
 std::printf("Lab supervisor installed=%d worker=%lu cleanup=%d expected=%d\n",installed,code,removed,expected);
 return installed&&removed&&expected?0:40;
}
int wmain(int argc,wchar_t** argv){
 if(argc==3&&wcscmp(argv[1],L"--recover")==0){Journal j{};return readJournal(argv[2],j)&&cleanup(j)?0:10;}
#ifdef ST_ISOLATED_LAYERED_LAB
 if(argc==3&&wcscmp(argv[1],L"--prepare")==0){Journal j{};return createJournal(argv[2],j)?0:32;}
 if(argc!=4)return 11;
 if(wcscmp(argv[1],L"--isolated-vm-layered")==0)return supervise(argv[2],argv[3],true);
 if(wcscmp(argv[1],L"--worker-global")==0)return worker(argv[2],argv[3],true);
#else
 if(argc!=4)return 11;
 if(wcscmp(argv[1],L"--scoped")==0)return supervise(argv[2],argv[3],false);
 if(wcscmp(argv[1],L"--worker-scoped")==0)return worker(argv[2],argv[3],false);
#ifdef ST_ISOLATED_GLOBAL_LAB
 if(wcscmp(argv[1],L"--isolated-vm-global")==0)return supervise(argv[2],argv[3],true);
 if(wcscmp(argv[1],L"--worker-global")==0)return worker(argv[2],argv[3],true);
#endif
#endif
 return 12;
}
