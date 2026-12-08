# Building and packaging SecureTunnel for Windows

This document describes the local build that produces `SecureTunnelSetup.exe`.
All paths and digests below are produced by the build itself; nothing is
hand-edited into the installer.

## Prerequisites

| Component | Version used | Purpose |
| --- | --- | --- |
| Go | 1.25.5 (windows/amd64) | service, profile helper, AWG worker |
| .NET SDK | 10.0.100 | WPF desktop application and setup program |
| MSVC Build Tools | 14.51 (x64) | native WFP policy library |
| Windows SDK | 10.0.26100 | WFP headers and import libraries |
| sing-box | 1.14.8 release binary | proxy engine |

## 1. Native policy library

```cmd
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cl /nologo /EHsc /W4 /LD /Fe:build\wfp\SecureTunnelWfp.dll ^
   native\wfp\policy.cpp native\wfp\bridge.cpp ^
   /link fwpuclnt.lib ws2_32.lib
```

## 2. Go binaries

```cmd
go build -trimpath -ldflags "-s -w"                -o publish\SecureTunnel.Service.exe  .\cmd\stservice
go build -trimpath -ldflags "-s -w -H=windowsgui"  -o publish\SecureTunnel.Profiles.exe .\cmd\stprofiles
go build -trimpath -ldflags "-s -w"                -o publish\payload\engines\SecureTunnel.AwgWorker.exe .\cmd\stawg
```

## 2b. AmneziaWG embedded engine

Requires a C compiler for cgo. A portable mingw-w64 works; no MSVC install of
Go toolchain changes is needed.

```cmd
git init upstream-amnezia && cd upstream-amnezia
git remote add origin https://github.com/amnezia-vpn/amneziawg-windows.git
git fetch --depth 1 origin e90531d15802cb976773f3b63443bc281f738ca3
git checkout --detach FETCH_HEAD && cd ..
python -I scripts\patch-awg-core.py upstream-amnezia
cd upstream-amnezia
set CGO_ENABLED=1&& set GOOS=windows&& set GOARCH=amd64
go build -mod=readonly -trimpath -buildmode=c-shared -o ..\publish\payload\engines\tunnel.dll .
cd ..
```

Wintun 0.14.1 comes from `https://www.wintun.net/builds/wintun-0.14.1.zip`
(SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`);
copy `wintun/bin/amd64/wintun.dll` into `engines\`. The setup program refuses
to install an engine whose Authenticode signature does not verify.

## 3. Desktop application

```cmd
dotnet publish desktop\SecureTunnel.Desktop.csproj -c Release -r win-x64 --self-contained true ^
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true ^
  -p:EnableCompressionInSingleFile=true -p:DebugType=none -o publish\desktop
```

## 4. Payload and setup program

Assemble the payload directory:

```
publish\payload\
  SecureTunnel.Desktop.exe
  SecureTunnel.Profiles.exe
  SecureTunnel.Service.exe
  SecureTunnelWfp.dll
  engines\sing-box.exe
  engines\sing-box.LICENSE
  engines\wireguard.exe
  engines\wg.exe
  engines\WireGuard.COPYING.GPLv2.txt
  engines\SecureTunnel.AwgWorker.exe
  engines\tunnel.dll
  engines\wintun.dll
```

Then let the packaging script build the archive and pin every entry by
SHA-256 into `installer\setup\PayloadHashes.g.cs` (the setup program refuses
any entry that is not pinned):

```cmd
python -I scripts\make-payload.py publish\payload installer\setup\payload.zip installer\setup\PayloadHashes.g.cs
```

Finally:

```cmd
dotnet publish installer\setup\SecureTunnelSetup.csproj -c Release -r win-x64 ^
  --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true ^
  -o publish\setup
```

`publish\setup\SecureTunnelSetup.exe` is the installable artifact. Run it as
administrator. `SecureTunnelSetup.exe --uninstall` removes the service and the
installed files.

## What the installer writes

* `C:\Program Files\SecureTunnel\` — binaries and engines.
* `C:\ProgramData\SecureTunnel\plans|sessions|journal` — owner
  `BUILTIN\Administrators`, protected DACL
  `(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`. The service re-validates this exact
  owner and DACL on every start and refuses to run otherwise.
* `C:\ProgramData\SecureTunnel\service.json` — engine paths and their SHA-256
  digests, protected the same way. The service accepts no path or digest from
  IPC or from the desktop application.
* Windows service `SecureTunnelWindows`, `LocalSystem`, automatic start,
  command line `SecureTunnel.Service.exe --serve <service.json>`.
* Start menu shortcut for the desktop application.

## Verification performed for this build

```cmd
go vet ./...
go test ./...
```

`internal/session` and `internal/staging` include tests that create
SYSTEM-owned protected directories; they fail with `Access is denied` in a
non-elevated shell and must be run from an administrator prompt.

Engine-level verification against the shipped sing-box binary:

```cmd
set ST_TEST_SING_BOX=<path>\sing-box.exe
set ST_TEST_SING_BOX_SHA256=<sha256>
go test ./internal/engine/ -run Upstream -v
```

This compiles every supported proxy link, runs `sing-box check` on each
generated configuration and transfers real encrypted traffic through the
engine.
