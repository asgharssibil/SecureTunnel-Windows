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
go build -trimpath -ldflags "-s -w"                -o publish\SecureTunnel.AwgWorker.exe .\cmd\stawg
```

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
  SecureTunnel.AwgWorker.exe
  SecureTunnelWfp.dll
  engines\sing-box.exe
  engines\sing-box.LICENSE
```

Zip it into `installer\setup\payload.zip`, then:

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
