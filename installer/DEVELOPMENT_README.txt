SECURETUNNEL WINDOWS — DEVELOPMENT BUILD ONLY

This bundle is an intermediate CI artifact, NOT the final installer.
The desktop and service intentionally do not permit production VPN connections.
The separately tested DEVELOPMENT-Setup EXE installs the status service in Program Files. On Windows Pro/Enterprise/Education it also offers to turn on the Windows Hyper-V feature (ticked by default, needs a restart). The bundle contains tools/vm-isolation scripts that, when you run them from the Virtual machine tab (administrator permission), create a Hyper-V virtual machine and change Hyper-V network settings. None of this has been run on real Windows. Do not manually register this ZIP's service or activate global WFP policies.
The manifest records integrity hashes, not publisher authentication.
No stable release or signed updater is authorized.

Pinned source:
SecureTunnel-Windows source commit: manifest.json
AmneziaWG Windows: e90531d15802cb976773f3b63443bc281f738ca3
AmneziaWG Go: v3.1.20260814, local S4 patch in ThirdParty/patch-awg-core.py
sing-box: 36c518d82febfc36a2ce65ab5557ab14948e9afa
Wintun: 0.14.1 (official signed binary)
WireGuard for Windows: 1.1.1 (official signed MSI)
See upstream repositories and accompanying licenses; corresponding source and redistribution obligations must be reviewed before distribution.
