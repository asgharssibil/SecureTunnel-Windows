# Native engine integration — development

Pinned upstream references:
- https://github.com/amnezia-vpn/amneziawg-windows/blob/e90531d15802cb976773f3b63443bc281f738ca3/main.go
- https://github.com/amnezia-vpn/amneziawg-windows/blob/e90531d15802cb976773f3b63443bc281f738ca3/service.go
- https://github.com/SagerNet/sing-box/blob/36c518d82febfc36a2ce65ab5557ab14948e9afa/cmd/sing-box/cmd_run.go

AmneziaWG v3 exports a two-string Windows service function (config text and tunnel/service name); do not substitute the ordinary WireGuard one-path ABI. The upstream implementation uses Wintun and an actual AmneziaWG Go device. Its logger, script parser, service identity, Wintun signature, and DNS behavior require qualification. The new x64 loader calls this API but is not yet attached to an installed service.

sing-box supports check and run using -c stdin. The adapter verifies the installed executable digest, suppresses secret-bearing subprocess output, accepts only internally policy-compiled configuration, and requires an independent readiness probe. It does not expose a CLI or start a network connection by itself. A process Job Object, graceful shutdown and WFP guard are required before production. Arbitrary imported JSON must NOT be sent to a privileged process without a safe policy compiler.

The DPAPI primitive uses user scope. The service must not assume it can decrypt the GUI user's blob as LocalSystem. Design explicit user-bound provisioning and ACL-controlled storage.

CI builds pinned upstream source and runs a synthetic sing-box configuration check and DPAPI tests. It does not install a tunnel, contact a server, measure routing or verify leak protection. Upstream binaries are not published as releases. Native driver redistribution and GPL corresponding source obligations remain release gates.
