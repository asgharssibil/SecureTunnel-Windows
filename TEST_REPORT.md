# Test report

Verified CI run 47176475332 for da82dff1e744d9bd70345d8bf08c514dd825f7ea: Windows 15 passed and one skipped; Linux 14 passed and one skipped; vet, race and build passed. Run 47176475242: pinned x64 AmneziaWG DLL built; pinned sing-box built and TestUpstreamSingBoxCheck passed; DPAPI roundtrip passed. sing-box reported version unknown because build metadata was not injected; pinned commit is verified, release metadata still needs fixing.

New SCM, IPC, WPF and scoped WFP tests require verification of the new commit. No VPN handshake, actual route or DNS leak measurement has run. No production user credentials were used.
