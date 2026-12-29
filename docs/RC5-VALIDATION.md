# RC5 validation record

The [Persian report](SecureTunnel-0.4.0-RC5-Report-FA.md) lists pass, failure and blocked results separately. The source of the [tested installer](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52281900014/artifacts/18045635630) is commit `5bed8e0f4500fb083655b450679122e5bfce32bd`. Later documentation and test harness changes do not replace the tested installer. A rebuild requires its own test results.

Verify the extracted EXE against the SHA-256 below and the accompanying checksum. The digest of the containing Actions ZIP differs. This check compares contents. It does not authenticate a publisher.

```powershell
$expected = '4dd3a866ffb7669a099f13d110b443cd387702108a4f50a8313f8c9499a01b78'
$file = '.\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe'
if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $expected) { throw 'Unexpected installer' }
if ((Get-Content -LiteralPath ($file + '.sha256') -Raw).Trim() -ne $expected) { throw 'Unexpected checksum' }
(Get-AuthenticodeSignature -LiteralPath $file).Status
```

## How to interpret the runs

The guest workflow checks the installer from its own build, using the shipped setup helpers and the installed WPF window. The harness raises window control events and checks the reported exit and independent network evidence. The test lab uses a virtual Windows Server host with Windows 11 evaluation guests. In the full Windows tests the computer under test is an isolated Windows 11 VM reached over PowerShell Direct. Global filters are never tested on the runner's management interface. The reboot job enables Hyper-V inside a disposable Windows 11 VM and installs a further Windows 11 guest.

Retests below download the installer from run `52281900014` and compare the extracted file with the exact digest. The supporting protocol peer and test harness remain separate from the product. Artifacts expire. A missing input blocks replay. Do not silently substitute a newer installer or an unverified download.

| Purpose | Evidence |
| --- | --- |
| Source build, unattended guest, direct VLESS, Windows lock, adapter change, packet and browser checks, original nested run | [Original job matrix](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52281900014) |
| Capture selection and controls | [Calibration](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52279889074) and [original RC4 with isolated uplink](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52279471368) |
| Repeat live upgrade, capture and nested restart | [Exact EXE reruns](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52325575879) |
| Guest markers over Windows host lock transitions | [Nested Windows host](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52325531325) |
| Four local peers, two scopes and three public probes through a shared VLESS exit | [Combined run](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52325418103) and [separate Windows and guest repeats](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52334438380) |
| Selected media, interrupted unattended installation and recovery | [VM creation paths](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52326111851) |
| Installer activation of Hyper-V on offline Windows 11, RunOnce registration and resume UI | [First execution](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52335647947) and [separate window and WPF control checks](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52338747693) |
| Established and new TCP and UDP sockets on a private dual-stack segment, plus startup probes | [Windows lock probes](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52327483897) |

The updated nested reboot test also requires positive packet controls across the lock transitions. It uses the Windows 11 host NIC and analyzes the capture on the outer test system. The capture ends before the host reboot. VM state and ACLs are then checked after reboot. The [integrated regression run](https://github.com/asgharssibil/SecureTunnel-Windows/actions/runs/52330460734) repeats creation, resume, parser and private boot checks with the consolidated test scripts.

The initial combined shared-exit run stopped before network testing. The guest did not return its setup completion marker within the lab's 42-minute deadline. The shipped installation script defaults to 90 minutes and checks the marker again on Resume. The [split test harness](https://github.com/asgharssibil/SecureTunnel-Windows/tree/3ea3f21220eb7c3621c31f6b3bb1176dcfa5cc0d/scripts) runs each scope in a separate disposable environment against the pinned installer. This harness uses a restricted test peer for public HTTPS, DNS and STUN over one shared remote exit. Keep it separate from the product.

## Hyper-V installation and resume

The Hyper-V activation repeat verified a clean Windows 11 start without the feature, the exact RunOnce value written by the installer, VM and service startup after reboot and the installed WPF window's VM controls. The first attempt failed its combined desktop assertion. In the repeat, PowerShell Direct did not return a main window handle for either normal or resume launch. The standalone resume window responded on the Windows Server runner. The standalone window on Windows 11, sign-in, actual RunOnce invocation and UAC remain unverified.

## Packet evidence

Use one unambiguous default IPv4 uplink, require an exact ifIndex and MAC match to the Packet Monitor component, and restrict capture at source. Do not merge unrelated capture components. On the tested Windows Server configuration, selecting that component a second time during export removed the positive controls. In the main and upgrade checks the secondary witness is a receive-only raw socket on the same IPv4 address. Counts from the two layers overlap. A zero without positive controls is unusable.

Host outgoing labels cover UDP and TCP DNS and a STUN packet before and after the interval. The VM attempts tagged traffic through its default resolver, explicit TCP and UDP resolvers, and a separate STUN generator. Every phase needs a growing counter. Each attempt is counted before issuing the request. An attempt can stop locally, and retries can generate multiple packets. Reject any guest label or original guest source address on the uplink. The label search is per frame, so it cannot exclude all fragmented, translated or unmarked traffic. Raw captures, destination IPs of private profiles and clear configurations are excluded from the delivered evidence.

Run `python -B scripts/rc5-test-pcap.py` from the repository root for offline parser checks. Use disposable isolated test hosts for Hyper-V validation. Keep an independent console and a recoverable image, especially before changing the host lock. Do not run guest-only scripts against a production installation. A successful Actions job can still contain explicitly blocked probes. A failed initial attempt stays in the record after any repeat.

## Remaining release checks

A physical Windows 11 x64 system needs external capture with a working public IPv6 baseline, Wi-Fi and Ethernet or ISP changes, sleep and wake, and interactive setup across logon. Independently routed remote WireGuard, AmneziaWG and Shadowsocks servers are still required in each scope. Use known hosts controlled by the tester, one-time test configurations and packet controls at each transition. Keep the host and guest observations separate. A local echo or a shared chained exit alone cannot meet those conditions.
