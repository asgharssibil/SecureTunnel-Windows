# Native WFP development

The previous persistent scoped test successfully installed persistent IPv4/IPv6 ALE connect filters, reopened the filtering engine, tested real blocked loopback traffic and restored access after removal.

policy.cpp adds a reusable transaction-based scoped policy: both families blocked except one exact app/IP/port/protocol combination, with atomic policy replacement and exact-key cleanup. CI tests transitions on two local endpoints. Keys must be generated and journaled by the owner. Readback verifies basic identity/action/count, not every condition value. The executable scope is mandatory; no production global firewall is enabled.

Next release gates: qualified persistent and boot-time global policy across appropriate layers, tunnel-interface LUID/GUID, endpoint scope and firewall arbitration, pre-existing flow reauthorization, crash and reboot recovery, DNS and IPv6 capture. See Microsoft documentation:
https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer
https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-data-types
https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration

The new ApplyTunnelPolicy candidate has persistent dual-stack outbound ALE blocks, an exact executable/IP/port/protocol/physical LUID exception, and a tunnel LUID permit. Interface LUID/GUID must match a current OS interface. It supports an executable scope or null (global), but global mode is not exercised or exposed to production. The new test only uses the loopback interface and its own executable. Interface local-LUID is not equivalent to packet egress proof; inbound and packet-layer policy, existing flow reauthorization, boot/reboot protection, stale interface recovery, and isolated global policy tests are required. Microsoft reference: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-identifiers and https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization.
