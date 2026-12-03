# Native WFP development

The previous persistent scoped test successfully installed persistent IPv4/IPv6 ALE connect filters, reopened the filtering engine, tested real blocked loopback traffic and restored access after removal.

policy.cpp adds a reusable transaction-based scoped policy: both families blocked except one exact app/IP/port/protocol combination, with atomic policy replacement and exact-key cleanup. CI tests transitions on two local endpoints. Keys must be generated and journaled by the owner. Readback verifies basic identity/action/count, not every condition value. The executable scope is mandatory; no production global firewall is enabled.

Next release gates: qualified persistent and boot-time global policy across appropriate layers, tunnel-interface LUID/GUID, endpoint scope and firewall arbitration, pre-existing flow reauthorization, crash and reboot recovery, DNS and IPv6 capture. See Microsoft documentation:
https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer
https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-data-types
https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration
