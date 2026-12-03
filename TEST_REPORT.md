# Test report

Verified a61d066329848abca624a84fc87631e4e53c7902: core, upstream engine and Windows platform workflows passed. Actual temporary SecureTunnelWindows SCM service start/status/stop and profile helper import/dedup/list/delete completed successfully.

New dedicated AWG worker, restricted encrypted service staging, and actual Wintun adapter/route/stop test require verification of the new CI run. The test uses fresh synthetic keys, a benchmark-range non-default route and a documentation-range endpoint. It makes no external diagnostic request and does not claim a real remote handshake or global kill-switch protection.
