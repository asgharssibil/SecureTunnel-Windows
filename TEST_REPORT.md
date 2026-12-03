# Test report

Verified 258ca791f9b571c85e99dee11aaa1dfda8b29297: core and Windows platform workflows passed. Run 47198797706: native AWG worker, signed pinned Wintun, actual SCM service startup, adapter route verification and shutdown passed TestNativeAWGService. No remote handshake was tested. VLESS policy and sing-box config check passed; encrypted local sing-box traffic failed at server readiness after 35 seconds. Root cause is not confirmed. New changes reserve distinct local ports, cancel cooperative probes on process exit, and distinguish early process exit. No failed test is disabled.

New monitoring/handshake statistics parser tests and upstream AWG peer data-path test await CI. The upstream test uses real native protocol options and local sockets with synthetic TUN devices; it is distinct from the Wintun service route test. No system-wide VPN or global WFP qualification yet.
