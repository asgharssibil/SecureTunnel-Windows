# Security

Development only; do not use for network privacy. The actual system-wide WFP guard, route/handshake validation, trusted binary provisioning and authenticated privileged service connection flow remain incomplete.

Windows engine startup now gates sing-box configuration on assignment to a kill-on-close Job Object. The pinned process is not created suspended, so this is containment of a trusted engine, not an untrusted-code sandbox. Only internally compiled policy may be sent to the engine. Installer-owned directories, executable signature verification and robust route cleanup are still required.

Persistent WFP test is limited to its own executable AppId with random filter keys and local loopback traffic. No global filter or persistent user network policy is installed by the application. Use ephemeral Windows CI for this test. The WFP API supports persistent sublayers and filters; boot-time protection and multi-layer arbitration require a separate qualified production policy.

References: https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration ; https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer

Never commit production profiles, subscription URLs, signing keys or sensitive diagnostics.
