package session

import (
	"encoding/json"
	"errors"
	"net/netip"
	"securetunnel/windows/internal/engine"
	"strings"
)

// LockedWindows runs WG and AWG with the bundled userspace transport.
// Only the pinned sing-box worker can use the physical endpoint. No
// system-wide exception for kernel drivers or services is necessary.
func (p Plan) LockedWindows() (Plan, error) {
	bad := errors.New("global tunnel requires a full profile")
	if !p.endpoint.IsValid() || p.SplitMode() != engine.SplitDisabled {
		return Plan{}, bad
	}
	if p.target.Engine == "sing-box" {
		// Use the same IPv4 resolver destination as the data path check.
		// On a cold Windows DNS client the implicit IPv6 server can remain
		// unreachable after the host was fully offline. All port 53 traffic
		// is still intercepted by the tunnel and forwarded via proxy only.
		cfg := obj{}
		if json.Unmarshal([]byte(p.config), &cfg) != nil {
			return Plan{}, bad
		}
		inputs, ok := cfg["inbounds"].([]any)
		if !ok || len(inputs) != 1 {
			return Plan{}, bad
		}
		tun, ok := inputs[0].(map[string]any)
		if !ok || tun["type"] != "tun" || tun["strict_route"] != true {
			return Plan{}, bad
		}
		tun["dns_address"] = []string{"1.1.1.1"}
		raw, e := json.Marshal(cfg)
		if e != nil {
			return Plan{}, bad
		}
		p.config = string(raw)
		return p, nil
	}
	if p.target.Engine != "WireGuard" && p.target.Engine != "AmneziaWG" {
		return Plan{}, bad
	}
	for _, is4 := range []bool{true, false} {
		if _, e := p.TunnelSource(is4); e != nil {
			return Plan{}, bad
		}
	}
	found6 := false
	for _, line := range strings.Split(p.config, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "AllowedIPs") {
			for _, v := range strings.Split(val, ",") {
				if strings.TrimSpace(v) == "::/0" {
					found6 = true
				}
			}
		}
	}
	if !found6 {
		return Plan{}, bad
	}
	// Exclude the exact outer destination from TUN capture. WFP still
	// requires the executable, physical LUID, UDP and peer port to match.
	ip := p.endpoint.Addr()
	cfg := obj{"log": obj{"disabled": true}, "dns": proxyDNS(),
		"inbounds": []obj{{"type": "tun", "tag": "tun-in", "interface_name": "SecureTunnelProxy",
			"address":    []string{"172.29.254.1/30", "fd8b:80c8:42d1::1/126"},
			"auto_route": true, "strict_route": true, "stack": "mixed", "dns_address": []string{"1.1.1.1"},
			"route_exclude_address": []string{netip.PrefixFrom(ip, ip.BitLen()).String()}}},
		"route": obj{"auto_detect_interface": true, "final": "proxy", "rules": []obj{{"port": 53, "action": "hijack-dns"}}}}
	if e := p.attachOutbound(cfg); e != nil {
		return Plan{}, bad
	}
	raw, e := json.Marshal(cfg)
	if e != nil {
		return Plan{}, bad
	}
	p.target.Engine = "sing-box"
	p.config = string(raw)
	return p, nil
}
