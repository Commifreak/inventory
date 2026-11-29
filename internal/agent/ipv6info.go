package agent

import (
	"encoding/json"
	"net"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

// How an IPv6 address was assigned, per operating system. The parsers are
// OS independent so they can be tested anywhere.

// parseIPAddrJSON reads "ip -j -6 addr show": per interface the origin of
// each global address (kernel flags temporary, dynamic, deprecated).
func parseIPAddrJSON(out string) map[string]map[string]protocol.AddrInfo {
	var ifs []struct {
		IfName   string           `json:"ifname"`
		AddrInfo []map[string]any `json:"addr_info"`
	}
	if json.Unmarshal([]byte(out), &ifs) != nil {
		return nil
	}
	res := map[string]map[string]protocol.AddrInfo{}
	for _, ifc := range ifs {
		for _, a := range ifc.AddrInfo {
			local, _ := a["local"].(string)
			scope, _ := a["scope"].(string)
			if local == "" || scope != "global" {
				continue
			}
			flag := func(k string) bool { v, _ := a[k].(bool); return v }
			plen, _ := a["prefixlen"].(float64)
			info := protocol.AddrInfo{Deprecated: flag("deprecated")}
			switch {
			case flag("temporary"):
				info.Origin = "temporary"
			case flag("dynamic") && plen == 128:
				info.Origin = "dhcpv6"
			case flag("dynamic"):
				info.Origin = "stable" // SLAAC (mngtmpaddr, stable-privacy or EUI-64)
			default:
				info.Origin = "manual" // permanent: configured statically
			}
			if res[ifc.IfName] == nil {
				res[ifc.IfName] = map[string]protocol.AddrInfo{}
			}
			res[ifc.IfName][local] = info
		}
	}
	return res
}

// parseIfconfigV6 reads macOS "ifconfig" output: inet6 lines carry the flags
// autoconf, temporary, secured, dynamic, deprecated.
func parseIfconfigV6(out string) map[string]map[string]protocol.AddrInfo {
	res := map[string]map[string]protocol.AddrInfo{}
	ifname := ""
	for _, l := range strings.Split(out, "\n") {
		if l != "" && l[0] != '\t' && l[0] != ' ' {
			ifname, _, _ = strings.Cut(l, ":")
			continue
		}
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "inet6" || strings.HasPrefix(f[1], "fe80:") || f[1] == "::1" {
			continue
		}
		flags := map[string]bool{}
		for _, x := range f[2:] {
			flags[x] = true
		}
		info := protocol.AddrInfo{Deprecated: flags["deprecated"]}
		switch {
		case flags["temporary"]:
			info.Origin = "temporary"
		case flags["autoconf"]:
			info.Origin = "stable"
		case flags["dynamic"]:
			info.Origin = "dhcpv6"
		default:
			info.Origin = "manual"
		}
		if res[ifname] == nil {
			res[ifname] = map[string]protocol.AddrInfo{}
		}
		res[ifname][strings.SplitN(f[1], "%", 2)[0]] = info
	}
	return res
}

// addrInfoFor keeps the entries of info that belong to the given addresses
// ("ip/prefix"), keyed by the normalised address.
func addrInfoFor(ips []string, info map[string]protocol.AddrInfo) map[string]protocol.AddrInfo {
	var out map[string]protocol.AddrInfo
	for _, s := range ips {
		addr, _, _ := strings.Cut(s, "/")
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		for k, v := range info {
			if kip := net.ParseIP(k); kip != nil && kip.Equal(ip) {
				if out == nil {
					out = map[string]protocol.AddrInfo{}
				}
				out[ip.String()] = v
			}
		}
	}
	return out
}

// windowsAddrInfo maps MSFT_NetIPAddress origins of a global IPv6 address.
// Windows has no "temporary" flag: privacy addresses come from a router
// advertisement with a random suffix and are reported with prefix length
// 128, the stable address (random or EUI-64 suffix) with the on-link prefix.
// PrefixOrigin: 1 manual, 3 DHCP, 4 router advertisement; SuffixOrigin:
// 1 manual, 3 DHCP, 4 link layer, 5 random; AddressState 3 = deprecated.
func windowsAddrInfo(prefixOrigin, suffixOrigin, state, prefixLen uint8) protocol.AddrInfo {
	info := protocol.AddrInfo{Deprecated: state == 3}
	switch {
	case prefixOrigin == 1 || suffixOrigin == 1:
		info.Origin = "manual"
	case prefixOrigin == 3 || suffixOrigin == 3:
		info.Origin = "dhcpv6"
	case prefixOrigin == 4 && suffixOrigin == 5 && prefixLen == 128:
		info.Origin = "temporary"
	case prefixOrigin == 4:
		info.Origin = "stable"
	}
	return info
}
