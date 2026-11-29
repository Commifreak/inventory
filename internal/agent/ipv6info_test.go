package agent

import (
	"testing"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestParseIPAddrJSON(t *testing.T) {
	out := `[{"ifindex":2,"ifname":"enp1s0","addr_info":[
{"family":"inet6","local":"2003:f1:5703:1300:dde2:f736:ba3c:abba","prefixlen":64,"scope":"global","temporary":true,"dynamic":true,"valid_life_time":86000},
{"family":"inet6","local":"2003:f1:5703:1300:4e52:62ff:fe3b:8c6f","prefixlen":64,"scope":"global","dynamic":true,"mngtmpaddr":true},
{"family":"inet6","local":"2003:f1:5703:1300::17","prefixlen":128,"scope":"global","dynamic":true},
{"family":"inet6","local":"2003:f1:5703:1300::5","prefixlen":64,"scope":"global"},
{"family":"inet6","local":"fdbc::1","prefixlen":64,"scope":"global","temporary":true,"dynamic":true,"deprecated":true},
{"family":"inet6","local":"fe80::4e52:62ff:fe3b:8c6f","prefixlen":64,"scope":"link"}]}]`
	m := parseIPAddrJSON(out)["enp1s0"]
	want := map[string]string{"2003:f1:5703:1300:dde2:f736:ba3c:abba": "temporary", "2003:f1:5703:1300:4e52:62ff:fe3b:8c6f": "stable",
		"2003:f1:5703:1300::17": "dhcpv6", "2003:f1:5703:1300::5": "manual", "fdbc::1": "temporary"}
	for k, v := range want {
		if m[k].Origin != v {
			t.Errorf("%s: %+v, want %s", k, m[k], v)
		}
	}
	if !m["fdbc::1"].Deprecated || len(m) != len(want) {
		t.Errorf("deprecated/link-local: %+v", m)
	}
}

func TestParseIfconfigV6(t *testing.T) {
	out := "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n" +
		"\tether 3c:22:fb:00:00:01\n" +
		"\tinet6 fe80::1c2b:3a4d:5e6f:7081%en0 prefixlen 64 secured scopeid 0x6\n" +
		"\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n" +
		"\tinet6 2003:cf:f71f:8b00:1c:2b3a:4d5e:6f70 prefixlen 64 autoconf secured\n" +
		"\tinet6 2003:cf:f71f:8b00:a1b2:c3d4:e5f6:1234 prefixlen 64 autoconf temporary\n" +
		"\tinet6 2003:cf:f71f:8b00:a1b2:c3d4:e5f6:9999 prefixlen 64 deprecated autoconf temporary\n" +
		"lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet6 ::1 prefixlen 128\n"
	m := parseIfconfigV6(out)["en0"]
	if m["2003:cf:f71f:8b00:1c:2b3a:4d5e:6f70"].Origin != "stable" || m["2003:cf:f71f:8b00:a1b2:c3d4:e5f6:1234"].Origin != "temporary" ||
		!m["2003:cf:f71f:8b00:a1b2:c3d4:e5f6:9999"].Deprecated || len(m) != 3 {
		t.Errorf("ifconfig: %+v", m)
	}
}

func TestWindowsAddrInfo(t *testing.T) {
	for _, c := range []struct {
		po, so, st, pl uint8
		want           string
	}{
		{4, 5, 4, 128, "temporary"}, // privacy address
		{4, 5, 4, 64, "stable"},     // random stable suffix
		{4, 4, 4, 64, "stable"},     // EUI-64
		{3, 3, 4, 128, "dhcpv6"},
		{1, 1, 4, 64, "manual"},
	} {
		if got := windowsAddrInfo(c.po, c.so, c.st, c.pl); got.Origin != c.want {
			t.Errorf("%+v: %+v", c, got)
		}
	}
	if !windowsAddrInfo(4, 5, 3, 128).Deprecated {
		t.Error("deprecated state not mapped")
	}
	// Only addresses of the adapter, normalised.
	got := addrInfoFor([]string{"2003:CF:F71F:8B00:7C6A:F6E9:D72B:5089/128", "192.168.178.172/24"},
		map[string]protocol.AddrInfo{"2003:cf:f71f:8b00:7c6a:f6e9:d72b:5089": {Origin: "temporary"}, "2003::1": {Origin: "stable"}})
	if len(got) != 1 || got["2003:cf:f71f:8b00:7c6a:f6e9:d72b:5089"].Origin != "temporary" {
		t.Errorf("addrInfoFor: %+v", got)
	}
}
