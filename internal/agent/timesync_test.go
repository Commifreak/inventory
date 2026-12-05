package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/commifreak/inventory/internal/protocol"
)

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func servers(ts *protocol.TimeSync) []string {
	var out []string
	for _, s := range ts.Servers {
		out = append(out, s.Name+"/"+s.Source)
	}
	return out
}

func TestChronyServers(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"/etc/chrony/chrony.conf":                        "# Ubuntu\nconfdir /etc/chrony/conf.d\nsourcedir /run/chrony-dhcp\nsourcedir /etc/chrony/sources.d\nkeyfile /etc/chrony/chrony.keys\n",
		"/etc/chrony/sources.d/ubuntu-ntp-pools.sources": "pool 1.ntp.ubuntu.com iburst maxsources 1 nts prefer\npool 2.ntp.ubuntu.com iburst maxsources 1 nts prefer\n",
		"/etc/chrony/conf.d/local.conf":                  "server ntp.example.org iburst\n",
		"/run/chrony-dhcp/eth0.sources":                  "server 192.0.2.1 iburst\n",
	})
	ts := &protocol.TimeSync{}
	if !chronyServers(root, ts) {
		t.Fatal("chrony configuration not found")
	}
	want := []string{"ntp.example.org/config", "192.0.2.1/dhcp", "1.ntp.ubuntu.com/config", "2.ntp.ubuntu.com/config"}
	if got := servers(ts); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestNtpdServers(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"/etc/ntpsec/ntp.conf":      "driftfile /var/lib/ntpsec/ntp.drift\npool 0.debian.pool.ntp.org iburst\nrestrict default kod\n",
		"/run/ntpsec/ntp.conf.dhcp": "pool 0.debian.pool.ntp.org iburst\nserver 192.0.2.1 iburst\n",
	})
	ts := &protocol.TimeSync{}
	if !ntpdServers(root, ts) {
		t.Fatal("ntp.conf not found")
	}
	if got, want := servers(ts), []string{"0.debian.pool.ntp.org/config", "192.0.2.1/dhcp"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestTimesyncd(t *testing.T) {
	ts := &protocol.TimeSync{}
	out := "LinkNTPServers=192.0.2.1\nSystemNTPServers=ntp.example.org\nRuntimeNTPServers=\nFallbackNTPServers=ntp.ubuntu.com\nServerName=192.0.2.1\nServerAddress=192.0.2.1\n"
	if !parseTimesyncShow(out, ts) {
		t.Fatal("not parsed")
	}
	if got, want := servers(ts), []string{"ntp.example.org/config", "192.0.2.1/network", "ntp.ubuntu.com/fallback"}; !reflect.DeepEqual(got, want) {
		t.Errorf("show-timesync: got %v, want %v", got, want)
	}

	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"/etc/systemd/timesyncd.conf":                "[Time]\n#NTP=\nFallbackNTP=ntp.ubuntu.com\n",
		"/etc/systemd/timesyncd.conf.d/10-site.conf": "[Time]\nNTP=a.example.org b.example.org\n",
		"/etc/systemd/timesyncd.conf.d/20-fb.conf":   "[Time]\nFallbackNTP=\nFallbackNTP=c.example.org\n",
	})
	ts = &protocol.TimeSync{}
	if !timesyncdConfServers(root, ts) {
		t.Fatal("timesyncd.conf not found")
	}
	if got, want := servers(ts), []string{"a.example.org/config", "b.example.org/config", "c.example.org/fallback"}; !reflect.DeepEqual(got, want) {
		t.Errorf("timesyncd.conf: got %v, want %v", got, want)
	}
}

func TestPickTimeUnit(t *testing.T) {
	out := "Id=chrony.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\nId=chrony.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n" +
		"Id=systemd-timesyncd.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n\nId=ntp.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n"
	units := parseSystemctlShow(out)
	if len(units) != 3 {
		t.Fatalf("units: %+v", units)
	}
	if u, ok := pickTimeUnit(units); !ok || timeServiceName(u.id) != "chrony" {
		t.Errorf("picked %+v", u)
	}
	// Installed but stopped and disabled: still reported (not running).
	u, ok := pickTimeUnit(parseSystemctlShow("Id=systemd-timesyncd.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"))
	if !ok || u.active != "inactive" {
		t.Errorf("stopped unit: %+v %v", u, ok)
	}
	if _, ok := pickTimeUnit(parseSystemctlShow("Id=ntp.service\nLoadState=not-found\nActiveState=inactive\n")); ok {
		t.Error("missing unit picked")
	}
}

func TestWindowsTimeSync(t *testing.T) {
	reg := func(strs map[string]string, dwords map[string]uint64) (func(string, string) string, func(string, string) (uint64, bool)) {
		return func(p, n string) string { return strs[p+"|"+n] },
			func(p, n string) (uint64, bool) { v, ok := dwords[p+"|"+n]; return v, ok }
	}
	// Default standalone PC.
	ts := windowsTimeSync(reg(map[string]string{w32tParams + "|Type": "NTP", w32tParams + "|NtpServer": "time.windows.com,0x9"},
		map[string]uint64{w32tService + "|Start": 3, w32tNtpClient + "|Enabled": 1}))
	if ts.Mode != "ntp" || !*ts.Enabled || !reflect.DeepEqual(servers(ts), []string{"time.windows.com/config"}) {
		t.Errorf("default: %+v %v", ts, servers(ts))
	}
	// Group policy overrides servers; domain member.
	ts = windowsTimeSync(reg(map[string]string{w32tParams + "|Type": "NT5DS", w32tParams + "|NtpServer": "time.windows.com,0x9",
		w32tPolicy + "|Type": "NTP", w32tPolicy + "|NtpServer": "ntp1.example.org,0x8 ntp2.example.org,0x8"},
		map[string]uint64{w32tService + "|Start": 2}))
	if ts.Mode != "ntp" || !reflect.DeepEqual(servers(ts), []string{"ntp1.example.org/policy", "ntp2.example.org/policy"}) {
		t.Errorf("policy: %+v %v", ts, servers(ts))
	}
	// Domain hierarchy: no server list; service disabled.
	ts = windowsTimeSync(reg(map[string]string{w32tParams + "|Type": "NT5DS", w32tParams + "|NtpServer": "time.windows.com,0x9"},
		map[string]uint64{w32tService + "|Start": 4}))
	if ts.Mode != "domain" || len(ts.Servers) != 0 || *ts.Enabled {
		t.Errorf("domain/disabled: %+v", ts)
	}
	if ts := windowsTimeSync(reg(nil, nil)); ts != nil {
		t.Errorf("nothing readable: %+v", ts)
	}
}

func TestParseMacNetworkTime(t *testing.T) {
	en, host := parseMacNetworkTime("Network Time: On\n", "Network Time Server: time.euro.apple.com\n")
	if en == nil || !*en || host != "time.euro.apple.com" {
		t.Errorf("got %v %q", en, host)
	}
	if en, host := parseMacNetworkTime("You need administrator access to run this tool... exiting!", ""); en != nil || host != "" {
		t.Errorf("no access: %v %q", en, host)
	}
}
