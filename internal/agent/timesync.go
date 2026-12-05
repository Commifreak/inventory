package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

// Configured time synchronisation (not the server currently in use). The
// parsers are shared by the OS collectors and testable everywhere.

// addTimeServers appends names with a source, skipping duplicates.
func addTimeServers(ts *protocol.TimeSync, source string, names ...string) {
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || slices.ContainsFunc(ts.Servers, func(s protocol.TimeServer) bool { return strings.EqualFold(s.Name, n) }) {
			continue
		}
		ts.Servers = append(ts.Servers, protocol.TimeServer{Name: n, Source: source})
	}
}

// parseW32TimeServers splits the W32Time NtpServer value
// ("time.windows.com,0x9 pool.ntp.org,0x1") into host names.
func parseW32TimeServers(v string) []string {
	var out []string
	for _, f := range strings.Fields(v) {
		if h, _, _ := strings.Cut(f, ","); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// w32TimeMode maps the W32Time "Type" value.
func w32TimeMode(typ string) string {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "ntp":
		return "ntp"
	case "nt5ds":
		return "domain"
	case "allsync":
		return "all"
	case "nosync":
		return "none"
	}
	return strings.ToLower(strings.TrimSpace(typ))
}

// ntpConfServers reads server/pool/peer lines of a chrony or ntpd
// configuration ("pool 2.debian.pool.ntp.org iburst").
func ntpConfServers(content string) []string {
	var out []string
	for _, l := range strings.Split(content, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && (f[0] == "server" || f[0] == "pool" || f[0] == "peer") {
			out = append(out, f[1])
		}
	}
	return out
}

// chronyServers reads the chrony configuration with its confdir/sourcedir/
// include files. Sources from DHCP (Debian/Ubuntu/Fedora write them to
// /run/chrony-dhcp) are marked as such.
func chronyServers(root string, ts *protocol.TimeSync) bool {
	var conf string
	for _, p := range []string{"/etc/chrony/chrony.conf", "/etc/chrony.conf"} {
		if b, err := os.ReadFile(filepath.Join(root, p)); err == nil {
			conf = string(b)
			break
		}
	}
	if conf == "" {
		return false
	}
	type file struct{ content, source string }
	files := []file{{conf, "config"}}
	glob := func(pattern, source string) {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		slices.Sort(matches)
		for _, m := range matches {
			if b, err := os.ReadFile(m); err == nil {
				files = append(files, file{string(b), source})
			}
		}
	}
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		source := "config"
		if strings.Contains(f[1], "dhcp") {
			source = "dhcp"
		}
		switch f[0] {
		case "confdir":
			for _, d := range f[1:] {
				glob(filepath.Join(d, "*.conf"), source)
			}
		case "sourcedir":
			for _, d := range f[1:] {
				glob(filepath.Join(d, "*.sources"), source)
			}
		case "include":
			glob(f[1], source)
		}
	}
	for _, f := range files {
		addTimeServers(ts, f.source, ntpConfServers(f.content)...)
	}
	return true
}

// ntpdServers reads ntpd/ntpsec's configuration; servers that only appear
// in the copy with DHCP servers (/run/ntp.conf.dhcp) are marked as DHCP.
func ntpdServers(root string, ts *protocol.TimeSync) bool {
	found := false
	for _, p := range []string{"/etc/ntpsec/ntp.conf", "/etc/ntp.conf"} {
		if b, err := os.ReadFile(filepath.Join(root, p)); err == nil {
			addTimeServers(ts, "config", ntpConfServers(string(b))...)
			found = true
			break
		}
	}
	for _, p := range []string{"/run/ntpsec/ntp.conf.dhcp", "/run/ntp.conf.dhcp"} {
		if b, err := os.ReadFile(filepath.Join(root, p)); err == nil {
			addTimeServers(ts, "dhcp", ntpConfServers(string(b))...)
		}
	}
	return found
}

// parseTimesyncShow reads "timedatectl show-timesync --all".
func parseTimesyncShow(out string, ts *protocol.TimeSync) bool {
	kv := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			kv[k] = v
		}
	}
	if _, ok := kv["FallbackNTPServers"]; !ok {
		return false
	}
	addTimeServers(ts, "config", strings.Fields(kv["SystemNTPServers"])...)
	addTimeServers(ts, "network", strings.Fields(kv["RuntimeNTPServers"])...)
	addTimeServers(ts, "network", strings.Fields(kv["LinkNTPServers"])...)
	addTimeServers(ts, "fallback", strings.Fields(kv["FallbackNTPServers"])...)
	return true
}

// timesyncdConfServers reads NTP= and FallbackNTP= from the timesyncd
// configuration files (used when timesyncd is not running). Later files
// override earlier ones; an empty assignment resets the list.
func timesyncdConfServers(root string, ts *protocol.TimeSync) bool {
	paths := []string{filepath.Join(root, "/etc/systemd/timesyncd.conf")}
	for _, d := range []string{"/usr/lib/systemd/timesyncd.conf.d", "/run/systemd/timesyncd.conf.d", "/etc/systemd/timesyncd.conf.d"} {
		m, _ := filepath.Glob(filepath.Join(root, d, "*.conf"))
		slices.Sort(m)
		paths = append(paths, m...)
	}
	var ntp, fallback []string
	found := false
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		found = true
		for _, l := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "NTP":
				if f := strings.Fields(v); len(f) > 0 {
					ntp = append(ntp, f...)
				} else {
					ntp = nil
				}
			case "FallbackNTP":
				if f := strings.Fields(v); len(f) > 0 {
					fallback = append(fallback, f...)
				} else {
					fallback = nil
				}
			}
		}
	}
	addTimeServers(ts, "config", ntp...)
	addTimeServers(ts, "fallback", fallback...)
	return found
}

// timeUnit is a time synchronisation service as reported by
// "systemctl show -p Id,LoadState,ActiveState,UnitFileState …".
type timeUnit struct{ id, load, active, file string }

func parseSystemctlShow(out string) []timeUnit {
	var units []timeUnit
	var cur timeUnit
	flush := func() {
		if cur.id != "" && !slices.ContainsFunc(units, func(u timeUnit) bool { return u.id == cur.id }) {
			units = append(units, cur)
		}
		cur = timeUnit{}
	}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			flush()
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		switch k {
		case "Id":
			cur.id = v
		case "LoadState":
			cur.load = v
		case "ActiveState":
			cur.active = v
		case "UnitFileState":
			cur.file = v
		}
	}
	flush()
	return units
}

// pickTimeUnit returns the time service in use: the first active one, else
// the first enabled one, else the first installed one.
func pickTimeUnit(units []timeUnit) (timeUnit, bool) {
	for _, test := range []func(timeUnit) bool{
		func(u timeUnit) bool { return u.active == "active" || u.active == "activating" },
		func(u timeUnit) bool { return u.file == "enabled" },
		func(u timeUnit) bool { return u.load == "loaded" },
	} {
		for _, u := range units {
			if u.load == "loaded" && test(u) {
				return u, true
			}
		}
	}
	return timeUnit{}, false
}

// timeServiceName maps a systemd unit to the service name.
func timeServiceName(unit string) string {
	switch strings.TrimSuffix(unit, ".service") {
	case "chrony", "chronyd":
		return "chrony"
	case "systemd-timesyncd":
		return "systemd-timesyncd"
	case "ntpsec":
		return "ntpsec"
	case "ntp", "ntpd":
		return "ntpd"
	}
	return strings.TrimSuffix(unit, ".service")
}

// parseMacNetworkTime reads "systemsetup -getusingnetworktime" ("Network
// Time: On") and "-getnetworktimeserver" ("Network Time Server: time.apple.com").
func parseMacNetworkTime(using, server string) (enabled *bool, host string) {
	if _, v, ok := strings.Cut(using, ":"); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "on":
			enabled = ptrTo(true)
		case "off":
			enabled = ptrTo(false)
		}
	}
	if _, v, ok := strings.Cut(server, ":"); ok && strings.Contains(strings.ToLower(server), "network time server") {
		host = strings.TrimSpace(v)
	}
	return enabled, host
}

func ptrTo[T any](v T) *T { return &v }

// W32Time registry locations; group policy values take precedence.
const (
	w32tService   = `SYSTEM\CurrentControlSet\Services\W32Time`
	w32tParams    = w32tService + `\Parameters`
	w32tNtpClient = w32tService + `\TimeProviders\NtpClient`
	w32tPolicy    = `SOFTWARE\Policies\Microsoft\W32Time\Parameters`
	w32tPolClient = `SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient`
)

// windowsTimeSync builds the W32Time configuration from registry reads
// (str/dword read HKLM; testable with a fake registry).
func windowsTimeSync(str func(path, name string) string, dword func(path, name string) (uint64, bool)) *protocol.TimeSync {
	ts := &protocol.TimeSync{Service: "w32time"}
	typ, servers, source := str(w32tParams, "Type"), str(w32tParams, "NtpServer"), "config"
	if v := str(w32tPolicy, "Type"); v != "" {
		typ = v
	}
	if v := str(w32tPolicy, "NtpServer"); v != "" {
		servers, source = v, "policy"
	}
	ts.Mode = w32TimeMode(typ)
	if ts.Mode == "ntp" || ts.Mode == "all" {
		addTimeServers(ts, source, parseW32TimeServers(servers)...)
	}
	start, ok := dword(w32tService, "Start")
	if !ok && typ == "" && servers == "" {
		return nil // no W32Time configuration readable
	}
	client, cok := dword(w32tNtpClient, "Enabled")
	if v, ok := dword(w32tPolClient, "Enabled"); ok {
		client, cok = v, true
	}
	enabled := (!ok || start != 4) && (!cok || client != 0) && ts.Mode != "none"
	ts.Enabled = &enabled
	return ts
}
