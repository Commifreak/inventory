package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func platformCollectors() map[string]Collector {
	if addonMode {
		return addonCollectors()
	}
	return map[string]Collector{
		protocol.CollectSystem:    collectSystemLinux,
		protocol.CollectSMART:     collectSmartLinux,
		protocol.CollectUpdates:   collectUpdatesLinux,
		protocol.CollectSoftware:  collectSoftwareLinux,
		protocol.CollectAutostart: collectAutostartLinux,
		protocol.CollectEvents:    collectEventsLinux,
	}
}

// Identity identifies this machine.
func Identity() protocol.Identity {
	if addonMode {
		return protocol.Identity{Hostname: addonHostname(), OS: protocol.OSLinux, Arch: runtime.GOARCH,
			HardwareID: addonHardwareID(), MachineID: addonMachineID()}
	}
	h, _ := os.Hostname()
	return protocol.Identity{
		Hostname:   h,
		OS:         protocol.OSLinux,
		Arch:       runtime.GOARCH,
		HardwareID: strings.ToUpper(cleanID(readTrim("/sys/class/dmi/id/product_uuid"))),
		MachineID:  readTrim("/etc/machine-id"),
	}
}

// BootTime returns the system boot time.
func BootTime() time.Time {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "btime "); ok {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return time.Unix(n, 0)
		}
	}
	return time.Time{}
}

func parseKV(path string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(strings.TrimSpace(k), "#") {
			continue
		}
		m[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return m
}

// ---------------------------------------------------------------------------
// system
// ---------------------------------------------------------------------------

func collectSystemLinux(ctx context.Context, _ *State) (any, []string, error) {
	var warns []string
	info := protocol.SystemInfo{}

	osr := parseKV("/etc/os-release")
	if len(osr) == 0 {
		osr = parseKV("/usr/lib/os-release")
	}
	var uts syscall.Utsname
	_ = syscall.Uname(&uts)
	info.OS = protocol.OSInfo{
		Family:        protocol.OSLinux,
		Name:          firstNonEmpty(osr["PRETTY_NAME"], osr["NAME"], "Linux"),
		Version:       firstNonEmpty(osr["VERSION_ID"], osr["BUILD_ID"]),
		DistroID:      osr["ID"],
		DistroVersion: osr["VERSION_ID"],
		Codename:      osr["VERSION_CODENAME"],
		Kernel:        readTrim("/proc/sys/kernel/osrelease"),
		Arch:          runtime.GOARCH,
		BootTime:      BootTime(),
	}
	if tz, err := os.Readlink("/etc/localtime"); err == nil {
		if i := strings.Index(tz, "zoneinfo/"); i >= 0 {
			info.OS.Timezone = tz[i+9:]
		}
	} else if tz := readTrim("/etc/timezone"); tz != "" {
		info.OS.Timezone = tz
	}
	info.OS.TimeSync = linuxTimeSync(ctx, "/")
	info.Boot = linuxBootPerf(ctx)
	// Older journalctl versions have no JSON boot list: no power history.
	if out, err := runCmd(ctx, "journalctl", "--list-boots", "-o", "json", "--no-pager"); err == nil {
		info.Power = parseJournalBoots(out, time.Now())
	}
	info.Security.HSI = linuxHSI(ctx)

	// Hardware
	hw := protocol.HardwareInfo{
		Manufacturer: readTrim("/sys/class/dmi/id/sys_vendor"),
		Model:        readTrim("/sys/class/dmi/id/product_name"),
		SerialNumber: cleanID(readTrim("/sys/class/dmi/id/product_serial")),
		UUID:         cleanID(readTrim("/sys/class/dmi/id/product_uuid")),
		BIOSVendor:   readTrim("/sys/class/dmi/id/bios_vendor"),
		BIOSVersion:  readTrim("/sys/class/dmi/id/bios_version"),
		BIOSDate:     readTrim("/sys/class/dmi/id/bios_date"),
		Board:        strings.TrimSpace(readTrim("/sys/class/dmi/id/board_vendor") + " " + readTrim("/sys/class/dmi/id/board_name")),
		CPUThreads:   runtime.NumCPU(),
	}
	if m := strings.Trim(readTrim("/proc/device-tree/model"), "\x00 "); m != "" && hw.Model == "" {
		hw.Model = m // Raspberry Pi and other boards
	}
	if hw.Model == "" {
		hw.Model = cpuInfoBoard()
	}
	if hw.Manufacturer == "" && strings.HasPrefix(hw.Model, "Raspberry Pi") {
		hw.Manufacturer = "Raspberry Pi"
	}
	cpu, cores, serial := parseCPUInfo()
	hw.CPU, hw.CPUCores = cpu, cores
	if hw.SerialNumber == "" {
		hw.SerialNumber = cleanID(serial)
	}
	if hw.CPUCores == 0 {
		hw.CPUCores = hw.CPUThreads
	}
	if mem := parseKVColon("/proc/meminfo")["MemTotal"]; mem != "" {
		kb, _ := strconv.ParseUint(strings.Fields(mem)[0], 10, 64)
		hw.MemoryBytes = kb * 1024
	}
	if out, err := runCmd(ctx, "systemd-detect-virt"); err == nil {
		v := strings.TrimSpace(out)
		hw.Virtual = v != "" && v != "none"
	}
	if table, err := os.ReadFile("/sys/firmware/dmi/tables/DMI"); err == nil {
		applySMBIOS(&hw, table) // memory slots/modules, expansion slots
	}
	hw.StorageControllers = linuxStorageControllers("/sys")
	hw.GPUs = linuxGPUs(ctx, "/sys")
	hw.Displays = linuxDisplays("/sys")
	info.Hardware = hw

	blk := lsblk(ctx)
	info.Volumes = linuxVolumes(blk)
	info.Network, info.Gateways = linuxNetwork(ctx)
	info.DNS = linuxDNS(ctx)
	if out, err := runCmd(ctx, "iwgetid", "-r"); err == nil {
		info.WiFiSSID = strings.TrimSpace(out)
	} else if out, err := runCmd(ctx, "nmcli", "-t", "-f", "active,ssid", "dev", "wifi"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if s, ok := strings.CutPrefix(l, "yes:"); ok {
				info.WiFiSSID = s
				break
			}
		}
	}

	u, w := linuxUsers(ctx)
	info.Users = u
	warns = append(warns, w...)
	info.Security.SecureBoot = linuxSecureBoot()
	if fileExists("/sys/class/tpm/tpm0") {
		v := readTrim("/sys/class/tpm/tpm0/tpm_version_major")
		if v != "" {
			v += ".0"
		}
		info.Security.TPM = &protocol.TPMInfo{Present: true, Version: v}
	} else {
		info.Security.TPM = &protocol.TPMInfo{Present: false}
	}
	info.Battery = linuxBatteries()
	info.PiPower = piPower(ctx, "/sys/class/hwmon")
	return info, warns, nil
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func parseKVColon(path string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func parseCPUInfo() (model string, cores int, serial string) {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return
	}
	return parseCPUInfoText(string(b))
}

// armCores names common ARM cores by "CPU part" (/proc/cpuinfo has no
// "model name" on many ARM boards).
var armCores = map[string]string{"0xb76": "ARM1176", "0xc07": "ARM Cortex-A7", "0xd03": "ARM Cortex-A53", "0xd04": "ARM Cortex-A35",
	"0xd05": "ARM Cortex-A55", "0xd07": "ARM Cortex-A57", "0xd08": "ARM Cortex-A72", "0xd09": "ARM Cortex-A73", "0xd0b": "ARM Cortex-A76"}

// cpuInfoBoard returns the board model line of /proc/cpuinfo ("Raspberry Pi 4
// Model B Rev 1.4"), which also works where /proc/device-tree is hidden
// (containers).
func cpuInfoBoard() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "Model" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parseCPUInfoText(text string) (model string, cores int, serial string) {
	type pc struct{ phys, core string }
	seen := map[pc]bool{}
	var phys, part, board string
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "model name", "cpu model":
			if model == "" || k == "model name" {
				model = v
			}
		case "Model":
			board = v // board, not CPU (Raspberry Pi)
		case "Hardware":
			if model == "" {
				model = v
			}
		case "CPU part":
			if part == "" {
				part = v
			}
		case "physical id":
			phys = v
		case "core id":
			seen[pc{phys, v}] = true
		case "Serial":
			serial = v
		}
	}
	cores = len(seen)
	if name := armCores[strings.ToLower(part)]; name != "" && (model == "" || strings.HasPrefix(model, "BCM")) {
		model = name
	}
	if model == "" {
		model = board
	}
	return
}

// lsblkDev is a node of "lsblk -J" output.
type lsblkDev struct {
	Name       string     `json:"name"`
	Path       string     `json:"path"`
	Type       string     `json:"type"`
	FSType     string     `json:"fstype"`
	Mountpoint string     `json:"mountpoint"`
	Serial     string     `json:"serial"`
	Tran       string     `json:"tran"`
	Model      string     `json:"model"`
	RM         any        `json:"rm"` // bool or "0"/"1" depending on version
	Children   []lsblkDev `json:"children"`
}

// lsblkFlag reads a boolean lsblk column (true or "1", depending on the version).
func lsblkFlag(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return b == "1"
	case float64:
		return b == 1
	}
	return false
}

func lsblk(ctx context.Context) []lsblkDev {
	out, err := runCmd(ctx, "lsblk", "-J", "-o", "NAME,PATH,TYPE,FSTYPE,MOUNTPOINT,SERIAL,TRAN,MODEL,RM")
	if err != nil {
		return nil
	}
	var r struct {
		Blockdevices []lsblkDev `json:"blockdevices"`
	}
	_ = json.Unmarshal([]byte(out), &r)
	return r.Blockdevices
}

// walkBlk calls fn for every node with its top-level disk and whether an
// encryption layer lies between them.
func walkBlk(devs []lsblkDev, fn func(node, disk lsblkDev, crypt bool)) {
	var rec func(n, disk lsblkDev, crypt bool)
	rec = func(n, disk lsblkDev, crypt bool) {
		if n.Type == "crypt" {
			crypt = true
		}
		fn(n, disk, crypt)
		for _, c := range n.Children {
			rec(c, disk, crypt)
		}
	}
	for _, d := range devs {
		rec(d, d, false)
	}
}

var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true,
	"ntfs": true, "ntfs3": true, "exfat": true, "vfat": true, "jfs": true, "reiserfs": true, "bcachefs": true, "fuseblk": true}

func linuxVolumes(blk []lsblkDev) []protocol.Volume {
	crypt, removable := map[string]bool{}, map[string]bool{}
	walkBlk(blk, func(n, disk lsblkDev, c bool) {
		if n.Mountpoint != "" {
			crypt[n.Mountpoint] = c
			removable[n.Mountpoint] = lsblkFlag(disk.RM)
		}
	})
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()
	var vols []protocol.Volume
	seenDev := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		dev, mnt, fstype := fields[0], unescapeMount(fields[1]), fields[2]
		if !realFS[fstype] || strings.HasPrefix(mnt, "/snap/") || strings.HasPrefix(mnt, "/var/lib/docker") || strings.HasPrefix(mnt, "/run/") {
			continue
		}
		if seenDev[dev] && fstype != "btrfs" {
			continue
		}
		if fstype == "btrfs" && seenDev[dev] {
			continue // btrfs subvolumes share the same space
		}
		seenDev[dev] = true
		var st syscall.Statfs_t
		if err := syscall.Statfs(mnt, &st); err != nil {
			continue
		}
		v := protocol.Volume{Mount: mnt, FS: fstype, Device: dev, SizeBytes: st.Blocks * uint64(st.Bsize), FreeBytes: st.Bavail * uint64(st.Bsize), System: mnt == "/", Removable: removable[mnt] && mnt != "/"}
		if c, ok := crypt[mnt]; ok {
			v.Encrypted = boolPtr(c)
			if c {
				v.Encryption = "LUKS"
			} else if mnt == "/" {
				v.Encryption = "none"
			}
		}
		vols = append(vols, v)
	}
	sort.Slice(vols, func(i, j int) bool { return vols[i].Mount < vols[j].Mount })
	return vols
}

func unescapeMount(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

func skipIface(name string) bool {
	for _, p := range []string{"lo", "veth", "docker", "br-", "virbr", "cni", "flannel", "cali", "vnet", "tap", "hassio"} {
		if name == p || (p != "lo" && strings.HasPrefix(name, p)) {
			return true
		}
	}
	return false
}

func linuxNetwork(ctx context.Context) ([]protocol.NetAdapter, []string) {
	gwByIface := map[string][]string{}
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		for _, l := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(l)
			if len(f) > 2 && f[1] == "00000000" {
				if gw, err := strconv.ParseUint(f[2], 16, 32); err == nil && gw != 0 {
					ip := net.IPv4(byte(gw), byte(gw>>8), byte(gw>>16), byte(gw>>24))
					gwByIface[f[0]] = append(gwByIface[f[0]], ip.String())
				}
			}
		}
	}
	if b, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 10 && f[0] == strings.Repeat("0", 32) && f[1] == "00" && f[4] != strings.Repeat("0", 32) {
				if raw, err := hexIP(f[4]); err == nil {
					gwByIface[f[9]] = append(gwByIface[f[9]], raw.String())
				}
			}
		}
	}
	ifaces, _ := net.Interfaces()
	var out []protocol.NetAdapter
	var gws []string
	for _, ifc := range ifaces {
		if skipIface(ifc.Name) || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		a := protocol.NetAdapter{Name: ifc.Name, MAC: ifc.HardwareAddr.String(), Up: ifc.Flags&net.FlagUp != 0,
			Wireless: fileExists("/sys/class/net/" + ifc.Name + "/wireless"), Gateways: uniqueStrings(gwByIface[ifc.Name])}
		if addrs, err := ifc.Addrs(); err == nil {
			for _, ad := range addrs {
				a.IPs = append(a.IPs, ad.String())
			}
		}
		if len(a.IPs) == 0 && !a.Up {
			continue
		}
		if drv, err := os.Readlink("/sys/class/net/" + ifc.Name + "/device/driver"); err == nil {
			a.Description = filepath.Base(drv)
		}
		linuxLinkSpeed(ctx, "/sys", &a)
		gws = append(gws, a.Gateways...)
		out = append(out, a)
	}
	// How the IPv6 addresses were assigned (temporary, stable, ...).
	if j, err := runCmd(ctx, "ip", "-j", "-6", "addr", "show"); err == nil {
		info := parseIPAddrJSON(j)
		for i := range out {
			out[i].AddrInfo = addrInfoFor(out[i].IPs, info[out[i].Name])
		}
	}
	return out, uniqueStrings(gws)
}

func hexIP(s string) (net.IP, error) {
	if len(s) != 32 {
		return nil, fmt.Errorf("bad ipv6")
	}
	ip := make(net.IP, 16)
	for i := 0; i < 16; i++ {
		v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		ip[i] = byte(v)
	}
	return ip, nil
}

func linuxDNS(ctx context.Context) []string {
	var dns []string
	b, _ := os.ReadFile("/etc/resolv.conf")
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "nameserver" {
			dns = append(dns, f[1])
		}
	}
	// systemd-resolved stub: ask resolvectl for the real servers.
	if len(dns) == 1 && strings.HasPrefix(dns[0], "127.0.0.") && hasCmd("resolvectl") {
		if out, err := runCmd(ctx, "resolvectl", "dns"); err == nil {
			var real []string
			for _, l := range strings.Split(out, "\n") {
				_, v, ok := strings.Cut(l, ":")
				if ok {
					real = append(real, strings.Fields(v)...)
				}
			}
			if len(real) > 0 {
				dns = real
			}
		}
	}
	return uniqueStrings(dns)
}

// parseLoginctlSessions returns the users of the login sessions in the JSON
// output of "loginctl list-sessions -o json"; greeter, lock screen and
// service manager sessions are left out.
func parseLoginctlSessions(out string) []string {
	var sessions []struct {
		User  string `json:"user"`
		Class string `json:"class"`
	}
	if json.Unmarshal([]byte(out), &sessions) != nil {
		return nil
	}
	var users []string
	for _, s := range sessions {
		if s.User != "" && (s.Class == "" || s.Class == "user" || s.Class == "user-early") {
			users = append(users, s.User)
		}
	}
	return uniqueStrings(users)
}

// systemd < 256: "New session 3 of user bob."; newer: "New session '3' of
// user 'bob' with class 'user' and type 'tty'."
var logindSessionRe = regexp.MustCompile(`^(\S+) \S+ systemd-logind\[\d+\]: New session '?[^' ]+'? of user '?([^'\s]+?)'?(?:\.$| with )`)

// parseLogindJournal returns the latest login per user from systemd-logind
// journal lines ("-o short-iso"). skip filters system accounts (display
// managers log in as gdm, lightdm, ...).
func parseLogindJournal(out string, skip func(string) bool) []protocol.UserLogon {
	latest := map[string]protocol.UserLogon{}
	for _, l := range strings.Split(out, "\n") {
		m := logindSessionRe.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil || skip(m[2]) {
			continue
		}
		t, err := parseShortISO(m[1])
		if err != nil {
			continue
		}
		if cur, ok := latest[m[2]]; !ok || t.After(cur.Time) {
			latest[m[2]] = protocol.UserLogon{User: m[2], Time: t}
		}
	}
	var logons []protocol.UserLogon
	for _, v := range latest {
		logons = append(logons, v)
	}
	sort.Slice(logons, func(i, j int) bool { return logons[i].Time.After(logons[j].Time) })
	return logons
}

// isSystemUser reports accounts with a UID below 1000 other than root.
func isSystemUser(name string) bool {
	if name == "root" {
		return false
	}
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	uid, err := strconv.Atoi(u.Uid)
	return err == nil && uid < 1000
}

// userName resolves a numeric user ID to its name.
func userName(s string) string {
	if _, err := strconv.Atoi(s); err == nil {
		if u, err := user.LookupId(s); err == nil {
			return u.Username
		}
	}
	return s
}

var lastDateRe = regexp.MustCompile(`\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d{1,2}) (\d\d:\d\d:\d\d) (\d{4})\b`)

// linuxCurrentUsers lists the signed-in users. Sessions come from
// systemd-logind: distributions without utmp (Ubuntu 26.04) make who print
// UIDs or nothing.
func linuxCurrentUsers(ctx context.Context) []string {
	var users []string
	if out, err := runCmd(ctx, "loginctl", "list-sessions", "-o", "json"); err == nil {
		users = parseLoginctlSessions(out)
	}
	if len(users) == 0 {
		if out, err := runCmd(ctx, "who"); err == nil {
			for _, l := range strings.Split(out, "\n") {
				if f := strings.Fields(l); len(f) > 0 {
					users = append(users, userName(f[0]))
				}
			}
			users = uniqueStrings(users)
		}
	}
	return users
}

// signedInUsers is sent with the enrollment; nil (unknown) in the Home
// Assistant add-on, which has no user sessions.
func signedInUsers(ctx context.Context) []string {
	if managedBy() != "" {
		return nil
	}
	return append([]string{}, linuxCurrentUsers(ctx)...)
}

func linuxUsers(ctx context.Context) (protocol.UsersInfo, []string) {
	var u protocol.UsersInfo
	var warns []string
	u.CurrentUsers = linuxCurrentUsers(ctx)
	out, err := runCmd(ctx, "last", "-F", "-w", "-n", "200")
	if err != nil && hasCmd("wtmpdb") {
		out, err = runCmd(ctx, "wtmpdb", "last", "-F", "-n", "200")
	}
	if err != nil {
		// Neither wtmp nor wtmpdb (Ubuntu 26.04 ships neither by default):
		// the logins logged by systemd-logind.
		if jout, jerr := runCmd(ctx, "journalctl", "-u", "systemd-logind", "--no-pager", "-q", "-o", "short-iso", "--since=-90d"); jerr == nil {
			u.LastLogons = parseLogindJournal(jout, isSystemUser)
			err = nil
			out = ""
		}
	}
	if err == nil && out != "" {
		latest := map[string]protocol.UserLogon{}
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if len(f) < 3 || f[0] == "reboot" || f[0] == "wtmp" || f[0] == "wtmpdb" || f[0] == "shutdown" {
				continue
			}
			m := lastDateRe.FindStringSubmatchIndex(l)
			if m == nil {
				continue
			}
			t, err := time.ParseInLocation("Mon Jan 2 15:04:05 2006", strings.Join(strings.Fields(l[m[0]:m[1]]), " "), time.Local)
			if err != nil {
				continue
			}
			pre := strings.Fields(l[:m[0]])
			from := ""
			if len(pre) >= 3 && !strings.HasPrefix(pre[2], ":") {
				from = pre[2]
			}
			if cur, ok := latest[f[0]]; !ok || t.After(cur.Time) {
				latest[f[0]] = protocol.UserLogon{User: f[0], Time: t, From: from}
			}
		}
		for _, v := range latest {
			u.LastLogons = append(u.LastLogons, v)
		}
		sort.Slice(u.LastLogons, func(i, j int) bool { return u.LastLogons[i].Time.After(u.LastLogons[j].Time) })
	} else if err != nil {
		warns = append(warns, "last logons: "+err.Error())
	}
	var groups []string
	for _, g := range []string{"sudo", "wheel", "admin"} {
		grp, err := user.LookupGroup(g)
		if err != nil {
			continue
		}
		groups = append(groups, g)
		u.Admins = append(u.Admins, groupMembers(grp.Gid)...)
	}
	u.Admins = uniqueStrings(append([]string{"root"}, u.Admins...))
	u.AdminGroup = "root, " + strings.Join(groups, ", ")
	return u, warns
}

// groupMembers lists explicit members and users with that primary group.
func groupMembers(gid string) []string {
	var out []string
	if b, err := os.ReadFile("/etc/group"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Split(l, ":")
			if len(f) == 4 && f[2] == gid && f[3] != "" {
				out = append(out, strings.Split(f[3], ",")...)
			}
		}
	}
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Split(l, ":")
			if len(f) >= 4 && f[3] == gid {
				out = append(out, f[0])
			}
		}
	}
	return out
}

const (
	efiGlobal = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	efiImgDB  = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
)

func linuxSecureBoot() *protocol.SecureBootInfo {
	sb := &protocol.SecureBootInfo{}
	vars := "/sys/firmware/efi/efivars/"
	v, err := os.ReadFile(vars + "SecureBoot-" + efiGlobal)
	if err != nil || len(v) < 5 {
		return sb // no UEFI or no Secure Boot variables
	}
	sb.Supported = true
	sb.Enabled = v[4] == 1
	db, _ := os.ReadFile(vars + "db-" + efiImgDB)
	kek, _ := os.ReadFile(vars + "KEK-" + efiGlobal)
	applySecureBootCerts(sb, db, kek)
	return sb
}

func linuxBatteries() []protocol.Battery {
	var out []protocol.Battery
	matches, _ := filepath.Glob("/sys/class/power_supply/*")
	for _, p := range matches {
		if readTrim(p+"/type") != "Battery" || readTrim(p+"/scope") == "Device" {
			continue
		}
		num := func(name string) float64 {
			v, _ := strconv.ParseFloat(readTrim(p+"/"+name), 64)
			return v
		}
		full, design := num("energy_full")/1000, num("energy_full_design")/1000 // µWh -> mWh
		if design == 0 {
			volt := num("voltage_min_design") / 1e6
			full, design = num("charge_full")/1000*volt, num("charge_full_design")/1000*volt
		}
		if design == 0 {
			continue
		}
		b := protocol.Battery{Name: filepath.Base(p), DesignCapacity: design, FullChargeCapacity: full, HealthPercent: full / design * 100,
			CycleCount: int(num("cycle_count")), Status: readTrim(p + "/status")}
		if m := readTrim(p + "/model_name"); m != "" {
			b.Name += " (" + m + ")"
		}
		out = append(out, b)
	}
	return out
}

// ---------------------------------------------------------------------------
// smart
// ---------------------------------------------------------------------------

func collectSmartLinux(ctx context.Context, st *State) (any, []string, error) {
	data, warns, err := smartLinux(ctx)
	// Software RAID is reported with the disks, also without smartctl.
	if arrays := linuxRAID(ctx); len(arrays) > 0 {
		sd, _ := data.(protocol.SmartData)
		if data == nil {
			sd.Source = "sysfs"
			warns = append(warns, err.Error())
			err = nil
		}
		sd.Arrays = arrays
		data = sd
	}
	return data, warns, err
}

// systemDisks returns the disks holding the root file system: all of them
// when "/" is on software RAID or LVM spanning several disks.
func systemDisks(blk []lsblkDev) systemDiskSet {
	var set systemDiskSet
	walkBlk(blk, func(n, disk lsblkDev, _ bool) {
		if n.Mountpoint == "/" && !slices.Contains(set.paths, disk.Path) {
			set.paths = append(set.paths, disk.Path)
			if disk.Serial != "" {
				set.serials = append(set.serials, disk.Serial)
			}
		}
	})
	return set
}

type systemDiskSet struct{ paths, serials []string }

// has reports whether a disk reported by smartctl (/dev/sda, /dev/nvme0)
// is one of the system disks (/dev/sda, /dev/nvme0n1).
func (s systemDiskSet) has(d protocol.Disk) bool {
	for _, sn := range s.serials {
		if d.Serial != "" && strings.EqualFold(d.Serial, sn) {
			return true
		}
	}
	for _, p := range s.paths {
		if d.Device != "" && (p == d.Device || strings.HasPrefix(p, d.Device+"n")) {
			return true
		}
	}
	return false
}

func smartLinux(ctx context.Context) (any, []string, error) {
	blk := lsblk(ctx)
	sys := systemDisks(blk)
	usb := map[string]bool{}
	walkBlk(blk, func(n, disk lsblkDev, _ bool) {
		if disk.Tran == "usb" {
			usb[disk.Path] = true
			if disk.Serial != "" {
				usb[disk.Serial] = true
			}
		}
	})
	// SD cards and eMMC have no SMART; list them so they are visible, with
	// eMMC wear data where available. Their errors come from the kernel log.
	mmc := mmcDisks("/sys/block", sys)

	bin := "smartctl"
	if !hasCmd(bin) {
		for _, p := range []string{"/usr/sbin/smartctl", "/sbin/smartctl", "/usr/local/sbin/smartctl"} {
			if fileExists(p) {
				bin = p
			}
		}
	}
	if !hasCmd(bin) && !fileExists(bin) {
		if len(mmc) > 0 {
			return protocol.SmartData{Source: "sysfs (smartctl not installed)", Disks: mmc},
				[]string{"smartctl not found - install smartmontools for USB/SATA/NVMe disks"}, nil
		}
		return nil, nil, fmt.Errorf("smartctl not found - install the smartmontools package")
	}
	disks, version, warns, err := SmartctlDisks(ctx, bin)
	if err != nil {
		if len(mmc) > 0 {
			return protocol.SmartData{Source: "sysfs", Disks: mmc}, append(warns, "smartctl: "+err.Error()), nil
		}
		return nil, warns, err
	}
	for i := range disks {
		d := &disks[i]
		if sys.has(*d) {
			d.System = true
		}
		if usb[d.Device] || (d.Serial != "" && usb[d.Serial]) {
			d.External, d.Bus = true, "USB"
		}
	}
	disks = append(disks, mmc...)
	return protocol.SmartData{Source: version, Disks: disks}, warns, nil
}

var mmcNameRe = regexp.MustCompile(`^mmcblk\d+$`)

// mmcDisks describes SD cards and eMMC devices from sysfs.
func mmcDisks(sysBlock string, sys systemDiskSet) []protocol.Disk {
	entries, _ := os.ReadDir(sysBlock)
	var out []protocol.Disk
	for _, e := range entries {
		name := e.Name()
		if !mmcNameRe.MatchString(name) {
			continue
		}
		dev := filepath.Join(sysBlock, name, "device")
		typ := readTrim(filepath.Join(dev, "type")) // "SD" or "MMC"
		d := protocol.Disk{Device: "/dev/" + name, Model: readTrim(filepath.Join(dev, "name")), Serial: readTrim(filepath.Join(dev, "serial")),
			Protocol: typ, MediaType: "Flash", Bus: typ, System: slices.Contains(sys.paths, "/dev/"+name)}
		if typ == "MMC" {
			d.Bus = "eMMC"
		}
		if d.Serial != "" && d.Model != "" {
			d.Serial = d.Model + "-" + d.Serial // card serials are only unique per vendor
		}
		if sectors, err := strconv.ParseUint(readTrim(filepath.Join(sysBlock, name, "size")), 10, 64); err == nil {
			d.SizeBytes = sectors * 512
		}
		if date := readTrim(filepath.Join(dev, "date")); date != "" {
			d.Firmware = "manufactured " + date
		}
		// eMMC 5.0+: life_time "0xA 0xB" (estimates in 10% steps, 0x0B = exceeded), pre_eol_info.
		if lt := strings.Fields(readTrim(filepath.Join(dev, "life_time"))); len(lt) > 0 {
			max := 0
			for _, v := range lt {
				if n, err := strconv.ParseInt(strings.TrimPrefix(v, "0x"), 16, 64); err == nil && int(n) > max {
					max = int(n)
				}
			}
			if max > 0 {
				used := max * 10
				d.PercentUsed = &used
			}
		}
		switch readTrim(filepath.Join(dev, "pre_eol_info")) {
		case "0x02", "0x2":
			d.Messages = append(d.Messages, "eMMC reserved blocks: warning (80% consumed)")
		case "0x03", "0x3":
			d.Messages = append(d.Messages, "eMMC reserved blocks: urgent (90% consumed)")
			d.HealthPassed = boolPtr(false)
		}
		out = append(out, d)
	}
	return out
}

// piPower reads the Raspberry Pi throttling state: "vcgencmd get_throttled"
// if available, otherwise the rpi_volt hwmon alarm (current state only).
func piPower(ctx context.Context, hwmonDir string) *protocol.PiPowerInfo {
	if hasCmd("vcgencmd") {
		if out, err := runCmd(ctx, "vcgencmd", "get_throttled"); err == nil {
			if p := parseThrottled(out); p != nil {
				return p
			}
		}
	}
	dirs, _ := filepath.Glob(filepath.Join(hwmonDir, "hwmon*"))
	for _, d := range dirs {
		if readTrim(filepath.Join(d, "name")) == "rpi_volt" {
			return &protocol.PiPowerInfo{Source: "hwmon", UndervoltageNow: readTrim(filepath.Join(d, "in0_lcrit_alarm")) == "1"}
		}
	}
	return nil
}

// parseThrottled decodes "throttled=0x50005".
func parseThrottled(out string) *protocol.PiPowerInfo {
	_, v, ok := strings.Cut(strings.TrimSpace(out), "=")
	if !ok {
		return nil
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(v), "0x"), 16, 32)
	if err != nil {
		return nil
	}
	bit := func(i uint) bool { return n&(1<<i) != 0 }
	return &protocol.PiPowerInfo{Source: "vcgencmd", Raw: v,
		UndervoltageNow: bit(0), FreqCappedNow: bit(1), ThrottledNow: bit(2), SoftTempLimitNow: bit(3),
		UndervoltageSinceBoot: bit(16), FreqCappedSinceBoot: bit(17), ThrottledSinceBoot: bit(18), SoftTempLimitSinceBoot: bit(19)}
}
