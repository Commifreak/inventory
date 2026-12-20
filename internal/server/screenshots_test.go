package server

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// demoAgentVersion is the agent version shown in the README screenshots.
const demoAgentVersion = "1.1.0"

// TestScreenshots writes the pages of the README screenshots, rendered from
// fictional demo data, as static HTML to $SCREENSHOT_DIR (with app.css,
// app.js and the icons next to them). scripts/screenshots.sh runs it and
// turns the pages into docs/screenshots/*.png with Playwright.
func TestScreenshots(t *testing.T) {
	out := os.Getenv("SCREENSHOT_DIR")
	if out == "" {
		t.Skip("set SCREENSHOT_DIR (scripts/screenshots.sh)")
	}
	s, ts, _ := newTestServer(t)
	s.cfg.BaseURL = "https://inventory.example.com"
	// Supported Windows 11 releases (the test data only knows older ones).
	s.eol.prods["windows"] = append(s.eol.prods["windows"], eolCycle{Cycle: "11-25h2-w", EOL: []byte(`"2027-10-12"`)}, eolCycle{Cycle: "11-25h2-e", EOL: []byte(`"2028-10-10"`)})
	ctx := context.Background()
	now := time.Now()
	toks, _ := s.store.ListTokens(ctx)
	family, _ := s.store.CreateArea(ctx, "Family", "inventory-family")
	_ = s.store.UpdateArea(ctx, 1, "Office", "inventory-office")
	_ = s.store.SetAreaRecipients(ctx, family.ID, []string{"family@example.com"})
	tokF, _ := s.store.CreateToken(ctx, randomToken(24), "Family", family.ID)

	type dev struct {
		host, os, arch, token string
		mod                   func(*protocol.Report)
		lastSeen              time.Duration
	}
	sys := func(r *protocol.Report, f func(*protocol.SystemInfo)) {
		sec := r.Sections[protocol.CollectSystem]
		si := sec.Data.(protocol.SystemInfo)
		f(&si)
		sec.Data = si
		r.Sections[protocol.CollectSystem] = sec
	}
	setSec := func(r *protocol.Report, name string, data any) {
		r.Sections[name] = protocol.Section{CollectedAt: now, Data: data}
	}
	healthy := func(model, serial string, temp, used int) protocol.Disk {
		return protocol.Disk{Device: "/dev/nvme0", Model: model, Serial: serial, Protocol: "NVMe", MediaType: "SSD", Bus: "NVMe", System: true, SizeBytes: 1000 << 30,
			SmartSupported: true, SmartEnabled: true, HealthPassed: ptr(true), Temperature: ptr(temp), PercentUsed: ptr(used), AvailableSpare: ptr(100), SpareThreshold: ptr(10),
			PowerOnHours: ptr(int64(5400)), MediaErrors: ptr(int64(0)), CriticalWarning: ptr(0)}
	}
	win11 := func(r *protocol.Report, edition string) {
		sys(r, func(si *protocol.SystemInfo) {
			si.OS = protocol.OSInfo{Family: "windows", Name: "Windows 11 " + edition, Version: "10.0.26200.7462", DisplayVersion: "25H2", Arch: "amd64", Edition: edition, BootTime: now.Add(-26 * time.Hour)}
			si.Security.Defender.RealTimeProtection = true
			si.Security.SecureBoot.DBHasWindowsUEFICA2023 = ptr(true)
			si.Security.SecureBoot.DBHasMicrosoftUEFICA2023 = ptr(true)
			si.Security.SecureBoot.ServicingStatus = "Updated"
			si.Security.SecureBoot.BootManager2023 = ptr(true)
			si.Security.TPM = &protocol.TPMInfo{Present: true, Version: "2.0"}
			si.Security.SmartAppControl = "off"
			si.Security.Firewall = []protocol.FirewallProfile{{Name: "Domain", Enabled: true}, {Name: "Private", Enabled: true, Active: true}, {Name: "Public", Enabled: true}}
			si.Volumes = []protocol.Volume{{Mount: "C:", FS: "NTFS", SizeBytes: 950 << 30, FreeBytes: 512 << 30, System: true, Encrypted: ptr(true), Encryption: "BitLocker (on)"}}
		})
	}
	okUpdates := protocol.UpdatesData{Manager: "Windows Update", LastSearch: now.Add(-3 * time.Hour), LastInstall: now.Add(-5 * 24 * time.Hour), AutoUpdates: ptr(true), Source: "Windows Update",
		History: []protocol.UpdateHistoryEntry{{Title: "2026-11 Cumulative Update for Windows 11 Version 24H2 (KB5068861)", Date: now.Add(-5 * 24 * time.Hour), Result: "Succeeded"}}}
	devices := []dev{
		{"WORKSTATION-01", "windows", "amd64", toks[0].Token, func(r *protocol.Report) {
			win11(r, "Pro")
			sys(r, func(si *protocol.SystemInfo) {
				si.Hardware.Manufacturer, si.Hardware.Model, si.Hardware.CPU = "ASUS", "PRIME B650-PLUS", "AMD Ryzen 7 7700"
				si.Hardware.MemoryModules = []protocol.MemoryModule{
					{Locator: "DIMM_A2", Installed: true, SizeBytes: 16 << 30, Type: "DDR5", FormFactor: "DIMM", SpeedMTs: 5600, ConfiguredMTs: 5200, Manufacturer: "Kingston", PartNumber: "KF556C40-16"},
					{Locator: "DIMM_B2", Installed: true, SizeBytes: 16 << 30, Type: "DDR5", FormFactor: "DIMM", SpeedMTs: 5600, ConfiguredMTs: 5200, Manufacturer: "Kingston", PartNumber: "KF556C40-16"},
					{Locator: "DIMM_A1"}, {Locator: "DIMM_B1"}}
				si.Hardware.MemoryBytes, si.Hardware.MemorySlots, si.Hardware.MemoryMaxBytes = 32<<30, 4, 192<<30
				si.Hardware.GPUs = []protocol.GPU{{Name: "NVIDIA GeForce RTX 4060", Vendor: "NVIDIA", VRAMBytes: 8 << 30, DriverVersion: "32.0.15.6614", DriverPackage: "NVIDIA 566.14", DriverDate: now.AddDate(0, -1, 0)}}
				si.Power = []protocol.PowerSession{{Start: now.Add(-26 * time.Hour), SleepCount: 1, SleepSeconds: 8 * 3600,
					Sleeps: []protocol.SleepPhase{{Start: now.Add(-16 * time.Hour), End: now.Add(-8 * time.Hour)}}},
					{Start: now.AddDate(0, 0, -4), End: now.Add(-26*time.Hour - 2*time.Minute), EndKind: "restart", By: `WORKSTATION-01\anna`, ByProcess: "Start menu", SleepCount: 3, SleepSeconds: 30 * 3600,
						Sleeps: []protocol.SleepPhase{{Start: now.AddDate(0, 0, -4).Add(9 * time.Hour), End: now.AddDate(0, 0, -3)}, {Start: now.AddDate(0, 0, -3).Add(10 * time.Hour), End: now.AddDate(0, 0, -3).Add(11 * time.Hour)}, {Start: now.AddDate(0, 0, -2), End: now.AddDate(0, 0, -2).Add(8 * time.Hour)}}},
					{Start: now.AddDate(0, 0, -6), EndKind: "unexpected"},
					{Start: now.AddDate(0, 0, -9), End: now.AddDate(0, 0, -6).Add(-20 * time.Minute), EndKind: "shutdown", By: `NT AUTHORITY\SYSTEM`, ByProcess: "Windows Update"}}
				si.Hardware.Displays = []protocol.Display{
					{Name: "DELL U2723QE", Manufacturer: "Dell", Serial: "DEMO27Q01", Year: 2024, Week: 18, WidthMM: 597, HeightMM: 336, DiagonalInch: 27, Width: 3840, Height: 2160, MaxRefreshHz: 60, Connection: "DisplayPort"},
					{Name: "LG ULTRAGEAR", Manufacturer: "LG Electronics", Serial: "DEMO24G02", Year: 2021, Week: 40, WidthMM: 527, HeightMM: 296, DiagonalInch: 23.8, Width: 1920, Height: 1080, MaxRefreshHz: 144, Connection: "HDMI"}}
				si.OS.TimeSync = &protocol.TimeSync{Service: "w32time", Mode: "ntp", Enabled: ptr(true), Servers: []protocol.TimeServer{{Name: "time.windows.com", Source: "config"}}}
				si.Boot = &protocol.BootPerf{FastStartup: ptr(false), SlowestBoot: now.Add(-26 * time.Hour), Boots: []protocol.BootRecord{
					{Time: now.Add(-26 * time.Hour), TotalMs: 38400, Phases: []protocol.BootPhase{{Name: "main path", Ms: 14100}, {Name: "post boot", Ms: 24300}}},
					{Time: now.AddDate(0, 0, -4), TotalMs: 52100, AfterUpdate: true}, {Time: now.AddDate(0, 0, -8), TotalMs: 36900}},
					Slowest: []protocol.BootDelay{{Name: "Microsoft OneDrive", File: "OneDrive.exe", Kind: "app", Ms: 3100}, {Name: "Windows Search", File: "WSearch", Kind: "service", Ms: 1800}}}
			})
			setSec(r, protocol.CollectSMART, protocol.SmartData{Source: "smartctl 7.5", Disks: []protocol.Disk{healthy("Samsung SSD 990 PRO 1TB", "S7X1", 38, 3)}})
			setSec(r, protocol.CollectUpdates, okUpdates)
			delete(r.Sections, protocol.CollectEvents)
		}, 0},
		{"LAPTOP-02", "windows", "amd64", toks[0].Token, func(r *protocol.Report) {
			win11(r, "Home")
			sys(r, func(si *protocol.SystemInfo) {
				si.Hardware.Manufacturer, si.Hardware.Model = "LENOVO", "ThinkPad T14 Gen 3"
			})
			up := okUpdates
			up.PendingCount, up.SecurityCount = 2, 1
			up.Pending = []protocol.PendingUpdate{{Title: "2026-11 Security Update for Windows 11 (KB5070001)", KB: "KB5070001", Security: true, Category: "Security Updates"},
				{Title: "Intel - Display - 31.0.101.5590", Category: "Drivers"}}
			setSec(r, protocol.CollectUpdates, up)
			delete(r.Sections, protocol.CollectEvents)
		}, 0},
		{"OFFICE-PC", "windows", "amd64", toks[0].Token, func(r *protocol.Report) {
			sys(r, func(si *protocol.SystemInfo) {
				si.Security.TPM = &protocol.TPMInfo{Present: true, Version: "2.0"}
				si.Security.Firewall = []protocol.FirewallProfile{{Name: "Domain", Enabled: true}, {Name: "Private", Enabled: true}, {Name: "Public", Enabled: false, Active: true}}
			})
		}, 0},
		{"nas", "linux", "amd64", tokF.Token, func(r *protocol.Report) {
			sys(r, func(si *protocol.SystemInfo) {
				si.OS = protocol.OSInfo{Family: "linux", Name: "Debian GNU/Linux 12 (bookworm)", Version: "12", DistroID: "debian", DistroVersion: "12", Kernel: "6.1.0-27-amd64", Arch: "amd64", BootTime: now.Add(-40 * 24 * time.Hour)}
				si.Hardware.Manufacturer, si.Hardware.Model, si.Hardware.CPU = "HP", "ProDesk 400 G6", "Intel Core i5-9500T"
				si.Security = protocol.SecurityInfo{SecureBoot: &protocol.SecureBootInfo{Supported: true, Enabled: true}, TPM: &protocol.TPMInfo{Present: true, Version: "2.0"}}
				si.Volumes = []protocol.Volume{{Mount: "/", FS: "ext4", SizeBytes: 230 << 30, FreeBytes: 180 << 30, System: true}, {Mount: "/srv/data", FS: "ext4", SizeBytes: 3700 << 30, FreeBytes: 1900 << 30}}
				si.Hardware.GPUs = []protocol.GPU{{Name: "Intel UHD Graphics 630", Vendor: "Intel", Driver: "i915", Integrated: true}}
				si.OS.TimeSync = &protocol.TimeSync{Service: "chrony", Enabled: ptr(true), Servers: []protocol.TimeServer{{Name: "fritz.box", Source: "dhcp"}, {Name: "2.debian.pool.ntp.org", Source: "config"}}}
				si.Boot = &protocol.BootPerf{Boots: []protocol.BootRecord{{Time: now.Add(-40 * 24 * time.Hour), TotalMs: 21400, Phases: []protocol.BootPhase{
					{Name: "firmware", Ms: 6200}, {Name: "loader", Ms: 1100}, {Name: "kernel", Ms: 2300}, {Name: "userspace", Ms: 11800}}}},
					Slowest: []protocol.BootDelay{{Name: "docker.service", Kind: "unit", Ms: 4100}, {Name: "smbd.service", Kind: "unit", Ms: 900}}}
			})
			hdd := func(dev, model, serial string, realloc int64) protocol.Disk {
				return protocol.Disk{Device: dev, Model: model, Serial: serial, Protocol: "ATA", MediaType: "HDD", Bus: "SATA", SizeBytes: 4000 << 30, SmartSupported: true, SmartEnabled: true,
					HealthPassed: ptr(true), Temperature: ptr(36), PowerOnHours: ptr(int64(31000)), Reallocated: ptr(realloc), Pending: ptr(int64(0)), Uncorrectable: ptr(int64(0))}
			}
			ssd := healthy("Crucial MX500 250GB", "C1", 31, 12)
			ssd.Device, ssd.Protocol, ssd.Bus, ssd.SizeBytes = "/dev/sda", "ATA", "SATA", 250<<30
			ssd.AvailableSpare, ssd.SpareThreshold, ssd.MediaErrors, ssd.CriticalWarning = nil, nil, nil, nil
			ssd.Reallocated, ssd.Pending, ssd.Uncorrectable, ssd.PowerCycles = ptr(int64(0)), ptr(int64(0)), ptr(int64(0)), ptr(int64(212))
			zero := int64(0)
			setSec(r, protocol.CollectSMART, protocol.SmartData{Source: "smartctl 7.4", Disks: []protocol.Disk{ssd, hdd("/dev/sdb", "WDC WD40EFRX-68N32N0", "WD-1", 0), hdd("/dev/sdc", "WDC WD40EFRX-68N32N0", "WD-2", 24)},
				Arrays: []protocol.RAIDArray{{Name: "md0", Level: "raid1", State: "clean", SizeBytes: 3700 << 30, RaidDisks: 2, SyncAction: "idle", LastSyncAction: "check", MismatchCount: &zero,
					Members:   []protocol.RAIDMember{{Device: "sdb1", State: "in_sync", Errors: &zero}, {Device: "sdc1", State: "in_sync", Errors: &zero}},
					LastCheck: now.AddDate(0, 0, -12), LogSince: now.AddDate(0, 0, -90), NextCheck: now.AddDate(0, 0, 18), CheckSchedule: "systemd timer mdcheck_start"}}})
			setSec(r, protocol.CollectUpdates, protocol.UpdatesData{Manager: "apt", PendingCount: 3, SecurityCount: 1, LastSearch: now.Add(-time.Hour), Pending: []protocol.PendingUpdate{
				{Title: "openssl", Version: "3.0.15-1~deb12u2", Security: true}, {Title: "tzdata", Version: "2026a-0+deb12u1"}, {Title: "linux-image-amd64", Version: "6.1.119-1"}},
				Firmware: &protocol.FirmwareInfo{MetadataUpdated: now.Add(-20 * time.Hour), Devices: []protocol.FirmwareDevice{
					{Name: "System Firmware", Vendor: "HP", Version: "02.15.00", Updatable: true, Update: &protocol.FirmwareRelease{Version: "02.17.01", Summary: "Security and stability fixes", Urgency: "high", Released: now.AddDate(0, 0, -21)}},
					{Name: "UEFI dbx", Vendor: "Linux Foundation", Version: "371", Updatable: true},
					{Name: "CT250MX500SSD1", Vendor: "Crucial", Version: "M3CR046", Updatable: true}}}})
			setSec(r, protocol.CollectSoftware, protocol.SoftwareData{Items: []protocol.SoftwareItem{{Name: "docker-ce", Version: "5:27.3.1-1~debian.12~bookworm", Source: "dpkg"}, {Name: "samba", Version: "2:4.17.12+dfsg-0+deb12u1", Source: "dpkg"}}})
			delete(r.Sections, protocol.CollectEvents)
		}, 0},
		{"raspberrypi", "linux", "arm64", tokF.Token, func(r *protocol.Report) {
			sys(r, func(si *protocol.SystemInfo) {
				si.OS = protocol.OSInfo{Family: "linux", Name: "Debian GNU/Linux 12 (bookworm)", Version: "12", DistroID: "debian", Kernel: "6.6.51+rpt-rpi-v8", Arch: "arm64", BootTime: now.Add(-9 * 24 * time.Hour)}
				si.Hardware = protocol.HardwareInfo{Manufacturer: "Raspberry Pi", Model: "Raspberry Pi 4 Model B Rev 1.4", CPU: "ARM Cortex-A72", CPUCores: 4, CPUThreads: 4, MemoryBytes: 4 << 30}
				si.Security = protocol.SecurityInfo{SecureBoot: &protocol.SecureBootInfo{}, TPM: &protocol.TPMInfo{}}
				si.Volumes = []protocol.Volume{{Mount: "/", FS: "ext4", SizeBytes: 29 << 30, FreeBytes: 21 << 30, System: true, Encrypted: ptr(false), Encryption: "none"}}
				si.PiPower = &protocol.PiPowerInfo{Source: "vcgencmd", UndervoltageSinceBoot: true, ThrottledSinceBoot: true}
			})
			setSec(r, protocol.CollectSMART, protocol.SmartData{Source: "sysfs", Disks: []protocol.Disk{{Device: "/dev/mmcblk0", Model: "SD32G", Protocol: "SD", MediaType: "Flash", Bus: "SD", System: true, SizeBytes: 31 << 30}}})
			setSec(r, protocol.CollectUpdates, protocol.UpdatesData{Manager: "apt", LastSearch: now.Add(-2 * time.Hour)})
			setSec(r, protocol.CollectEvents, protocol.EventsData{Since: now.Add(-24 * time.Hour), Events: []protocol.CriticalEvent{
				{Kind: protocol.EventUndervoltage, Time: now.Add(-5 * time.Hour), Source: "kernel", Message: "hwmon hwmon1: Undervoltage detected!", Key: "uv1"}}})
		}, 0},
		{"MacBook-Air", "darwin", "arm64", tokF.Token, func(r *protocol.Report) {
			sys(r, func(si *protocol.SystemInfo) {
				si.OS = protocol.OSInfo{Family: "darwin", Name: "macOS Sequoia 15.7", Version: "15.7", Arch: "arm64", BootTime: now.Add(-3 * 24 * time.Hour)}
				si.Hardware = protocol.HardwareInfo{Manufacturer: "Apple", Model: "MacBook Air (M2, 2022)", CPU: "Apple M2", CPUCores: 8, CPUThreads: 8, MemoryBytes: 16 << 30}
				si.Security = protocol.SecurityInfo{SecureBoot: &protocol.SecureBootInfo{Supported: true, Enabled: true}, Firewall: []protocol.FirewallProfile{{Name: "Application firewall", Enabled: true, Active: true}}}
				si.Volumes = []protocol.Volume{{Mount: "/", FS: "apfs", SizeBytes: 460 << 30, FreeBytes: 210 << 30, System: true, Encrypted: ptr(true), Encryption: "FileVault"}}
			})
			setSec(r, protocol.CollectSMART, protocol.SmartData{Source: "smartctl 7.5", Disks: []protocol.Disk{healthy("APPLE SSD AP0512Z", "A1", 33, 2)}})
			setSec(r, protocol.CollectUpdates, protocol.UpdatesData{Manager: "softwareupdate", LastSearch: now.Add(-4 * time.Hour)})
			delete(r.Sections, protocol.CollectEvents)
		}, 3 * 24 * time.Hour},
	}
	ids := map[string]string{}
	for _, d := range devices {
		var er protocol.EnrollResponse
		postJSON(t, ts.URL+protocol.APIPrefix+"/enroll", "", protocol.EnrollRequest{Token: d.token, AgentVersion: demoAgentVersion,
			Identity: protocol.Identity{Hostname: d.host, OS: d.os, Arch: d.arch, HardwareID: "HW-" + d.host}}, &er)
		ids[d.host] = er.DeviceID
		rep := sampleReport(now)
		rep.AgentVersion = demoAgentVersion
		d.mod(&rep)
		postJSON(t, ts.URL+"/api/agent/v1/report", er.Credential, rep, nil)
		var diag *protocol.AgentDiagnostics
		if d.os == "windows" {
			diag = &protocol.AgentDiagnostics{Settings: demoSettings(d.host, now)}
		}
		postJSON(t, ts.URL+"/api/agent/v1/checkin", er.Credential, protocol.CheckinRequest{AgentVersion: demoAgentVersion, Diagnostics: diag}, nil)
		if d.lastSeen > 0 {
			s.store.DB.Exec(`UPDATE devices SET last_seen_at=? WHERE id=?`, now.Add(-d.lastSeen).Unix(), er.DeviceID)
		}
	}
	// A software update for the change log, SMART trend for one disk.
	{
		rep := sampleReport(now.Add(time.Minute))
		sec := rep.Sections[protocol.CollectSoftware]
		sec.Data = protocol.SoftwareData{Items: []protocol.SoftwareItem{{Name: "7-Zip", Version: "24.08", Source: "registry", Scope: "machine"}, officeItem,
			{Name: "Mozilla Firefox (x64 de)", Version: "145.0", Publisher: "Mozilla", Source: "registry", Scope: "machine"}}}
		_ = sec
	}
	tx, _ := s.store.DB.Begin()
	for i := 30; i > 0; i-- {
		day := now.AddDate(0, 0, -i)
		_ = s.store.PutSmartPoint(ctx, tx, ids["nas"], store.SmartPoint{Serial: "WD-2", Day: day.Format("2006-01-02"), Time: day, Temperature: ptr(int64(34 + i%4)), Reallocated: ptr(int64(24 - i*24/30))})
	}
	// A USB backup disk unplugged twelve days ago: "Previously seen disks".
	for i := 40; i >= 12; i -= 7 {
		day := now.AddDate(0, 0, -i)
		_ = s.store.PutSmartPoint(ctx, tx, ids["nas"], store.SmartPoint{Serial: "WX12A3456789", Model: "WDC WD20SDRW-11VUUS0", External: true, SizeBytes: 2000398934016, Day: day.Format("2006-01-02"), Time: day, Temperature: ptr(int64(31))})
	}
	// A collector warning: marker in the device list, details on the Agent tab.
	_ = s.store.PutSnapshot(ctx, tx, store.Snapshot{DeviceID: ids["LAPTOP-02"], Collector: protocol.CollectSMART, CollectedAt: now.Add(-20 * time.Minute), ReceivedAt: now.Add(-20 * time.Minute),
		DurationMs: 1014, Warnings: []string{"/dev/sda: json: cannot unmarshal number 1051556645921812989870080 into Go struct field .nvme_smart_health_information_log.media_errors of type int64"}})
	_ = tx.Commit()
	_ = s.store.PutSetting(ctx, setSMTP, SMTPSettings{Host: "mail.example.com", From: "inventory@example.com", Port: 587})
	// The test server bundles another agent version: no update in progress.
	_, _ = s.store.DB.Exec(`UPDATE devices SET update_state='', update_target=''`)
	_ = s.store.SetPolicy(ctx, 0, "", protocol.SettingFastStartupOff, store.PolicyMonitor)
	_ = s.store.SetPolicy(ctx, 1, "", protocol.SettingFastStartupOff, store.PolicyEnforce)
	_ = s.store.SetPolicy(ctx, 1, "", protocol.SettingFullContextMenu, store.PolicyEnforce)
	_ = s.store.SetPolicy(ctx, 0, ids["LAPTOP-02"], protocol.SettingStartMobileDeviceOff, store.PolicyMonitor)
	s.runAlerts(ctx, nil)
	// Notification channels (after the alert run: no deliveries to the demo URLs).
	hookSecret, _ := s.secrets.Encrypt("demo-secret")
	tgToken, _ := s.secrets.Encrypt("123456:demo")
	for _, c := range []store.Channel{
		{Name: "Home Assistant", Kind: store.ChannelWebhook, Config: store.ChannelConfig{URL: "https://homeassistant.example/api/webhook/inventory", SecretEnc: hookSecret}, MinSeverity: SevWarning, Enabled: true},
		{Name: "Family chat", AreaID: family.ID, Kind: store.ChannelTelegram, Config: store.ChannelConfig{TokenEnc: tgToken, ChatID: "-1001234567890"}, MinSeverity: SevCritical, Enabled: true},
	} {
		_ = s.store.CreateChannel(ctx, &c)
		_ = s.store.SetChannelResult(ctx, c.ID, nil, now.Add(-2*time.Hour))
	}

	admin, _ := s.store.UserByName(ctx, "admin")
	_ = s.store.SetPassword(ctx, admin.ID, admin.PasswordHash, false)
	addUser(t, s, "anna", false, family.ID)
	adm, _ := login(t, ts, "admin", "initial-password-1")
	// Pages refer to the static files next to them; the footer shows no version.
	static := regexp.MustCompile(`"/static/([^"?]+)(\?v=[^"]*)?"`)
	dump := func(path, name string) {
		code, p := adm.get(path)
		if code != 200 {
			t.Fatalf("GET %s: %d", path, code)
		}
		p = static.ReplaceAllString(p, `"static/$1"`)
		p = strings.ReplaceAll(p, "Inventory test", "Inventory")
		if err := os.WriteFile(filepath.Join(out, name+".html"), []byte(p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(out, "static"), 0o755); err != nil {
		t.Fatal(err)
	}
	files, _ := fs.ReadDir(webFS, "web/static")
	for _, f := range files {
		b, _ := webFS.ReadFile("web/static/" + f.Name())
		_ = os.WriteFile(filepath.Join(out, "static", f.Name()), b, 0o644)
	}
	dump("/", "dashboard")
	dump("/?view=security", "security")
	dump("/devices/"+ids["WORKSTATION-01"], "device-overview")
	dump("/devices/"+ids["nas"]+"?tab=disks", "device-disks")
	dump("/devices/"+ids["nas"]+"?tab=updates", "device-firmware")
	dump("/devices/"+ids["LAPTOP-02"]+"?tab=updates", "device-updates")
	dump("/devices/"+ids["WORKSTATION-01"]+"?tab=policies", "device-policies")
	dump("/settings/policies", "policies")
	dump("/software", "software")
	dump("/settings/channels", "channels")
	dump("/alerts", "alerts")
	dump("/settings/alerts", "alert-rules")
	dump("/settings/install", "install")
	dump("/settings/areas", "areas")
}

// demoSettings is what the demo Windows devices report for the enforceable
// settings (area Office enforces fast startup off and the full menu).
func demoSettings(host string, now time.Time) []protocol.SettingState {
	user := host + `\anna`
	return []protocol.SettingState{
		{Name: protocol.SettingFastStartupOff, Compliant: ptr(true), Value: "fast startup off", Enforced: true, ChangedAt: now.AddDate(0, 0, -6)},
		{Name: protocol.SettingFullContextMenu, Compliant: ptr(true), Value: "full menu: " + user, Enforced: true, ChangedAt: now.Add(-40 * time.Minute),
			Users: []protocol.SettingUser{{User: user, Set: true}}},
		{Name: protocol.SettingBatteryPercent, NotApplicable: "the device has no battery"},
		{Name: protocol.SettingStartMobileDeviceOff, Compliant: ptr(false), Value: "panel shown: " + user,
			Users: []protocol.SettingUser{{User: user}}},
		{Name: protocol.SettingShowFileExtensions, Compliant: ptr(true), Value: "extensions shown: " + user,
			Users: []protocol.SettingUser{{User: user, Set: true}}},
		{Name: protocol.SettingShowHiddenFiles, Compliant: ptr(false), Value: "hidden files hidden: " + user,
			Users: []protocol.SettingUser{{User: user}}},
		{Name: protocol.SettingExplorerThisPC, Compliant: ptr(true), Value: "opens This PC: " + user,
			Users: []protocol.SettingUser{{User: user, Set: true}}},
		{Name: protocol.SettingStartWebSearchOff, Compliant: ptr(false), Value: "web search on: " + user,
			Users: []protocol.SettingUser{{User: user}}},
	}
}
