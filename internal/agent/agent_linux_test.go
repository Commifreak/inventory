package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/release"
	"github.com/commifreak/inventory/internal/server"
)

const newVersion = "9.9.9"

// lifecycleAgent starts a real server that offers newVersion and returns a
// not yet enrolled agent for it. The offered binary is a script printing
// selfTest, i.e. it passes the self test if that is newVersion.
func lifecycleAgent(t *testing.T, selfTest string) (a *Agent, ts *httptest.Server, script []byte, sign func(version string) *protocol.UpdateOffer) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	release.ExtraTrustedKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { release.ExtraTrustedKey = "" })

	bundle := filepath.Join(dir, "bundle", newVersion)
	_ = os.MkdirAll(bundle, 0o755)
	script = []byte("#!/bin/sh\necho " + selfTest + "\n")
	file := "inventory-agent-linux-" + runtimeArch()
	_ = os.WriteFile(filepath.Join(bundle, file), script, 0o755)
	sum, n, _ := release.HashReader(bytes.NewReader(script))
	m := release.Manifest{Version: newVersion, Binaries: []release.Binary{{OS: "linux", Arch: runtimeArch(), File: file, SHA256: sum, Size: n,
		Signature: release.Sign(priv, "linux", runtimeArch(), newVersion, sum)}}}
	mb, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(bundle, "manifest.json"), mb, 0o644)

	srv, err := server.New(server.Config{DataDir: filepath.Join(dir, "server"), AgentsDir: filepath.Join(dir, "bundle"), InitialAdminPassword: "x-initial-password",
		LocalLogin: true, SessionLifetime: time.Hour, Version: "test"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts = httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	token := srv.FirstActiveToken(t.Context())

	// Agent installation layout.
	testRoot = filepath.Join(dir, "agent")
	t.Cleanup(func() { testRoot = "" })
	_ = os.MkdirAll(filepath.Dir(BinaryPath()), 0o755)
	_ = os.WriteFile(BinaryPath(), []byte("old binary"), 0o755)
	if err := SaveConfig(&Config{ServerURL: ts.URL, EnrollmentToken: token}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := LoadConfig()
	oldDiag := diag
	diag = &diagLog{path: diagPath}
	t.Cleanup(func() { diag = oldDiag })
	a = &Agent{cfg: cfg, state: LoadState(), log: slog.New(newDiagHandler(slog.NewTextHandler(io.Discard, nil), diag)), client: NewClient(cfg.ServerURL, ""),
		colls: map[string]Collector{
			protocol.CollectSoftware: func(context.Context, *State) (any, []string, error) {
				return protocol.SoftwareData{Items: []protocol.SoftwareItem{{Name: "bash", Version: "5.2", Source: "dpkg"}}}, nil, nil
			},
			protocol.CollectSMART: func(context.Context, *State) (any, []string, error) { return nil, nil, errors.New("no smartctl") },
		}}
	Version = "1.0.0"
	t.Cleanup(func() { Version = "dev" })
	return a, ts, script, func(version string) *protocol.UpdateOffer {
		return &protocol.UpdateOffer{Version: newVersion, SHA256: sum, Size: n, Signature: release.Sign(priv, "linux", runtimeArch(), version, sum)}
	}
}

// A new installation from an old installer updates before it collects; the
// new version then collects everything.
func TestUpdateFirstAfterEnrollment(t *testing.T) {
	a, ts, script, _ := lifecycleAgent(t, newVersion)
	if _, err := a.cycle(t.Context()); !errors.Is(err, ErrRestart) {
		t.Fatalf("expected restart after update, got %v", err)
	}
	if got, _ := os.ReadFile(BinaryPath()); !bytes.Equal(got, script) {
		t.Fatalf("binary not replaced: %q", got)
	}
	if st := LoadState(); len(st.LastRun) != 0 || st.Reported {
		t.Fatalf("old version collected: %+v", st)
	}
	Version = newVersion
	a2 := &Agent{cfg: a.cfg, state: LoadState(), log: a.log, client: NewClient(ts.URL, a.cfg.Credential), colls: a.colls}
	if err := a2.checkPendingUpdate(); err != nil {
		t.Fatal(err)
	}
	a2.resetOnVersionChange()
	if _, err := a2.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := LoadState(); st.LastRun[protocol.CollectSoftware].IsZero() || !st.Reported || st.PendingUpdate != nil {
		t.Fatalf("new version did not report: %+v", st)
	}
}

// If the first update fails, the installed version collects and reports.
func TestUpdateFirstFails(t *testing.T) {
	a, _, _, _ := lifecycleAgent(t, "broken")
	if _, err := a.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	st := LoadState()
	if st.LastRun[protocol.CollectSoftware].IsZero() || !st.Reported || st.PendingUpdate != nil {
		t.Fatalf("no report after a failed update: %+v", st)
	}
	if st.UpdateResult == nil || st.UpdateResult.Success || !strings.Contains(st.UpdateResult.Error, "self test") {
		t.Fatalf("update result: %+v", st.UpdateResult)
	}
	if got, _ := os.ReadFile(BinaryPath()); string(got) != "old binary" {
		t.Fatalf("binary replaced: %q", got)
	}
}

// A shutdown during the update or a collector is not a failure: nothing is
// logged or reported, the next start repeats it.
func TestShutdownIsNoFailure(t *testing.T) {
	for _, during := range []string{"update", "collector"} {
		t.Run(during, func(t *testing.T) {
			a, ts, _, _ := lifecycleAgent(t, newVersion)
			if err := a.enroll(t.Context()); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stopped := false
			if during == "update" {
				a.client.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if strings.Contains(r.URL.Path, "/binary/") {
						stopped = true
						cancel()
						return nil, r.Context().Err()
					}
					return http.DefaultTransport.RoundTrip(r)
				})
			} else {
				a.state.Reported = true // reports before it updates
				a.colls[protocol.CollectSoftware] = func(context.Context, *State) (any, []string, error) {
					stopped = true
					cancel()
					return nil, nil, errors.New("query timed out")
				}
				delete(a.colls, protocol.CollectSMART)
			}
			if _, err := a.cycle(ctx); !errors.Is(err, context.Canceled) || !stopped {
				t.Fatalf("cycle: %v, stopped %v", err, stopped)
			}
			if st := LoadState(); st.UpdateResult != nil || st.PendingUpdate != nil {
				t.Fatalf("recorded as a failure: %+v %+v", st.UpdateResult, st.PendingUpdate)
			}
			if d := a.diagnostics(); len(d.Log) != 0 {
				t.Fatalf("logged: %+v", d.Log)
			}
			// The next start gets the update offered again at once.
			a.client = NewClient(ts.URL, a.cfg.Credential)
			a.colls = map[string]Collector{}
			if _, err := a.cycle(t.Context()); !errors.Is(err, ErrRestart) {
				t.Fatalf("update not repeated: %v", err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestAgentLifecycle runs the agent against a real server: enrollment,
// reporting, signed update download, self test and binary swap. A device
// that reported before sends its data before it updates.
func TestAgentLifecycle(t *testing.T) {
	a, ts, script, sign := lifecycleAgent(t, newVersion)
	if err := a.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.state.Reported = true

	_, err := a.cycle(t.Context())
	if !errors.Is(err, ErrRestart) {
		t.Fatalf("expected restart after update, got %v", err)
	}
	if a.cfg.DeviceID == "" || a.cfg.EnrollmentToken != "" {
		t.Fatalf("enrollment not persisted: %+v", a.cfg)
	}
	got, _ := os.ReadFile(BinaryPath())
	if !bytes.Equal(got, script) {
		t.Fatalf("binary not replaced: %q", got)
	}
	if old, _ := os.ReadFile(BinaryPath() + ".old"); string(old) != "old binary" {
		t.Fatal("old binary not kept")
	}
	st := LoadState()
	if st.PendingUpdate == nil || st.PendingUpdate.To != newVersion {
		t.Fatalf("pending update not recorded: %+v", st.PendingUpdate)
	}
	if !st.LastRun[protocol.CollectSoftware].After(time.Now().Add(-time.Minute)) {
		t.Fatal("software collector did not run")
	}
	// The failing SMART collector was logged as a warning and kept for the server.
	if b, _ := os.ReadFile(diagPath()); !bytes.Contains(b, []byte("no smartctl")) {
		t.Fatalf("collector warning not kept in diag.json: %s", b)
	}
	if d := a.diagnostics(); d.Proxy != "none (direct connection)" || len(d.Log) == 0 {
		t.Fatalf("diagnostics: %+v", d)
	}

	// The "new" process starts: the update is confirmed at the next check-in.
	Version = newVersion
	a2 := &Agent{cfg: a.cfg, state: LoadState(), log: a.log, client: NewClient(ts.URL, a.cfg.Credential), colls: map[string]Collector{}}
	if err := a2.checkPendingUpdate(); err != nil {
		t.Fatal(err)
	}
	a2.resetOnVersionChange()
	if len(a2.state.LastRun) != 0 || a2.state.AgentVersion != newVersion {
		t.Fatalf("new version must collect everything: %+v", a2.state.LastRun)
	}
	if a2.state.UpdateResult == nil || !a2.state.UpdateResult.Success {
		t.Fatalf("update result: %+v", a2.state.UpdateResult)
	}
	if _, err := a2.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a2.state.PendingUpdate != nil || fileExists(BinaryPath()+".old") {
		t.Fatal("update not finalised")
	}

	// A tampered offer is rejected.
	if err := VerifyBinary(BinaryPath(), sign("6.6.6")); err == nil {
		t.Fatal("signature for another version accepted")
	}
}

func TestParseSmartctlATA(t *testing.T) {
	out := []byte(`{"smartctl":{"version":[7,5],"exit_status":0},"device":{"name":"/dev/sda","type":"sat","protocol":"ATA"},
"model_name":"Samsung SSD 870 EVO 1TB","serial_number":"S6PU123","firmware_version":"SVT02B6Q","user_capacity":{"bytes":1000204886016},
"rotation_rate":0,"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true},"temperature":{"current":31},
"power_on_time":{"hours":12000},"power_cycle_count":800,
"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":100,"worst":100,"thresh":10,"when_failed":"","raw":{"value":2,"string":"2"}},
{"id":197,"name":"Current_Pending_Sector","value":100,"worst":100,"thresh":0,"when_failed":"","raw":{"value":0,"string":"0"}},
{"id":199,"name":"UDMA_CRC_Error_Count","value":100,"worst":100,"thresh":0,"when_failed":"past","raw":{"value":5,"string":"5"}}]}}`)
	d, err := ParseSmartctl(out)
	if err != nil {
		t.Fatal(err)
	}
	if d.Model != "Samsung SSD 870 EVO 1TB" || d.MediaType != "SSD" || d.Bus != "SATA" || *d.Reallocated != 2 || *d.Pending != 0 || *d.CRCErrors != 5 ||
		*d.Temperature != 31 || *d.PowerOnHours != 12000 || !*d.HealthPassed || d.Attributes[2].Failing != "past" {
		t.Fatalf("unexpected %+v", d)
	}
}

func TestParseSmartctlNVMe(t *testing.T) {
	out := []byte(`{"smartctl":{"version":[7,5],"exit_status":4,"messages":[{"string":"Read Self-test Log failed","severity":"error"}]},
"device":{"name":"/dev/nvme0","type":"nvme","protocol":"NVMe"},"model_name":"WD_BLACK SN770 1TB","serial_number":"22123","nvme_total_capacity":1000204886016,
"smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":0,"temperature":41,"available_spare":100,"available_spare_threshold":10,
"percentage_used":3,"data_units_written":20000000,"power_cycles":500,"power_on_hours":3000,"unsafe_shutdowns":20,"media_errors":0}}`)
	d, err := ParseSmartctl(out)
	if err != nil {
		t.Fatal(err)
	}
	if d.Protocol != "NVMe" || *d.PercentUsed != 3 || *d.Temperature != 41 || *d.PowerOnHours != 3000 || d.SizeBytes == 0 || len(d.Messages) != 1 {
		t.Fatalf("unexpected %+v", d)
	}
	if tb := *d.DataWrittenTB; tb < 10.2 || tb > 10.3 {
		t.Fatalf("data written %f", tb)
	}
}

func TestParseKernelEvents(t *testing.T) {
	lines := []string{
		`{"MESSAGE":"Out of memory: Killed process 1234 (java) total-vm:100kB","__REALTIME_TIMESTAMP":"1700000000000000"}`,
		`{"MESSAGE":"blk_update_request: I/O error, dev sdb, sector 123","__REALTIME_TIMESTAMP":"1700000001000000"}`,
		`{"MESSAGE":"I/O error, dev sdb, sector 124","__REALTIME_TIMESTAMP":"1700000002000000"}`,
		`{"MESSAGE":"I/O error, dev loop3, sector 1","__REALTIME_TIMESTAMP":"1700000003000000"}`,
		`{"MESSAGE":[69,88,84,52,45,102,115,32,101,114,114,111,114,32,40,100,101,118,105,99,101,32,115,100,97,49,41],"__REALTIME_TIMESTAMP":"1700000100000000"}`,
		`{"MESSAGE":"usb 1-1: new device","__REALTIME_TIMESTAMP":"1700000200000000"}`,
	}
	evs := ParseKernelEvents(lines)
	if len(evs) != 3 {
		t.Fatalf("expected 3 events, got %+v", evs)
	}
	if evs[0].Kind != protocol.EventOOM || evs[1].Kind != protocol.EventDiskError || evs[1].Device != "sdb" || evs[2].Device != "sda1" {
		t.Fatalf("unexpected %+v", evs)
	}
	if !bytes.Contains([]byte(evs[1].Message), []byte("+1 similar")) {
		t.Fatalf("grouping failed: %s", evs[1].Message)
	}
}

func TestParseWindowsEvents(t *testing.T) {
	xml := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-WER-SystemErrorReporting'/><EventID>1001</EventID>
<TimeCreated SystemTime='2026-11-10T08:00:00.0000000Z'/><EventRecordID>4711</EventRecordID></System><EventData><Data>0x0000007e</Data></EventData>
<RenderingInfo Culture='de-DE'><Message>Der Computer wurde nach einem schwerwiegenden Fehler neu gestartet.</Message></RenderingInfo></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='disk'/><EventID>7</EventID>
<TimeCreated SystemTime='2026-11-11T08:00:00.0000000Z'/><EventRecordID>4712</EventRecordID></System><EventData><Data>\Device\Harddisk1\DR1</Data></EventData></Event>`
	// wevtutil /uni:true output is UTF-16LE.
	var u16 []byte
	for _, r := range xml {
		u16 = append(u16, byte(r), byte(r>>8))
	}
	evs, err := ParseWindowsEvents(decodeUTF16(u16))
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0].Kind != protocol.EventBluescreen || evs[0].Key != "evt|4711" || evs[1].Kind != protocol.EventDiskError || evs[1].Device != `\Device\Harddisk1\DR1` {
		t.Fatalf("unexpected %+v", evs)
	}
}

func runtimeArch() string { return runtime.GOARCH }

func TestKernelEventsSDCardAndDmesg(t *testing.T) {
	boot := time.Date(2026, 11, 17, 6, 0, 0, 0, time.UTC)
	raw := "[  100.000001] mmc0: Timeout waiting for hardware interrupt.\n" +
		"[  100.500000] mmcblk0: error -110 transferring data, sector 1234, nr 8, cmd response 0x900\n" +
		"[  101.000000] I/O error, dev mmcblk0, sector 1234 op 0x1:(WRITE) flags 0x0\n" +
		"[  200.000000] EXT4-fs warning (device mmcblk0p2): ext4_end_bio:342: I/O error 10 writing to inode 1234\n" +
		"[  300.000000] usb 1-1.2: new high-speed USB device\n"
	recs := parseDmesgRaw(raw, boot)
	if len(recs) != 5 || !recs[0].t.Equal(boot.Add(100*time.Second)) {
		t.Fatalf("raw dmesg: %+v", recs)
	}
	iso := parseDmesgISO("2026-11-17T06:01:40,000001+00:00 mmc0: Timeout waiting for hardware interrupt.\n")
	if len(iso) != 1 || !iso[0].t.Equal(boot.Add(100*time.Second+time.Microsecond)) {
		t.Fatalf("iso dmesg: %+v", iso)
	}
	// The same line from the journal is not counted twice.
	journal := journalRecords([]string{`{"MESSAGE":"I/O error, dev mmcblk0, sector 1234 op 0x1:(WRITE) flags 0x0","__REALTIME_TIMESTAMP":"` +
		strconv.FormatInt(boot.Add(101*time.Second).UnixMicro(), 10) + `"}`})
	evs := parseKernelRecords(append(recs, journal...), nil)
	// mmc0 (host) and mmcblk0 (card) at minute 1 form one group, ext4 warning at minute 3 another.
	if len(evs) != 2 {
		t.Fatalf("expected 2 events, got %+v", evs)
	}
	if evs[0].Kind != protocol.EventDiskError || !strings.Contains(evs[0].Message, "+2 similar") {
		t.Fatalf("grouping: %+v", evs[0])
	}
	if evs[1].Device != "mmcblk0p2" {
		t.Fatalf("ext4 warning: %+v", evs[1])
	}
}

func TestMMCDisks(t *testing.T) {
	root := t.TempDir()
	write := func(p, v string) {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		_ = os.WriteFile(filepath.Join(root, p), []byte(v+"\n"), 0o644)
	}
	write("mmcblk0/size", "62333952")
	write("mmcblk0/device/type", "SD")
	write("mmcblk0/device/name", "SN64G")
	write("mmcblk0/device/serial", "0x1234abcd")
	write("mmcblk1/size", "30535680")
	write("mmcblk1/device/type", "MMC")
	write("mmcblk1/device/name", "8GTF4R")
	write("mmcblk1/device/life_time", "0x09 0x0a")
	write("mmcblk1/device/pre_eol_info", "0x03")
	write("mmcblk1boot0/size", "8192")
	disks := mmcDisks(root, systemDiskSet{paths: []string{"/dev/mmcblk0"}})
	if len(disks) != 2 {
		t.Fatalf("expected 2 disks, got %+v", disks)
	}
	sd, emmc := disks[0], disks[1]
	if !sd.System || sd.Bus != "SD" || sd.SizeBytes != 62333952*512 || sd.Serial != "SN64G-0x1234abcd" || sd.HealthPassed != nil {
		t.Fatalf("sd: %+v", sd)
	}
	if emmc.Bus != "eMMC" || emmc.PercentUsed == nil || *emmc.PercentUsed != 100 || emmc.HealthPassed == nil || *emmc.HealthPassed {
		t.Fatalf("emmc: %+v", emmc)
	}
}

func TestUndervoltage(t *testing.T) {
	boot := time.Date(2026, 11, 17, 6, 0, 0, 0, time.UTC)
	recs := parseDmesgRaw("[   10.000000] hwmon hwmon1: Undervoltage detected!\n"+
		"[   12.000000] hwmon hwmon1: Undervoltage detected!\n"+
		"[   20.000000] hwmon hwmon1: Voltage normalised\n"+
		"[  400.000000] Under-voltage detected! (0x00050005)\n", boot)
	evs := parseKernelRecords(recs, nil)
	if len(evs) != 2 || evs[0].Kind != protocol.EventUndervoltage || !strings.Contains(evs[0].Message, "+1 similar") {
		t.Fatalf("unexpected %+v", evs)
	}

	p := parseThrottled("throttled=0x50005\n")
	if p == nil || !p.UndervoltageNow || !p.ThrottledNow || !p.UndervoltageSinceBoot || !p.ThrottledSinceBoot || p.FreqCappedNow || p.SoftTempLimitSinceBoot {
		t.Fatalf("throttled: %+v", p)
	}
	if p := parseThrottled("throttled=0x0"); p == nil || p.UndervoltageNow || p.UndervoltageSinceBoot {
		t.Fatalf("throttled zero: %+v", p)
	}

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "hwmon2"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "hwmon2", "name"), []byte("rpi_volt\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "hwmon2", "in0_lcrit_alarm"), []byte("1\n"), 0o644)
	if hasCmd("vcgencmd") {
		t.Skip("vcgencmd present")
	}
	if p := piPower(context.Background(), dir); p == nil || p.Source != "hwmon" || !p.UndervoltageNow {
		t.Fatalf("hwmon: %+v", p)
	}
}

func TestMarkExternalLinux(t *testing.T) {
	blk := []lsblkDev{
		{Name: "mmcblk0", Path: "/dev/mmcblk0", Type: "disk", Children: []lsblkDev{{Name: "mmcblk0p2", Type: "part", Mountpoint: "/"}}},
		{Name: "sda", Path: "/dev/sda", Type: "disk", Tran: "usb", Children: []lsblkDev{{Name: "sda1", Type: "part", Mountpoint: "/mnt/usb"}}},
	}
	evs := []protocol.CriticalEvent{{Kind: protocol.EventDiskError, Device: "sda1"}, {Kind: protocol.EventDiskError, Device: "mmcblk0p2"}, {Kind: protocol.EventDiskError, Device: "sda"}}
	markExternalLinux(evs, blk)
	if !evs[0].External || evs[1].External || !evs[2].External {
		t.Fatalf("unexpected %+v", evs)
	}
	// A system disk on USB (Pi booting from a USB SSD) is never external.
	blk[1].Children[0].Mountpoint = "/"
	blk[0].Children[0].Mountpoint = "/boot"
	evs = []protocol.CriticalEvent{{Kind: protocol.EventDiskError, Device: "sda1"}}
	markExternalLinux(evs, blk)
	if evs[0].External {
		t.Fatal("USB system disk marked external")
	}
}

// A read error logs port (ataN) and disk (sdX) lines: one event per error,
// named after the disk, with the sector line as message.
func TestKernelReadErrorBurst(t *testing.T) {
	sys := t.TempDir()
	dev := filepath.Join(sys, "devices/pci0000:00/0000:00:17.0/ata2/host1/target1:0:0/1:0:0:0")
	if err := os.MkdirAll(dev, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(sys, "block/sdb"), 0o755)
	if err := os.Symlink(dev, filepath.Join(sys, "block/sdb/device")); err != nil {
		t.Fatal(err)
	}
	ata := ataDisks(sys)
	if ata["ata2"] != "sdb" {
		t.Fatalf("ata map: %v", ata)
	}
	at := time.Date(2026, 11, 26, 16, 17, 57, 0, time.UTC)
	var recs []kmsg
	for i, l := range []string{
		"ata2.00: exception Emask 0x0 SAct 0x800002ff SErr 0x0 action 0x0",
		"ata2.00: failed command: READ FPDMA QUEUED",
		"sd 1:0:0:0: [sdb] tag#31 Sense Key : Medium Error [current]",
		"sd 1:0:0:0: [sdb] tag#31 Add. Sense: Unrecovered read error - auto reallocate failed",
		"critical medium error, dev sdb, sector 2930266584 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2",
	} {
		recs = append(recs, kmsg{at.Add(time.Duration(i) * time.Millisecond), l, "journal"})
	}
	evs := parseKernelRecords(recs, ata)
	if len(evs) != 1 {
		t.Fatalf("expected one event, got %+v", evs)
	}
	if e := evs[0]; e.Device != "sdb" || !strings.HasPrefix(e.Message, "critical medium error, dev sdb, sector 2930266584") || !strings.Contains(e.Message, "(+4 similar)") {
		t.Errorf("event: %+v", e)
	}
	// Without the map (e.g. sysfs not readable) port and disk stay apart.
	if evs := parseKernelRecords(recs, nil); len(evs) != 2 {
		t.Errorf("without map: %+v", evs)
	}
}

// Root on an md RAID1 of two NVMe disks: both are system disks.
func TestSystemDisksRAID(t *testing.T) {
	md := lsblkDev{Name: "md127", Type: "raid1", Mountpoint: "/"}
	blk := []lsblkDev{
		{Name: "sda", Path: "/dev/sda", Serial: "WD-1", Children: []lsblkDev{{Name: "sda1", Children: []lsblkDev{{Name: "md126", Mountpoint: "/srv/urbackup"}}}}},
		{Name: "nvme0n1", Path: "/dev/nvme0n1", Serial: "K09", Children: []lsblkDev{{Name: "nvme0n1p2", Children: []lsblkDev{md}}}},
		{Name: "nvme1n1", Path: "/dev/nvme1n1", Serial: "F68", Children: []lsblkDev{{Name: "nvme1n1p1", Mountpoint: "/boot/efi"}, {Name: "nvme1n1p2", Children: []lsblkDev{md}}}},
	}
	sys := systemDisks(blk)
	for dev, want := range map[string]bool{"/dev/nvme0": true, "/dev/nvme1": true, "/dev/sda": false, "/dev/nvme10": false} {
		if got := sys.has(protocol.Disk{Device: dev}); got != want {
			t.Errorf("%s: system %v", dev, got)
		}
	}
	if !sys.has(protocol.Disk{Device: "/dev/sdx", Serial: "f68"}) {
		t.Error("serial match")
	}
}

// TestPolicyChangeQuickCheckin: settings are checked before the check-in, so
// a changed policy list is applied by an extra check-in shortly after.
func TestPolicyChangeQuickCheckin(t *testing.T) {
	testRoot = t.TempDir()
	defer func() { testRoot = "" }()
	oldDiag := diag
	diag = &diagLog{path: diagPath}
	defer func() { diag = oldDiag }()
	enforce := []string{protocol.SettingFastStartupOff}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == protocol.APIPrefix+"/checkin" {
			_ = json.NewEncoder(w).Encode(protocol.CheckinResponse{Config: protocol.AgentConfig{CheckinIntervalSec: 900, Enforce: enforce}})
		}
	}))
	defer ts.Close()
	a := &Agent{cfg: &Config{ServerURL: ts.URL, Credential: "c", DeviceID: "d"}, state: &State{}, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		client: NewClient(ts.URL, "c"), colls: map[string]Collector{}}
	for i, want := range []time.Duration{policyApplyWait, 900 * time.Second} {
		wait, err := a.cycle(t.Context())
		if err != nil || wait != want {
			t.Fatalf("cycle %d: wait %v (%v), want %v", i, wait, err, want)
		}
	}
	enforce = nil // policy removed: applied (nothing changed back) and reported quickly as well
	if wait, _ := a.cycle(t.Context()); wait != policyApplyWait {
		t.Fatalf("removed policy: wait %v", wait)
	}
}

// TestStartupMarkerAndSelfTest: the marker tells the update helper that a
// version came up; the self test fails on a broken state file.
func TestStartupMarkerAndSelfTest(t *testing.T) {
	testRoot = t.TempDir()
	defer func() { testRoot = "" }()
	_ = os.MkdirAll(DataDir(), 0o755)
	before := time.Now()
	if startedSince(Version, before) {
		t.Fatal("started without marker")
	}
	writeStartupMarker()
	if !startedSince(Version, before) || startedSince("other", before) || startedSince(Version, time.Now().Add(time.Minute)) {
		t.Error("startup marker not recognised correctly")
	}
	if err := SelfTest(); err != nil {
		t.Errorf("self test without config: %v", err)
	}
	_ = os.WriteFile(statePath(), []byte("{broken"), 0o600)
	if err := SelfTest(); err == nil {
		t.Error("self test passed with a broken state file")
	}
}
