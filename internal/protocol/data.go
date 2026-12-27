package protocol

import "time"

// ---------------------------------------------------------------------------
// system collector
// ---------------------------------------------------------------------------

// SystemInfo is the payload of the "system" collector.
type SystemInfo struct {
	OS       OSInfo       `json:"os"`
	Hardware HardwareInfo `json:"hardware"`
	Volumes  []Volume     `json:"volumes"`
	Network  []NetAdapter `json:"network"`
	DNS      []string     `json:"dns,omitempty"`
	Gateways []string     `json:"gateways,omitempty"`
	WiFiSSID string       `json:"wifi_ssid,omitempty"`
	Users    UsersInfo    `json:"users"`
	Security SecurityInfo `json:"security"`
	Battery  []Battery    `json:"battery,omitempty"`
	// PiPower is set on Raspberry Pi boards.
	PiPower *PiPowerInfo `json:"pi_power,omitempty"`
	// Boot performance as measured by the OS (Windows, Linux with systemd).
	Boot *BootPerf `json:"boot,omitempty"`
	// Power lists the runs of the OS (start to shutdown) of the last 30 days,
	// newest first (Windows system log, Linux journal).
	Power []PowerSession `json:"power,omitempty"`
}

// BootPerf lists the measured startups and what slowed the latest one.
// PowerSession is one run of the operating system from start to shutdown.
type PowerSession struct {
	Start time.Time `json:"start,omitzero"` // zero: started before the observed period
	End   time.Time `json:"end,omitzero"`   // zero: still running, or ended unexpectedly at an unknown time
	// EndKind: "shutdown", "restart", "unexpected" (no clean shutdown – crash
	// or power loss); empty while running or when unknown.
	EndKind   string `json:"end_kind,omitempty"`
	By        string `json:"by,omitempty"`         // user who shut down or restarted
	ByProcess string `json:"by_process,omitempty"` // "Windows Update", "Start menu", a program name
	// Sleep and hibernation phases of the run: totals and the latest phases.
	SleepCount   int          `json:"sleep_count,omitempty"`
	SleepSeconds int64        `json:"sleep_seconds,omitempty"`
	Sleeps       []SleepPhase `json:"sleeps,omitempty"`
}

// SleepPhase is a time the device slept or hibernated.
type SleepPhase struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type BootPerf struct {
	Boots []BootRecord `json:"boots,omitempty"` // newest first
	// Slowest: Windows: what Windows flagged as slowing a boot
	// (Diagnostics-Performance events 101-110, delay in ms); Linux: the
	// units that took longest to start in the current boot.
	Slowest []BootDelay `json:"slowest,omitempty"`
	// SlowestBoot (Windows) is the boot Slowest belongs to: the latest one
	// Windows flagged anything for, not necessarily the latest boot.
	SlowestBoot time.Time `json:"slowest_boot,omitzero"`
	// FastStartup (Windows): shutdown + power on resumes from hibernation
	// and is not measured as a boot.
	FastStartup *bool `json:"fast_startup,omitempty"`
	// Log (Windows): state of the Diagnostics-Performance log, to explain
	// why boots stopped being recorded.
	Log *EventLogStatus `json:"log,omitempty"`
}

// EventLogStatus is the configuration and fill level of an event log.
type EventLogStatus struct {
	Enabled   *bool  `json:"enabled,omitempty"`
	Retain    bool   `json:"retain,omitempty"` // keeps old events instead of overwriting them
	MaxBytes  uint64 `json:"max_bytes,omitempty"`
	FileBytes uint64 `json:"file_bytes,omitempty"`
	// DiagnosticsOff lists switches that stop Windows from measuring boots:
	// wdi_policy (policy "Windows Boot Performance Diagnostics" off),
	// wdi_context_log (the WdiContextLog trace disabled), dps (Diagnostic
	// Policy Service disabled), wdi_system_host / wdi_service_host
	// (Diagnostic System/Service Host disabled).
	DiagnosticsOff []string `json:"diagnostics_off,omitempty"`
	// LastEvent is the time of the newest entry of any kind in the log
	// (LastEventID its event ID), to tell a log Windows stopped writing from
	// one that only lacks boot measurements.
	LastEvent   time.Time `json:"last_event,omitzero"`
	LastEventID int       `json:"last_event_id,omitempty"`
}

type BootRecord struct {
	Time    time.Time   `json:"time"`     // start of the boot
	TotalMs int64       `json:"total_ms"` // until usable (Windows incl. post boot phase)
	Phases  []BootPhase `json:"phases,omitempty"`
	// AfterUpdate (Windows): restart to finish installing updates.
	AfterUpdate bool `json:"after_update,omitempty"`
}

type BootPhase struct {
	Name string `json:"name"` // firmware, loader, kernel, initrd, userspace; Windows: main path, post boot
	Ms   int64  `json:"ms"`
}

type BootDelay struct {
	Name string `json:"name"`
	// File (Windows): file or service name next to the localized Name.
	File string `json:"file,omitempty"`
	Kind string `json:"kind,omitempty"` // app, driver, service, device, unit, …
	Ms   int64  `json:"ms"`             // delay (Windows) or start time (Linux)
}

type OSInfo struct {
	Family         string    `json:"family"`  // windows, linux, darwin
	Name           string    `json:"name"`    // "Windows 11 Pro", "Debian GNU/Linux 12 (bookworm)"
	Version        string    `json:"version"` // "10.0.26100.2314", "12"
	Build          string    `json:"build,omitempty"`
	DisplayVersion string    `json:"display_version,omitempty"` // "24H2"
	Edition        string    `json:"edition,omitempty"`
	DistroID       string    `json:"distro_id,omitempty"`      // os-release ID
	DistroVersion  string    `json:"distro_version,omitempty"` // os-release VERSION_ID
	Codename       string    `json:"codename,omitempty"`
	Kernel         string    `json:"kernel,omitempty"`
	Arch           string    `json:"arch"`
	InstallDate    time.Time `json:"install_date,omitzero"`
	BootTime       time.Time `json:"boot_time"`
	Timezone       string    `json:"timezone,omitempty"`
	// TimeSync is the configured time synchronisation (not the server in use).
	TimeSync *TimeSync `json:"time_sync,omitempty"`
}

// TimeSync describes the configured network time synchronisation.
type TimeSync struct {
	Service string `json:"service,omitempty"` // w32time, chrony, systemd-timesyncd, ntpd, ntpsec, timed (macOS)
	Enabled *bool  `json:"enabled,omitempty"` // service/network time enabled
	// Mode (Windows W32Time "Type"): ntp (configured servers), domain
	// (domain hierarchy), all (both), none.
	Mode    string       `json:"mode,omitempty"`
	Servers []TimeServer `json:"servers,omitempty"`
}

// TimeServer is a configured time server and where it is configured.
type TimeServer struct {
	Name string `json:"name"`
	// Source: config (configuration file/registry/system settings), policy
	// (group policy), dhcp, network (per-interface configuration),
	// fallback (used only without other servers).
	Source string `json:"source,omitempty"`
}

type HardwareInfo struct {
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	UUID         string `json:"uuid,omitempty"`
	BIOSVendor   string `json:"bios_vendor,omitempty"`
	BIOSVersion  string `json:"bios_version,omitempty"`
	BIOSDate     string `json:"bios_date,omitempty"`
	Board        string `json:"board,omitempty"`
	CPU          string `json:"cpu,omitempty"`
	CPUCores     int    `json:"cpu_cores,omitempty"`
	CPUThreads   int    `json:"cpu_threads,omitempty"`
	MemoryBytes  uint64 `json:"memory_bytes,omitempty"`
	Virtual      bool   `json:"virtual,omitempty"`
	// Memory slots and modules (SMBIOS; macOS: system_profiler).
	MemorySlots    int            `json:"memory_slots,omitempty"`
	MemoryMaxBytes uint64         `json:"memory_max_bytes,omitempty"`
	MemoryModules  []MemoryModule `json:"memory_modules,omitempty"`
	// Slots are the expansion slots as described by the firmware (SMBIOS
	// type 9) - vendors are not always accurate.
	Slots []SystemSlot `json:"slots,omitempty"`
	// StorageControllers with their ports and attached devices.
	StorageControllers []StorageController `json:"storage_controllers,omitempty"`
	// GPUs are the graphics adapters (PCI devices; macOS: system_profiler).
	GPUs []GPU `json:"gpus,omitempty"`
	// Displays are the connected monitors and built-in panels (from their EDID).
	Displays []Display `json:"displays,omitempty"`
}

// GPU is a graphics adapter with its driver.
// Display is a connected monitor or built-in panel. The details come from
// its EDID; any of them can be missing (docks, KVM switches, projectors).
type Display struct {
	Name         string  `json:"name,omitempty"`         // model name ("DELL U2723QE")
	Manufacturer string  `json:"manufacturer,omitempty"` // "Dell", or the 3-letter PNP ID when unknown
	Panel        string  `json:"panel,omitempty"`        // panel type text of built-in displays ("NV140FHM-N4V")
	Serial       string  `json:"serial,omitempty"`
	Year         int     `json:"year,omitempty"` // year of manufacture (or model year)
	Week         int     `json:"week,omitempty"`
	WidthMM      int     `json:"width_mm,omitempty"`
	HeightMM     int     `json:"height_mm,omitempty"`
	DiagonalInch float64 `json:"diagonal_inch,omitempty"`
	Width        int     `json:"width,omitempty"` // native (preferred) resolution
	Height       int     `json:"height,omitempty"`
	MaxRefreshHz int     `json:"max_refresh_hz,omitempty"`
	Connection   string  `json:"connection,omitempty"` // HDMI, DisplayPort, DVI, VGA, internal, …
	BuiltIn      bool    `json:"built_in,omitempty"`
}

type GPU struct {
	Name      string `json:"name"`
	Vendor    string `json:"vendor,omitempty"`
	VRAMBytes uint64 `json:"vram_bytes,omitempty"`
	// Driver is the kernel driver (Linux: amdgpu, nvidia, i915, …);
	// DriverVersion the driver's own version, DriverPackage the version
	// users know ("Adrenalin 25.3.1", "NVIDIA 560.94").
	Driver        string    `json:"driver,omitempty"`
	DriverVersion string    `json:"driver_version,omitempty"`
	DriverPackage string    `json:"driver_package,omitempty"`
	DriverDate    time.Time `json:"driver_date,omitzero"`
	Location      string    `json:"location,omitempty"` // PCI address or PnP ID
	Integrated    bool      `json:"integrated,omitempty"`
}

// MemoryModule is a memory slot and the module in it.
type MemoryModule struct {
	Locator       string `json:"locator"`
	Bank          string `json:"bank,omitempty"`
	Installed     bool   `json:"installed"`
	SizeBytes     uint64 `json:"size_bytes,omitempty"`
	Type          string `json:"type,omitempty"`        // DDR4, LPDDR5, ...
	FormFactor    string `json:"form_factor,omitempty"` // DIMM, SODIMM, soldered, ...
	Soldered      bool   `json:"soldered,omitempty"`    // not a real slot
	SpeedMTs      int    `json:"speed_mts,omitempty"`
	ConfiguredMTs int    `json:"configured_mts,omitempty"`
	Manufacturer  string `json:"manufacturer,omitempty"`
	PartNumber    string `json:"part_number,omitempty"`
	Serial        string `json:"serial,omitempty"`
}

// SystemSlot is an expansion slot according to the firmware.
type SystemSlot struct {
	Designation string `json:"designation"`
	Type        string `json:"type"`            // "PCIe Gen4 x16", "M.2 (M key)"
	Kind        string `json:"kind,omitempty"`  // storage, wireless, expansion, other
	Width       string `json:"width,omitempty"` // x4
	Usage       string `json:"usage"`           // in use, available, unavailable, unknown
}

// StorageController is a disk controller.
type StorageController struct {
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"` // SATA (AHCI), NVMe, RAID, SAS, SCSI, IDE, SD/MMC
	Vendor string `json:"vendor,omitempty"`
	Driver string `json:"driver,omitempty"`
	// Location is the bus address (PCI address or PnP device ID).
	Location string        `json:"location,omitempty"`
	Ports    []StoragePort `json:"ports,omitempty"`
	// PortsComplete is set when Ports lists empty ports too; otherwise only
	// occupied ports are known.
	PortsComplete bool `json:"ports_complete,omitempty"`
}

// StoragePort is a port of a storage controller.
type StoragePort struct {
	Port     string `json:"port"`
	Occupied bool   `json:"occupied"`
	Speed    string `json:"speed,omitempty"`  // negotiated link speed, e.g. "6.0 Gbps"
	Device   string `json:"device,omitempty"` // model of the attached device
	Path     string `json:"path,omitempty"`   // /dev/sda, \\.\PHYSICALDRIVE0
}

type Volume struct {
	Mount      string `json:"mount"` // "C:" or "/"
	Label      string `json:"label,omitempty"`
	FS         string `json:"fs,omitempty"`
	Device     string `json:"device,omitempty"`
	SizeBytes  uint64 `json:"size_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	System     bool   `json:"system,omitempty"`    // holds the OS
	Removable  bool   `json:"removable,omitempty"` // USB stick, memory card
	Encrypted  *bool  `json:"encrypted,omitempty"`
	Encryption string `json:"encryption,omitempty"` // "BitLocker (on)", "LUKS", "FileVault"
}

type NetAdapter struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	MAC         string   `json:"mac,omitempty"`
	IPs         []string `json:"ips,omitempty"`
	Gateways    []string `json:"gateways,omitempty"`
	DNS         []string `json:"dns,omitempty"`
	DHCP        *bool    `json:"dhcp,omitempty"`
	Up          bool     `json:"up"`
	Wireless    bool     `json:"wireless,omitempty"`
	// LinkMbps is the negotiated speed of the connection, 0 = unknown;
	// LinkTxMbps the send rate where it differs (Wi-Fi).
	LinkMbps   int `json:"link_mbps,omitempty"`
	LinkTxMbps int `json:"link_tx_mbps,omitempty"`
	// AddrInfo tells how global IPv6 addresses were assigned, keyed by the
	// address without prefix length.
	AddrInfo map[string]AddrInfo `json:"addr_info,omitempty"`
}

// AddrInfo describes an IPv6 address.
type AddrInfo struct {
	// Origin: temporary (privacy extension, changes regularly), stable
	// (SLAAC), dhcpv6, manual.
	Origin     string `json:"origin,omitempty"`
	Deprecated bool   `json:"deprecated,omitempty"`
}

type UsersInfo struct {
	CurrentUsers []string    `json:"current_users,omitempty"`
	LastLogons   []UserLogon `json:"last_logons,omitempty"`
	Admins       []string    `json:"admins,omitempty"`
	AdminGroup   string      `json:"admin_group,omitempty"`
}

type UserLogon struct {
	User string    `json:"user"`
	Time time.Time `json:"time"`
	From string    `json:"from,omitempty"`
}

type SecurityInfo struct {
	SecureBoot *SecureBootInfo `json:"secure_boot,omitempty"`
	Defender   *DefenderInfo   `json:"defender,omitempty"`
	Activation *ActivationInfo `json:"activation,omitempty"`
	TPM        *TPMInfo        `json:"tpm,omitempty"`
	// SmartAppControl is the Windows 11 Smart App Control state: "on",
	// "evaluation" or "off"; empty where Windows has no such feature.
	SmartAppControl string `json:"smart_app_control,omitempty"`
	// Antivirus products registered with the Windows Security Center
	// (Defender and third-party scanners). Nil if not available.
	Antivirus []AntivirusProduct `json:"antivirus,omitempty"`
	// Firewall profiles (Windows: Domain/Private/Public; macOS: application
	// firewall). Nil if not collected (Linux).
	Firewall []FirewallProfile `json:"firewall,omitempty"`
	// HSI is fwupd's Host Security ID (Linux).
	HSI *HSIInfo `json:"hsi,omitempty"`
}

// HSIInfo is fwupd's platform security level (HSI:0 to HSI:4) with the
// checks behind it; "!" marks runtime issues (e.g. tainted kernel).
type HSIInfo struct {
	Level        string         `json:"level"` // "HSI:1"
	RuntimeIssue bool           `json:"runtime_issue,omitempty"`
	Version      string         `json:"version,omitempty"` // fwupd version
	Attributes   []HSIAttribute `json:"attributes,omitempty"`
}

// Passed counts the checks that succeeded.
func (h HSIInfo) Passed() int {
	n := 0
	for _, a := range h.Attributes {
		if a.Success {
			n++
		}
	}
	return n
}

type HSIAttribute struct {
	ID      string `json:"id"` // org.fwupd.hsi.Uefi.SecureBoot
	Name    string `json:"name,omitempty"`
	Level   int    `json:"level,omitempty"` // HSI level the check belongs to; 0 = runtime
	Result  string `json:"result,omitempty"`
	Success bool   `json:"success"`
}

// AntivirusProduct is an antivirus product known to the Security Center.
type AntivirusProduct struct {
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	UpToDate bool   `json:"up_to_date"`
	Defender bool   `json:"defender,omitempty"`
}

// FirewallProfile is the state of a firewall profile.
type FirewallProfile struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Active  bool   `json:"active,omitempty"` // profile of a currently connected network
}

type SecureBootInfo struct {
	Supported bool `json:"supported"` // UEFI with Secure Boot variables
	Enabled   bool `json:"enabled"`
	// Certificates found in the UEFI signature databases (db, KEK).
	DBHasWindowsUEFICA2023   *bool `json:"db_windows_uefi_ca_2023,omitempty"`
	DBHasMicrosoftUEFICA2023 *bool `json:"db_microsoft_uefi_ca_2023,omitempty"`
	DBHasOptionROMCA2023     *bool `json:"db_option_rom_ca_2023,omitempty"`
	// The 2011 third-party CA. Windows only adds the third-party 2023 CAs
	// (Microsoft UEFI CA 2023, Option ROM CA 2023) when this one is trusted.
	DBHasMicrosoftUEFICA2011 *bool `json:"db_microsoft_uefi_ca_2011,omitempty"`
	KEKHas2023               *bool `json:"kek_2023,omitempty"`
	// Windows servicing status (UEFICA2023Status), e.g. "Updated", "InProgress", "NotStarted".
	ServicingStatus string `json:"servicing_status,omitempty"`
	// BootManager2023: Windows starts from the boot manager signed with
	// Windows UEFI CA 2023 (WindowsUEFICA2023Capable = 2); false while it is
	// still the 2011-signed one. Nil when Windows does not report it.
	BootManager2023 *bool `json:"boot_manager_2023,omitempty"`
	// NoKeys: the firmware has no Secure Boot keys (no db variable, e.g. in
	// setup mode after the keys were cleared) – nothing to check.
	NoKeys bool   `json:"no_keys,omitempty"`
	Error  string `json:"error,omitempty"`
}

type DefenderInfo struct {
	Present            bool      `json:"present"`
	ServiceEnabled     bool      `json:"service_enabled"`
	AntivirusEnabled   bool      `json:"antivirus_enabled"`
	RealTimeProtection bool      `json:"real_time_protection"`
	RunningMode        string    `json:"running_mode,omitempty"` // "Normal", "Passive", "EDR Block", "SxS Passive"
	SignatureUpdated   time.Time `json:"signature_updated,omitzero"`
	SignatureAgeDays   int       `json:"signature_age_days"`
	SignatureVersion   string    `json:"signature_version,omitempty"`
	LastQuickScan      time.Time `json:"last_quick_scan,omitzero"`
	TamperProtection   *bool     `json:"tamper_protection,omitempty"`
	// Exclusions configured in Defender ("path:C:\\x", "ext:.tmp",
	// "process:x.exe", "ip:1.2.3.4"). Nil if they could not be read.
	Exclusions []string `json:"exclusions"`
	// Detections of the last 90 days, newest first.
	Detections []ThreatDetection `json:"detections,omitempty"`
}

// ThreatDetection is a threat found by Defender.
type ThreatDetection struct {
	ID         string    `json:"id"` // detection ID, stable across reports
	Time       time.Time `json:"time,omitzero"`
	StatusTime time.Time `json:"status_time,omitzero"`
	Threat     string    `json:"threat"`
	Severity   string    `json:"severity,omitempty"` // low, moderate, high, severe
	Status     string    `json:"status"`             // quarantined, removed, cleaned, blocked, allowed, detected, failed ...
	Resolved   bool      `json:"resolved"`           // threat was removed, quarantined, cleaned or blocked
	Resources  []string  `json:"resources,omitempty"`
	User       string    `json:"user,omitempty"`
	Process    string    `json:"process,omitempty"`
}

type ActivationInfo struct {
	Licensed bool   `json:"licensed"`
	Status   string `json:"status"` // Licensed, Unlicensed, OOBGrace, ...
	Product  string `json:"product,omitempty"`
	Channel  string `json:"channel,omitempty"`
}

type TPMInfo struct {
	Present bool   `json:"present"`
	Version string `json:"version,omitempty"`
}

// PiPowerInfo is the Raspberry Pi firmware throttling state
// ("vcgencmd get_throttled"). "Now" flags describe the current state,
// "SinceBoot" flags whether it happened since the last boot.
type PiPowerInfo struct {
	Source                 string `json:"source"` // "vcgencmd" or "hwmon"
	Raw                    string `json:"raw,omitempty"`
	UndervoltageNow        bool   `json:"undervoltage_now"`
	UndervoltageSinceBoot  bool   `json:"undervoltage_since_boot"`
	ThrottledNow           bool   `json:"throttled_now"`
	ThrottledSinceBoot     bool   `json:"throttled_since_boot"`
	FreqCappedNow          bool   `json:"freq_capped_now"`
	FreqCappedSinceBoot    bool   `json:"freq_capped_since_boot"`
	SoftTempLimitNow       bool   `json:"soft_temp_limit_now"`
	SoftTempLimitSinceBoot bool   `json:"soft_temp_limit_since_boot"`
}

type Battery struct {
	Name               string  `json:"name,omitempty"`
	DesignCapacity     float64 `json:"design_capacity"`      // mWh
	FullChargeCapacity float64 `json:"full_charge_capacity"` // mWh
	HealthPercent      float64 `json:"health_percent"`
	CycleCount         int     `json:"cycle_count,omitempty"`
	Status             string  `json:"status,omitempty"`
}

// ---------------------------------------------------------------------------
// smart collector
// ---------------------------------------------------------------------------

type SmartData struct {
	Source string `json:"source"` // "smartctl 7.5", "windows-storage"
	Disks  []Disk `json:"disks"`
	// Arrays are Linux software RAID (md) arrays.
	Arrays []RAIDArray `json:"raid_arrays,omitempty"`
}

// RAIDArray is a Linux software RAID (md) array, from sysfs and the kernel log.
type RAIDArray struct {
	Name      string `json:"name"`  // md126
	Level     string `json:"level"` // raid1, raid5, ...
	State     string `json:"state"` // array_state: clean, active, inactive, read-auto, ...
	SizeBytes uint64 `json:"size_bytes,omitempty"`
	RaidDisks int    `json:"raid_disks"`
	// Degraded is the number of missing or failed devices.
	Degraded int          `json:"degraded"`
	Members  []RAIDMember `json:"members,omitempty"`
	// SyncAction is what the array does now: idle, check (scrub), repair,
	// resync, recover (rebuild); SyncPercent its progress.
	SyncAction     string   `json:"sync_action,omitempty"`
	SyncPercent    *float64 `json:"sync_percent,omitempty"`
	LastSyncAction string   `json:"last_sync_action,omitempty"`
	// MismatchCount: blocks that differed between the copies at the last
	// check (reset when a check starts).
	MismatchCount *int64 `json:"mismatch_cnt,omitempty"`
	// LastCheck is the end of the last completed check (scrub) found in the
	// kernel log, LastCheckStart the start of the last one; LogSince is how
	// far back the log was searched (zero: no system journal).
	LastCheck      time.Time `json:"last_check,omitzero"`
	LastCheckStart time.Time `json:"last_check_start,omitzero"`
	LogSince       time.Time `json:"log_since,omitzero"`
	// NextCheck is the next scheduled check of the system's md checks
	// (systemd timer mdcheck_start or the checkarray cron job);
	// CheckSchedule names the source ("none" = no automatic check found,
	// "" = unknown).
	NextCheck     time.Time `json:"next_check,omitzero"`
	CheckSchedule string    `json:"check_schedule,omitempty"`
}

// RAIDMember is a device of an md array.
type RAIDMember struct {
	Device string `json:"device"` // sda1
	// Disk is the disk the member is on ("Model (SATA, serial …)"), Serial its
	// serial number, read together with the array: device names can change.
	Disk   string `json:"disk,omitempty"`
	Serial string `json:"serial,omitempty"`
	State  string `json:"state"` // in_sync, faulty, spare, write_mostly, ...
	// Errors counts read errors md corrected (or survived) on this device
	// since the array was assembled; at max_read_errors (default 20) md
	// fails the device.
	Errors *int64 `json:"errors,omitempty"`
	// BadBlocks are ranges md recorded as unreadable on this device (bad
	// block log); BadSectors is their total size in sectors.
	BadBlocks  []RAIDBadBlock `json:"bad_blocks,omitempty"`
	BadSectors int64          `json:"bad_sectors,omitempty"`
}

// RAIDBadBlock is a range of the md bad block log (array-relative sectors
// of the member's data area).
type RAIDBadBlock struct {
	Sector int64 `json:"sector"`
	Length int64 `json:"length"`
}

// Redundant reports whether the RAID level keeps copies or parity (and can
// be degraded and checked).
func (a RAIDArray) Redundant() bool {
	switch a.Level {
	case "raid1", "raid4", "raid5", "raid6", "raid10":
		return true
	}
	return false
}

type Disk struct {
	Device string `json:"device"` // /dev/sda (Linux, macOS), "Disk 0" (Windows disk number)
	// Volumes are drive letters / mount points on this disk (Windows).
	Volumes        []string `json:"volumes,omitempty"`
	Model          string   `json:"model,omitempty"`
	Serial         string   `json:"serial,omitempty"`
	Firmware       string   `json:"firmware,omitempty"`
	Protocol       string   `json:"protocol,omitempty"`   // ATA, NVMe, SCSI
	MediaType      string   `json:"media_type,omitempty"` // SSD, HDD
	Bus            string   `json:"bus,omitempty"`        // SATA, NVMe, USB
	SizeBytes      uint64   `json:"size_bytes,omitempty"`
	System         bool     `json:"system"`             // disk holding the OS
	External       bool     `json:"external,omitempty"` // USB / removable
	SmartSupported bool     `json:"smart_supported"`
	SmartEnabled   bool     `json:"smart_enabled"`
	// HealthPassed is the overall self-assessment. nil = unknown.
	HealthPassed *bool  `json:"health_passed,omitempty"`
	Temperature  *int   `json:"temperature,omitempty"` // °C
	PowerOnHours *int64 `json:"power_on_hours,omitempty"`
	PowerCycles  *int64 `json:"power_cycles,omitempty"`
	// ATA counters.
	Reallocated   *int64 `json:"reallocated,omitempty"`
	Pending       *int64 `json:"pending,omitempty"`
	Uncorrectable *int64 `json:"uncorrectable,omitempty"`
	CRCErrors     *int64 `json:"crc_errors,omitempty"`
	// Reported_Uncorrect (187), Command_Timeout (188), Spin_Retry_Count (10).
	ReportedUncorrect *int64 `json:"reported_uncorrect,omitempty"`
	CommandTimeout    *int64 `json:"command_timeout,omitempty"`
	SpinRetry         *int64 `json:"spin_retry,omitempty"`
	// NVMe health log.
	PercentUsed     *int     `json:"percent_used,omitempty"`
	AvailableSpare  *int     `json:"available_spare,omitempty"`
	SpareThreshold  *int     `json:"spare_threshold,omitempty"`
	MediaErrors     *int64   `json:"media_errors,omitempty"`
	CriticalWarning *int     `json:"critical_warning,omitempty"`
	UnsafeShutdowns *int64   `json:"unsafe_shutdowns,omitempty"` // NVMe; ATA 174/192
	DataWrittenTB   *float64 `json:"data_written_tb,omitempty"`
	// Raw ATA attribute table for display.
	Attributes []SmartAttribute `json:"attributes,omitempty"`
	Messages   []string         `json:"messages,omitempty"` // smartctl messages / errors
}

type SmartAttribute struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Value     int    `json:"value"`
	Worst     int    `json:"worst"`
	Threshold int    `json:"thresh"`
	Raw       string `json:"raw"`
	Failing   string `json:"failing,omitempty"` // "now", "past"
}

// ---------------------------------------------------------------------------
// updates collector
// ---------------------------------------------------------------------------

type UpdatesData struct {
	Manager string `json:"manager"` // "Windows Update", "apt", "dnf", "zypper", "pacman", "softwareupdate"
	// Pending updates.
	Pending         []PendingUpdate      `json:"pending"`
	PendingCount    int                  `json:"pending_count"`
	SecurityCount   int                  `json:"security_count"`
	RebootRequired  bool                 `json:"reboot_required"`
	RebootReasons   []string             `json:"reboot_reasons,omitempty"`
	LastSearch      time.Time            `json:"last_search,omitzero"`
	LastInstall     time.Time            `json:"last_install,omitzero"`
	AutoUpdates     *bool                `json:"auto_updates,omitempty"`
	AutoUpdatesInfo string               `json:"auto_updates_info,omitempty"`
	Source          string               `json:"source,omitempty"` // "Windows Update", "WSUS: http://..."
	Services        []ServiceState       `json:"services,omitempty"`
	History         []UpdateHistoryEntry `json:"history,omitempty"`
	SearchError     string               `json:"search_error,omitempty"`
	// Firmware via fwupd (Linux); nil without fwupd.
	Firmware *FirmwareInfo `json:"firmware,omitempty"`
}

// FirmwareInfo is what fwupd knows about the device's firmware. The agent
// never refreshes the metadata (fwupd-refresh.timer does) and never flashes.
type FirmwareInfo struct {
	Devices []FirmwareDevice `json:"devices,omitempty"`
	// MetadataUpdated: newest metadata of an enabled download remote (LVFS);
	// zero if none is enabled – updates cannot be found then.
	MetadataUpdated time.Time         `json:"metadata_updated,omitzero"`
	NoRemote        bool              `json:"no_remote,omitempty"`
	History         []FirmwareHistory `json:"history,omitempty"` // newest first
	Error           string            `json:"error,omitempty"`
}

// Applied reports whether a device of that name now runs the version an
// update attempt was for – fwupd may record a failure although the firmware
// took the new version (e.g. a UEFI dbx update checked too early).
func (f FirmwareInfo) Applied(h FirmwareHistory) bool {
	if h.Version == "" {
		return false
	}
	for _, d := range f.Devices {
		if d.Name == h.Name && d.Version == h.Version {
			return true
		}
	}
	return false
}

type FirmwareDevice struct {
	Name      string           `json:"name"`
	Vendor    string           `json:"vendor,omitempty"`
	Version   string           `json:"version,omitempty"`
	Updatable bool             `json:"updatable,omitempty"`
	Update    *FirmwareRelease `json:"update,omitempty"` // newest available update
}

type FirmwareRelease struct {
	Version  string    `json:"version"`
	Summary  string    `json:"summary,omitempty"`
	Urgency  string    `json:"urgency,omitempty"` // low, medium, high, critical
	Released time.Time `json:"released,omitzero"`
	Issues   []string  `json:"issues,omitempty"` // CVEs
}

type FirmwareHistory struct {
	Name    string    `json:"name"`
	Version string    `json:"version,omitempty"` // version installed (or attempted)
	State   string    `json:"state"`             // success, failed, failed-transient, needs-reboot, pending
	Error   string    `json:"error,omitempty"`
	Time    time.Time `json:"time,omitzero"`
}

type PendingUpdate struct {
	Title    string `json:"title"`
	KB       string `json:"kb,omitempty"`
	Version  string `json:"version,omitempty"`
	Category string `json:"category,omitempty"`
	Severity string `json:"severity,omitempty"`
	Security bool   `json:"security,omitempty"`
	// Optional updates (optional drivers, Defender definitions) are listed
	// but not counted as pending: Windows installs definitions on its own and
	// never installs optional updates automatically.
	Optional bool      `json:"optional,omitempty"`
	Released time.Time `json:"released,omitzero"`
	Size     uint64    `json:"size,omitempty"`
}

type UpdateHistoryEntry struct {
	Title     string    `json:"title"`
	Date      time.Time `json:"date"`
	Operation string    `json:"operation,omitempty"` // Installation, Uninstallation
	Result    string    `json:"result"`              // Succeeded, Failed, Aborted, SucceededWithErrors
	HResult   string    `json:"hresult,omitempty"`   // 0x80070002
	Message   string    `json:"message,omitempty"`
}

type ServiceState struct {
	Name      string `json:"name"`
	Display   string `json:"display,omitempty"`
	State     string `json:"state"`
	StartType string `json:"start_type,omitempty"`
}

// ---------------------------------------------------------------------------
// software collector
// ---------------------------------------------------------------------------

type SoftwareData struct {
	Items []SoftwareItem `json:"items"`
}

type SoftwareItem struct {
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Publisher   string `json:"publisher,omitempty"`
	InstallDate string `json:"install_date,omitempty"` // as reported, YYYY-MM-DD if parseable
	Source      string `json:"source"`                 // registry, dpkg, rpm, pacman, snap, flatpak, app, brew
	Scope       string `json:"scope,omitempty"`        // machine, user:<name>
	Arch        string `json:"arch,omitempty"`
}

// Key identifies a software item for change tracking.
func (s SoftwareItem) Key() string { return s.Source + "|" + s.Scope + "|" + s.Name + "|" + s.Arch }

// ---------------------------------------------------------------------------
// autostart collector
// ---------------------------------------------------------------------------

type AutostartData struct {
	Items []AutostartItem `json:"items"`
}

type AutostartItem struct {
	Name     string `json:"name"`
	Command  string `json:"command,omitempty"`
	Location string `json:"location"`        // "HKLM\...\Run", "Startup folder", "Scheduled task", "Service", "systemd", "cron", "xdg", "LaunchDaemon"
	Scope    string `json:"scope,omitempty"` // machine, user:<name>
	Enabled  bool   `json:"enabled"`
	Vendor   bool   `json:"vendor,omitempty"` // shipped by the OS / distribution
}

// ---------------------------------------------------------------------------
// events collector
// ---------------------------------------------------------------------------

type EventsData struct {
	// Since is the start of the scanned window.
	Since  time.Time       `json:"since"`
	Events []CriticalEvent `json:"events"`
}

// Event kinds.
const (
	EventBluescreen = "bluescreen"
	EventDiskError  = "disk_error"
	EventOOM        = "oom"
	// EventGPUError: graphics driver crash/hang (Windows TDR 4101,
	// LiveKernelEvent 117/141; Linux amdgpu reset/timeout, NVIDIA Xid, i915 hang).
	EventGPUError = "gpu_error"
	// EventUndervoltage: Raspberry Pi power supply voltage too low.
	EventUndervoltage = "undervoltage"

	// Created by the server when it notices a change between reports.
	EventMalware           = "malware"            // Defender detection
	EventAdminAdded        = "admin_added"        // new local administrator
	EventAutostartAdded    = "autostart_added"    // new non-Windows autostart entry
	EventDefenderExclusion = "defender_exclusion" // new Defender exclusion
	EventSoftwareInstalled = "software_installed" // software never seen on the device (Windows, macOS)
	EventDeviceEnrolled    = "device_enrolled"    // device enrolled or re-enrolled (agent installed again)
	EventPolicyReapplied   = "policy_reapplied"   // the agent set an enforced setting again
)

type CriticalEvent struct {
	Kind    string    `json:"kind"`
	Time    time.Time `json:"time"`
	Source  string    `json:"source,omitempty"` // provider / kernel subsystem
	EventID int       `json:"event_id,omitempty"`
	Device  string    `json:"device,omitempty"`
	// External is set for errors on USB/removable disks (never the system disk).
	External bool   `json:"external,omitempty"`
	Message  string `json:"message"`
	// Key deduplicates events across overlapping scans.
	Key string `json:"key"`
}
