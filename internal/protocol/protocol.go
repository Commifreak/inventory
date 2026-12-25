// Package protocol defines the wire format between agent and server.
//
// All endpoints live below /api/agent/v1. Requests and responses are JSON.
// Report bodies may be gzip-compressed (Content-Encoding: gzip).
package protocol

import "time"

// APIPrefix is the path prefix of all agent endpoints. Reverse proxies must
// not put interactive authentication (forward auth) in front of it.
const APIPrefix = "/api/agent/v1"

// Version of the agent protocol. Bumped on incompatible changes only.
const Version = 1

// Platform identifiers.
const (
	OSWindows = "windows"
	OSLinux   = "linux"
	OSDarwin  = "darwin"
)

// InstallTag is the configuration embedded into an installer by the server.
// It is everything an agent needs to enroll without user interaction.
type InstallTag struct {
	ServerURL       string `json:"server_url"`
	EnrollmentToken string `json:"enrollment_token"`
}

// Identity describes the machine an agent runs on. It is used to recognise
// a machine again after a reinstall.
type Identity struct {
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	HardwareID string `json:"hardware_id"` // SMBIOS UUID (Windows/Linux) or IOPlatformUUID (macOS)
	MachineID  string `json:"machine_id"`  // MachineGuid / /etc/machine-id
}

// EnrollRequest is sent once with the enrollment token from the installer.
type EnrollRequest struct {
	Token        string   `json:"token"`
	Identity     Identity `json:"identity"`
	AgentVersion string   `json:"agent_version"`
	// SignedIn are the users signed in while the agent enrolls (shown in
	// the enrollment alert): empty when nobody is, absent (nil) when unknown
	// or from agents that do not send it.
	SignedIn []string `json:"signed_in"`
}

// EnrollResponse carries the per-device credential. The agent stores it
// locally and uses it as bearer token: "Authorization: Bearer <credential>".
type EnrollResponse struct {
	DeviceID   string      `json:"device_id"`
	Credential string      `json:"credential"`
	Config     AgentConfig `json:"config"`
}

// CheckinRequest is the periodic heartbeat.
type CheckinRequest struct {
	AgentVersion string    `json:"agent_version"`
	Identity     Identity  `json:"identity"`
	BootTime     time.Time `json:"boot_time"`
	AgentTime    time.Time `json:"agent_time"`
	// LastCollected maps collector name to the time of its last successful run.
	LastCollected map[string]time.Time `json:"last_collected,omitzero"`
	// UpdateResult is set once after an update attempt.
	UpdateResult *UpdateResult `json:"update_result,omitempty"`
	// Diagnostics describe the agent itself (absent from older agents).
	Diagnostics *AgentDiagnostics `json:"diagnostics,omitempty"`
	// Managed is set when the agent is updated by something else than the
	// server, e.g. "home-assistant" for the Home Assistant add-on.
	Managed string `json:"managed,omitempty"`
	// Features lists optional requests this agent understands (Feature*).
	Features []string `json:"features,omitempty"`
}

// FeatureSpeedTest: the agent runs a speed test when CheckinResponse asks.
const FeatureSpeedTest = "speedtest"

// SpeedTestResult is one internet speed test, sent to /speedtest. The server
// only asks for it; the test server and all limits are fixed in the agent.
type SpeedTestResult struct {
	DownMbps float64 `json:"down_mbps,omitempty"`
	UpMbps   float64 `json:"up_mbps,omitempty"`
	PingMs   float64 `json:"ping_ms,omitempty"`
	// Adapter is the network connection used, LinkMbps its speed.
	Adapter  string `json:"adapter,omitempty"`
	Wireless bool   `json:"wireless,omitempty"`
	LinkMbps int    `json:"link_mbps,omitempty"`
	Error    string `json:"error,omitempty"`
}

// AgentDiagnostics help to troubleshoot an agent from the server.
type AgentDiagnostics struct {
	// Proxy used to reach the server: "none (direct connection)" or
	// "http://proxy:3128 (source)".
	Proxy string `json:"proxy,omitempty"`
	// Log holds the latest warnings and errors of the agent, oldest first,
	// including those that occurred while the server was unreachable.
	Log []AgentLogEntry `json:"log,omitempty"`
	// Settings is the current state of the settings the agent can enforce
	// (Windows only; absent from older agents).
	Settings []SettingState `json:"settings,omitempty"`
	// Detections are Microsoft Defender's threat detections, read at every
	// check-in so they are reported within minutes (Windows; nil when not
	// read, an empty list when there are none).
	Detections *[]ThreatDetection `json:"detections,omitempty"`
}

// Settings the Windows agent can enforce. The list is fixed in the agent:
// the server only turns them on per area, it never sends registry paths,
// values or commands. Turning one off leaves the device as it is.
const (
	SettingFastStartupOff       = "fast_startup_off"        // fast startup (hybrid shutdown) off
	SettingFullContextMenu      = "full_context_menu"       // Windows 11: full right-click menu
	SettingBatteryPercent       = "battery_percent"         // Windows 11: battery percentage in the taskbar
	SettingStartMobileDeviceOff = "start_mobile_device_off" // Windows 11: no mobile device (Phone Link) panel in Start
	SettingShowFileExtensions   = "show_file_extensions"    // Explorer shows file name extensions
	SettingShowHiddenFiles      = "show_hidden_files"       // Explorer shows hidden files (not protected system files)
	SettingExplorerThisPC       = "explorer_this_pc"        // Explorer opens to "This PC"
	SettingStartWebSearchOff    = "start_web_search_off"    // no web results in the Start/taskbar search
)

// EnforceableSettings lists the settings in display order (by group – system,
// Explorer, Start and taskbar – then by name).
var EnforceableSettings = []string{SettingFastStartupOff,
	SettingExplorerThisPC, SettingShowFileExtensions, SettingShowHiddenFiles, SettingFullContextMenu,
	SettingBatteryPercent, SettingStartMobileDeviceOff, SettingStartWebSearchOff}

// SettingState is the state of an enforceable setting on a device.
type SettingState struct {
	Name string `json:"name"`
	// Compliant: the device has the setting's target value; nil when it
	// cannot be told (no user signed in) or does not apply.
	Compliant *bool `json:"compliant,omitempty"`
	// Value describes the current value, e.g. "on" or per user (text for
	// older servers; the UI uses Compliant and Users).
	Value string `json:"value,omitempty"`
	// Users: per-user settings, whether each signed-in user has the target
	// value (absent from older agents).
	Users []SettingUser `json:"users,omitempty"`
	// NotApplicable explains why the setting does not apply to the device.
	NotApplicable string `json:"not_applicable,omitempty"`
	// Enforced: the agent enforces the setting (area policy).
	Enforced bool `json:"enforced,omitempty"`
	// ChangedAt is when the agent last changed the setting.
	ChangedAt time.Time `json:"changed_at,omitzero"`
	Error     string    `json:"error,omitempty"`
}

// SettingUser is the state of a per-user setting for one signed-in user.
type SettingUser struct {
	User string `json:"user"`
	Set  bool   `json:"set"` // has the setting's target value
}

// AgentLogEntry is a warning or error logged by the agent.
type AgentLogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

// CheckinResponse returns the current configuration and optional work.
type CheckinResponse struct {
	Config AgentConfig `json:"config"`
	// Update is set when the agent should install another version.
	Update *UpdateOffer `json:"update,omitempty"`
	// CollectNow lists collectors the agent should run immediately.
	CollectNow []string `json:"collect_now,omitempty"`
	// SpeedTest asks for one internet speed test (requested by a user).
	SpeedTest bool `json:"speed_test,omitempty"`
	// Revoked tells the agent that the device was removed on the server.
	// The agent stops reporting but does not uninstall itself.
	Revoked    bool      `json:"revoked,omitempty"`
	ServerTime time.Time `json:"server_time"`
}

// AgentConfig is pushed by the server on every check-in.
type AgentConfig struct {
	CheckinIntervalSec int `json:"checkin_interval_sec"`
	// Intervals maps collector name to its run interval in seconds.
	// A collector missing from the map or with interval <= 0 is disabled.
	Intervals map[string]int `json:"intervals"`
	// Enforce lists the settings (Setting*) the agent keeps at their target
	// value; agents ignore names they do not know.
	Enforce []string `json:"enforce,omitempty"`
}

// UpdateOffer points to a signed agent binary.
type UpdateOffer struct {
	Version   string `json:"version"`
	URL       string `json:"url"` // absolute or relative to the server URL
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"` // base64 ed25519 signature, see package release
	Size      int64  `json:"size"`
}

// UpdateResult reports the outcome of an update attempt.
type UpdateResult struct {
	FromVersion string    `json:"from_version"`
	ToVersion   string    `json:"to_version"`
	Success     bool      `json:"success"`
	Error       string    `json:"error,omitempty"`
	Time        time.Time `json:"time"`
}

// Report carries the output of one or more collectors.
type Report struct {
	AgentVersion string             `json:"agent_version"`
	Sections     map[string]Section `json:"sections"`
}

// Section is the output of a single collector run.
type Section struct {
	CollectedAt time.Time `json:"collected_at"`
	DurationMs  int64     `json:"duration_ms"`
	// Error is set when the collector failed completely.
	Error string `json:"error,omitempty"`
	// Warnings lists partial failures (e.g. one disk could not be read).
	Warnings []string `json:"warnings,omitempty"`
	// Data is the collector specific payload (see types in this package).
	Data any `json:"data,omitempty"`
}

// Collector names.
const (
	CollectSystem    = "system"   // OS, hardware, volumes, network, users, security
	CollectSMART     = "smart"    // disks and SMART data
	CollectUpdates   = "updates"  // Windows Update / package manager state
	CollectSoftware  = "software" // installed software
	CollectAutostart = "autostart"
	CollectEvents    = "events" // critical events (bluescreens, disk errors, OOM)
)

// AllCollectors in a stable order.
var AllCollectors = []string{CollectSystem, CollectSMART, CollectUpdates, CollectSoftware, CollectAutostart, CollectEvents}

// DefaultConfig returns the defaults agreed in the specification.
func DefaultConfig() AgentConfig {
	return AgentConfig{
		CheckinIntervalSec: 15 * 60,
		Intervals: map[string]int{
			CollectSystem:    12 * 3600,
			CollectSMART:     4 * 3600,
			CollectUpdates:   4 * 3600,
			CollectSoftware:  12 * 3600,
			CollectAutostart: 12 * 3600,
			CollectEvents:    4 * 3600,
		},
	}
}
