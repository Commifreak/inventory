# Agent

A single static binary per platform, no runtime dependencies. It runs as a
service (Windows service / systemd / launchd) with system privileges, enrolls
itself with the token embedded in the installer and then only reports data.
It does not accept commands from the server. The only thing the server can have it
change is a fixed list of settings, if a policy enforces them
(see [Policies](#policies-enforced-settings)).

## Installation

**Windows 10/11 (x64, ARM64)** – download the installer under *Settings →
Install agents* and run it. It asks for administrator rights (UAC), installs
the service and confirms with a dialog that names the server the PC now
reports to. The dialogs follow the Windows display language (German or
English; English for all other languages). Silent installation (e.g. via a
deployment tool):

```
inventory-agent-setup-amd64.exe /install /quiet
```

Installers are not code-signed yet: SmartScreen shows *Windows protected your
PC* → *More info* → *Run anyway*. See [SIGNING.md](SIGNING.md).

**Linux (systemd; x64, arm64, armv7/armv6)** and **macOS 12+** (Monterey; the Go toolchain does not support older versions – the installer refuses them) – run the
command shown in the UI as root:

```
curl -fsSL 'https://inventory.example.com/api/agent/v1/install/<token>/install.sh' | sudo sh
```

On Linux the script installs `smartmontools` with the system package manager
if missing. On macOS install it with `brew install smartmontools` for disk data.

Reinstalling on the same machine keeps the device (matched by SMBIOS UUID and
machine id) and its history.

## Home Assistant OS

Home Assistant OS has a read-only system without package manager, so the agent
runs there as the **Home Assistant add-on "Inventory Agent"**
([add-on repository](https://github.com/Commifreak/inventory-ha-addon)):

1. *Settings → Install agents* → section *Home Assistant OS*: button to add the
   add-on repository to Home Assistant, plus server URL and token to copy.
2. Install the add-on, enter `server_url` and `enrollment_token` in its
   configuration, enable *Start on boot* and *Watchdog*, start it.

The add-on runs `inventory-agent addon`: configuration from the add-on options,
data in the add-on's `/data` (survives restarts and OS updates), no self-update
(new versions arrive as add-on updates for releases `vX.Y.Z`; the server shows the
device as "Home Assistant add-on" and never offers it updates). OS, Home Assistant
and add-on versions and their available updates come from the Supervisor API;
hardware, network, SMART (full hardware access) and Raspberry Pi power data from the
host; kernel messages from the host journal. If the device is deleted on the
server, the add-on enrolls again with the token from its options.

## Files

| | Windows | Linux | macOS |
|---|---|---|---|
| Binary | `C:\Program Files\Inventory Agent\inventory-agent.exe` | `/usr/local/lib/inventory-agent/inventory-agent` | `/Library/Application Support/Inventory Agent/inventory-agent` |
| Config/state | `C:\ProgramData\Inventory Agent\` (SYSTEM + Administrators only, credential DPAPI-protected) | `/var/lib/inventory-agent/` (root, 0700) | `.../Inventory Agent/data/` |
| Log | `C:\ProgramData\Inventory Agent\agent.log` | `journalctl -u inventory-agent` | `.../data/agent.log` |
| Diagnostics | `diag.json` in the config/state directory: the latest 20 warnings/errors, sent with every check-in | | |
| Service | `InventoryAgent` | `inventory-agent.service` | `io.github.commifreak.inventory-agent` |

## Command line

```
inventory-agent status            # enrollment, proxy, last check-in, last collector runs
inventory-agent proxy [URL]       # proxy used for URL (default: the server URL) and its source
inventory-agent speedtest         # measure the internet connection (Cloudflare)
inventory-agent collect [name…]   # run collectors and print the JSON (diagnostics)
inventory-agent settings          # state of the enforceable Windows settings (read only)
inventory-agent run               # foreground (debug: INVENTORY_DEBUG=1)
inventory-agent uninstall [--quiet]
inventory-agent version
```

Collector names: `system`, `smart`, `updates`, `software`, `autostart`, `events`.

## Uninstall

Windows: *Settings → Apps → Inventory Agent → Uninstall* or
`"C:\Program Files\Inventory Agent\inventory-agent.exe" uninstall --quiet`.
Linux/macOS: `sudo inventory-agent uninstall`. This removes the service,
binary and local data. Delete the device in the web UI afterwards.

## Policies (enforced settings)

Under *Settings → Policies* each setting gets a mode globally, per area and per device
(device > area > global; areas and devices inherit by default): *not managed*,
*monitor* (the expected value; deviations are reported) or *enforce* (the agent keeps
the value). Area admins manage the columns of their areas and their devices. Settings
the agents can keep (Windows; all not managed by default):

| Setting: target (Windows default) | What the agent sets | Takes effect |
|---|---|---|
| Fast startup: Off (On) | `HiberbootEnabled` = 0 | at the next shutdown |
| Explorer opens to: This PC (Home) | `LaunchTo` = 1 under `Explorer\Advanced`, per signed-in user | after signing in again (or Explorer restart) |
| File name extensions in Explorer: Shown (Hidden) | `HideFileExt` = 0 under `Explorer\Advanced`, per signed-in user | after signing in again (or Explorer restart) |
| Hidden files in Explorer: Shown (Hidden) | `Hidden` = 1 under `Explorer\Advanced`, per signed-in user; protected system files stay hidden | after signing in again (or Explorer restart) |
| Right-click menu (Windows 11): Full (Compact) | empty `InprocServer32` of the two Windows 11 menu handlers (the second one is reported to be needed since the November 2026 update), per signed-in user | after signing in again |
| Battery percentage in the taskbar (Windows 11 24H2+, devices with a battery): Shown (Hidden) | `IsBatteryPercentageEnabled` = 1, per signed-in user | right away |
| Phone panel in Start (Windows 11): Hidden (Shown) | `IsEnabled` = 0 of the Phone Link Start companion, per signed-in user; not applicable without the Phone Link app (e.g. LTSC) | after signing in again |
| Web results in the Start search: Off (On) | user policy `DisableSearchBoxSuggestions` = 1 (also hides the recent searches in Explorer's search box) and the Settings toggle "Allow web search apps to show results" off (`IsGlobalWebSearchProviderToggleEnabled` = 0 under `SearchSettings`, search since the December 2026 update), per signed-in user; off when either is off | after signing in again |

With *enforce* the agent checks at every check-in and sets a value back when it
differs (the alert rule "Policy re-applied" reports when it had to); moving away from
*enforce* leaves the device as it is. Per-user settings reach users who are not signed in
at the first check-in after they sign in. The device's *Policies* tab shows the current
state of all settings, also when they are not managed. The server only sends the
names of the settings; what they change is part of the agent and cannot be extended from
the server.

![The Policies tab of a device: state, the policy that applies and the device's own choice](screenshots/device-policies.png)

## Internet speed test

*Run speed test* in the network card of a device asks its agent to measure download, upload and
ping. The test runs at the next check-in (within 15 minutes; if the device is off, after it is
switched on, at the latest 7 days after the request) and the last 10 results stay visible.
If the result takes longer than 30 minutes, whoever pressed the button gets it by mail (needs
SMTP and a sign-in with OIDC, which provides the address).

- Only when somebody presses the button, never on its own, and at most every 10 minutes.
- Measured against Cloudflare (`speed.cloudflare.com`), which sees the public IP address of the
  device. The address is fixed in the agent, the server cannot change it.
- At most 10 seconds and 500 MB per direction – mind this on metered connections.
- The system proxy is used. Other downloads, a VPN or weak Wi-Fi lower the result; the table
  shows which connection was used and its link speed.

On the device itself: `inventory-agent speedtest`.

## What the agent does not do

- No remote commands, scripts or file transfer. The server can only ask for the enforced
  settings above and for the internet speed test above.
- No changes to the system apart from the enforced settings above: update
  searches only read; on Linux package lists
  are not refreshed (the timestamp of the last refresh is reported instead).
- No collection of user files, browser data or license keys.

## Proxy

The agent uses the system proxy for all connections (check-in, reports,
updates). Sources, first match wins:

1. `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` in the service environment.
2. Platform settings:
   - **Windows:** the machine-wide WinHTTP proxy (`netsh winhttp set proxy`),
     otherwise the proxy settings (*Settings → Network & internet → Proxy*) of
     the user of the active session – or the machine-wide settings when the
     policy `ProxySettingsPerUser=0` is set – including a PAC script and
     automatic detection (WPAD). While nobody is signed in, the settings of the
     last signed-in user are kept.
   - **Linux:** `http(s)_proxy` / `no_proxy` in `/etc/environment` (systemd does
     not pass it to services).
   - **macOS:** the HTTP/HTTPS proxy and exceptions of the network settings
     (`scutil --proxy`). PAC scripts and auto discovery are not evaluated.

Settings are re-read every two minutes, no restart needed. Proxy
authentication is limited to Basic credentials in the proxy URL
(`http://user:password@proxy:3128`); NTLM/Kerberos proxies are not supported.
The proxy in use is logged on changes and shown by `inventory-agent status` and
`inventory-agent proxy [URL]`.
The Linux/macOS install script uses the same sources for its downloads.

## Self-updates

At check-in the server may offer another version (see *Settings → Agent
updates*). The agent downloads it, verifies SHA-256 and the publisher's Ed25519
signature (the public key is compiled into the agent), runs a self test of the
new binary (it must load the configuration and state), swaps the binaries and
restarts through the service manager. If the new version does not come up and
check in, the previous binary is restored. On Windows a short-lived helper
(`inventory-agent restart-service`, log `update-helper.log` in the data
directory) starts the service again itself and restores the previous binary if the
new version has not started within 3 minutes; the service also re-applies its
restart-on-failure settings at every start.

An installer downloaded from the server contains the current agent. If you reuse an
older file, the agent updates itself right after enrolling, before it collects data for the
first time; if that fails, it reports with the installed version and tries again later.

## Troubleshooting

- *Data collection problems*: when a collector's latest run reports an error or
  warnings (e.g. a disk smartctl cannot read), the device list shows
  "⚠ N data collection problem(s)" under the device name and the *Agent* tab lists
  the messages. These are usually unusual hardware or a bug in the agent: download
  the device's raw data and attach it to an issue at
  <https://github.com/Commifreak/inventory/issues> – remove what you do not want to
  share (host names, serial numbers, IP addresses, user names). The weekly summary
  lists such devices too.
- *Agent problems*: the *Agent* tab shows "Agent diagnostics" – the proxy in use
  and the latest warnings/errors of the agent (last 30 days, also those logged
  while the server was unreachable; sent with the next check-in). The raw data
  export contains them too.
- *Raw data*: a device's *Raw data* tab downloads everything the server knows
  about it as JSON (collected data, events of the last 90 days, agent
  diagnostics). For a spreadsheet, *Device list (CSV)* below the device list (or the
  bulk action) and *Download as CSV* on the Software page export tables that open in
  Excel or LibreOffice. Below the device list, *Raw data of all devices (ZIP)* – or the
  bulk action *Download raw data (ZIP)* for selected devices – bundles one such
  file per device, e.g. to check all clients at once; area admins get only the
  devices of their areas. Exports are recorded in the audit log.
- *Device does not appear*: check `inventory-agent status` and the log. The
  client needs outbound HTTPS to the server URL (no inbound ports), directly or
  through the system proxy (see *Proxy*).
- *No SMART data on Windows*: RAID controllers and some USB enclosures hide
  disks; the agent falls back to the Windows storage API (less detail).
- *Raspberry Pi / SD cards*: SD cards have no SMART. They are listed in the
  Disks tab; read/write errors are detected from the kernel log (journal and
  `dmesg`) and raise the "Disk errors in system log" alert. Undervoltage (the
  most common cause of corrupted SD cards) is recorded as an event, the
  firmware throttling state is shown on the Overview tab, and the
  "Undervoltage (Raspberry Pi)" alert fires.
- *"cannot be identified for certain" in a disk error*: the system log names disks only as
  `sdb` or `Harddisk1`, and after a restart or replugging that can be another disk. The agent names
  model and serial number only if it is sure which disk was meant. Errors from before the agent was
  installed or updated, or of a USB stick that was unplugged right away, can stay unassigned; they
  still raise the alert.
- *Wi-Fi name missing on Windows 11 24H2+*: Windows only reveals the SSID with
  location services enabled.
- *Update searches fail*: shown as "check failing" with the Windows Update
  error code; an alert fires after the configured number of days.
