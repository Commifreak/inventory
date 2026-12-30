# Specification

Decisions agreed before implementation. Changes to this document should be
discussed first.

## Goals

- Monitor 10–20 privately managed clients (scales to hundreds): disk health,
  update status and problems, software inventory, selected security and system facts.
- Server as a single Docker container, publicly reachable behind Traefik (TLS by Traefik).
- One-click agent installation without any configuration on the client;
  agents get all settings from the server, including updates.
- Read-only monitoring: no remote actions on clients. Two exceptions (decided
  2026-12): a fixed list of settings the agents enforce when a policy says so, see
  "Policies (enforced settings)", and the internet speed test somebody requests on the
  device page, see "Speed test".
- Alerts by mail, webhooks and Telegram, configurable on the server.
- Everything (UI, mails, code, docs) in English. Open source (MIT), public repository.
- Anyone can run their own server; per-installation secrets are generated automatically.
- Areas: several users can each manage their own devices on one server
  (see [Areas](#areas)).

## Architecture

| Component | Technology |
|---|---|
| Server | Go, `net/http`, server-rendered HTML templates (no external assets, strict CSP), SQLite (pure Go, WAL) |
| Agent | Go, one static binary per platform; Windows service / systemd / launchd |
| Image | `ghcr.io/commifreak/inventory`, linux/amd64 + linux/arm64, distroless, non-root |
| CI | GitHub Actions: tests (Linux + Windows runner with real collectors), image build with signed agents |

The header shows a small greeting on 24–26 December and on 31 December/1 January. The browser decides
by its own date and time zone (`app.js`, nothing is sent): only zones where both are commonly
celebrated on these dates; no setting, not in mails or channels.

The web UI is installable as an app (PWA: `/manifest.webmanifest`, public, named after the
instance; PNG icons incl. maskable and Apple touch icon, generated from `favicon.svg`; theme
colours for light/dark). Deliberately without service worker: no offline mode (live data,
per-area visibility) and no push notifications. On iOS the installed app has its own cookies –
users sign in once inside it. Signed-in users on touch devices get a dismissible install hint (not inside
the installed app, detected via `display-mode: standalone`): an Install button where the browser
offers `beforeinstallprompt` (Chrome, Edge, Samsung), the Share → Add to Home Screen steps on iOS,
otherwise the browser menu; dismissing it is remembered in the browser (`localStorage`).

Platforms: Windows 10/11 (amd64, arm64), Linux with systemd (amd64, arm64,
armv6/7), macOS 12+ (amd64, arm64; minimum of the Go toolchain). Windows Server and non-systemd Linux are
out of scope.

## Agent ↔ server protocol

JSON over HTTPS below `/api/agent/v1` (see `internal/protocol`). Agents use the system
proxy (environment; Windows WinHTTP + user WinINet settings incl. PAC/WPAD;
Linux /etc/environment; macOS network settings), Basic proxy auth only. Every
check-in carries agent diagnostics (proxy in use, latest 20 warnings/errors kept
in diag.json, also from offline periods), shown on the Agent tab and in the raw
export; no alert rule. Raw export: per device as JSON, for all visible devices (or the
selected ones) as a ZIP with one such file per device (audit `devices.export`). CSV exports (UTF-8 with
byte order mark, ";" separated, cells starting with = + - @ get a leading apostrophe so spreadsheets
do not run them): the device list (`/devices/devices.csv`, optionally per area, or bulk action for
selected devices; one row per device with hardware, serials, OS and end of support, system disk,
displays, network, users, security cells as in the security view, open alerts; audit
`devices.export`) and the software page (`/software.csv`, same area/search filter; one row per
program, version and device; audit `software.export`).

1. **Enroll** with the enrollment token from the installer → per-device credential
   (stored DPAPI-protected on Windows, root-only on Unix). The token is removed from
   the client afterwards. Reinstalls are matched by SMBIOS UUID + machine id.
2. **Check-in** every 15 min (configurable): heartbeat, returns configuration,
   update offer, "collect now" requests, revocation.
3. **Report**: collector sections (gzip), stored as latest snapshot plus derived
   history (SMART per disk/day, software changes, events). One retention period
   (Settings → General, "Keep history for", default 365 days, 7–3650; checked hourly)
   applies to all history: SMART history, software changes, events, resolved alerts,
   the agent update log and the audit log. Latest snapshots, open alerts and
   `seen_items` are kept.

Default collector intervals (configurable): system 12 h, SMART 4 h, updates 4 h,
software 12 h, autostart 12 h, events 4 h.

## Installers

- Windows: the same agent `.exe` for everyone; the server appends server URL and
  enrollment token ("install tag") at download time. Double-click → UAC → service
  installed → confirmation dialog. `/install /quiet` for silent installs.
  The installer dialogs (installed / failed / already installed / remove) are the
  only localized texts: they follow the Windows display language
  (`GetUserDefaultUILanguage`), German and English, English as fallback; table in
  `internal/agent/dialogs.go`. Everything else (CLI, logs, server UI, mails) is English.
- Linux/macOS: `curl … | sudo sh` script generated by the server, containing URL and token.
- Home Assistant OS: agent as Home Assistant add-on (separate public repository
  `inventory-ha-addon` with the add-on definition; public multi-arch image
  `ghcr.io/<owner>/inventory-ha-agent` built from this repository for release tags
  only; the release workflow bumps the add-on version with the secret
  `ADDON_REPO_TOKEN`). Add-on agents report `managed: home-assistant` and get no
  update offers; data from the Supervisor API (read-only role) and the host.
- Enrollment tokens can be created and revoked; revoking stops new enrollments only.
  Enrollments and installer downloads with unknown or revoked tokens are rejected
  and logged (server log as warning, audit log under *Settings → General*) with
  IP, user agent, the host's identity and only a 6-character token prefix;
  enrollments are rate limited per IP.
- Code signing (Authenticode) is planned; the tag mechanism is designed to keep
  signatures valid (certificate table). Currently unsigned.

## Speed test

- Requested with a button in the network card of the device page (area users for their devices; audit
  `device.speedtest`), never automatic, no alert, not in the CSV export. The last 10 are kept (`speed_tests`).
- The server only sends `speed_test: true` with the check-in response – no address, no size. Fixed in
  the agent (`internal/agent/speedtest.go`): speed.cloudflare.com (`/__down`, `/__up`, the endpoints of
  Cloudflare's own open source speed test), 4 connections, at most 10 s and 500 MB per direction, at
  least 9 minutes between two tests. Nothing but the request itself is sent there; Cloudflare sees the public IP address.
- Runs after the report of that check-in and uses the system proxy. Result: download and upload (without the
  first 2 s), median latency without the server's processing time, the network connection used
  with its link speed.
- Agents announce support in `features`; older ones do not get the request. It is not combined
  with an update offer. One test per 10 minutes and device; a request expires after 7 days; no result
  within 10 minutes = the device was switched off.
- A result (or failure) more than 30 minutes after the request – the device was off – is mailed to the
  user who asked for it (`requested_by`; the address comes from OIDC, local accounts have none; in a support
  session the superadmin), if they still have access to the device. No setting; expired requests send nothing.
- Chosen over a test against the own server, which would measure the server's connection.

## Self-updates

- Agent binaries ship inside the server image; the server copies them into the
  data volume so older versions remain available (newest 5 + all in use are kept).
- Signed with the project's Ed25519 key (GitHub secret `RELEASE_SIGNING_KEY`);
  the public key is compiled into the agent. Unsigned builds are never installed.
- Policy: global pause; rings `test`, `early`, `stable`, each following "latest" or
  a fixed version (promote button); per device: pin a version (also rollback) or
  "update now" (works while paused); bulk actions in the device list.
- Order: the agent reports its due data, then updates. Only a new installation that has not delivered
  data yet (`State.Reported`) updates first, so an old installer file leads to one collection by the
  current version; if that update fails, the installed version reports.
- Agent: download → hash + signature check → self test of the new binary (version,
  config, state, collectors) → swap (old binary kept) → restart via service manager →
  confirm at next check-in; automatic rollback if the new version keeps failing. A
  started agent writes `startup.ok` (version, time). Windows does not rely on the
  service recovery actions alone: a detached helper (the new binary, `restart-service
  <pid> <version>`) waits for the old process to exit, starts the service and restores
  the old binary (failure reported at the next check-in) if no startup marker of the
  new version appears within 3 minutes; the service re-applies its recovery actions at
  every start. Failed attempts are reported and retried after 6 h.

## Collected data

- **System:** OS name/version/build, display version, edition, kernel, install
  date, boot time, time zone; configured time synchronisation (not the server in use: service,
  on/off, servers with their origin – Windows W32Time incl. group policy and domain hierarchy,
  Linux chrony/systemd-timesyncd/ntpd incl. DHCP and fallback servers, macOS network time;
  timesyncd is only queried while running, since a D-Bus call could start it); boot performance
  (Windows: Diagnostics-Performance events – 100 = boot duration with main path/post boot phases
  and "after updates", 101–110 = apps/drivers/services/devices Windows flagged as slowing a boot;
  Windows only reports boots it considers slow, so the card shows the findings of the latest
  boot that has any, with its date, or says that nothing was flagged – plus whether fast startup is on, since shutdown + power on is then a resume and not
  measured; Windows Server has no such log; the log's configuration and size (`wevtutil gl/gli`)
  explain why boots stopped being recorded – the card says so when the latest measured boot is more
  than two days older than the device's last start (log disabled, full and keeping old events, boot
  diagnostics switched off – policy "Windows Boot Performance Diagnostics", WdiContextLog autologger,
  Diagnostic Policy Service or Diagnostic System/Service Host, read from the registry – or no user signed
  in since the start: Windows only measures boots that end with a sign-in); otherwise the newest entry of
  the log (any event ID) tells whether Windows stopped writing it at all (right after the last measured
  boot or later) or still writes it but records no boots; Linux: systemd's "Startup finished" messages of PID 1 from the journal (90 days) with
  firmware/loader/kernel/initrd/userspace and the slowest units of the current boot from
  `systemd-analyze blame` (only units whose last activation began before the boot finished – blame
  reports the latest activation, so later timer runs or restarts would show up); up to 20 boots, shown as a card with trend on the Overview tab, no
  alert); hardware (vendor, model, serial, UUID, BIOS, board,
  CPU, memory, virtual, graphics adapters with VRAM and driver – Windows: PCI adapters from
  Win32_VideoController plus the driver's class key for the real VRAM size and AMD's Adrenalin version,
  NVIDIA's version derived from the Windows driver version; Linux: PCI display controllers with kernel
  driver, amdgpu VRAM from sysfs, NVIDIA via nvidia-smi; macOS: system_profiler); displays (connected monitors and built-in panels: model,
  manufacturer from the PNP ID, serial number, year/week of manufacture, size, native resolution
  and highest refresh rate from the EDID – `edid.go`, base block plus CTA-861 timings;
  Windows: active monitors and connection from `WmiMonitorConnectionParams`, EDID from the
  monitor's `Enum\DISPLAY\…\Device Parameters`; Linux: connected `/sys/class/drm` connectors;
  macOS: system_profiler, untested; the current resolution is not collected – it belongs to the
  user session; outputs without an EDID are skipped – server graphics and PCs used only via remote
  desktop report phantom outputs; the diagonal snaps to the usual size within 0.15″, since panels
  report whole millimetres; placeholder serials like "0000000000001" are dropped); volumes with usage (incl. removable ones – USB sticks, memory cards – marked "removable"; Windows `DriveType` 2, Linux lsblk `RM`; the low disk space rule skips them); network adapters (link speed – Windows `GetAdaptersAddresses`, Linux sysfs, Wi-Fi via `iw` if installed, macOS wired only via `ifconfig`; shown only, no alert; IPs, MAC, gateway,
  DNS, DHCP, Wi-Fi SSID; IPv6 addresses labelled temporary/stable/DHCPv6/static/deprecated –
  Linux `ip -j addr` flags, macOS `ifconfig` flags, Windows `MSFT_NetIPAddress` origins with
  temporary = router advertisement + random suffix + prefix length 128 –, plus ULA/link-local;
  temporary, deprecated and link-local addresses are collapsed); users (logged on, last logons,
  administrators).
- **Security:** Defender (state, passive mode, signature age, tamper protection); Smart App Control
  (Windows 11: on/evaluation/off from `CI\Policy\VerifiedAndReputablePolicyState`, own row under
  Defender, neutral badge, no alert and no policy – turning it off could not be undone without
  reinstalling Windows);
  Secure Boot with presence of the 2023 certificates (Windows UEFI CA 2023,
  Microsoft UEFI CA 2023, Option ROM CA 2023, KEK 2K CA 2023), whether Windows starts
  from the boot manager signed with Windows UEFI CA 2023 (`WindowsUEFICA2023Capable` = 2;
  Microsoft calls it informational, so it complements the status) and Windows
  servicing status (no db variable at all – keys cleared, setup mode – is shown as
  "no Secure Boot keys", not as an error); TPM; fwupd Host Security ID (Linux: HSI level, runtime issue, the checks behind it; fwupd 2.x has no
  HostSecurityId in its JSON – the level is computed like fwupd does: all checks of a level and the
  lower ones pass; "!" when a runtime check fails); activation; BitLocker/LUKS/FileVault; battery health.
  The device list has a *Security* view (`/?view=security`, same filters as the list):
  per device Secure Boot (yellow when off, without keys, 2023 certificate missing or
  2011 boot manager), system volume encryption, firewall (red when the profile of a
  connected network or all profiles are off), antivirus (Defender with real-time
  protection and signatures ≤ 7 days, or another active product), TPM, end of support
  (yellow within 3 months) and pending security updates; "not collected" where the OS
  agent does not report it.
- **Power history:** the runs of the OS of the last 30 days (newest first, max. 50; `power.go`):
  start, end, how it ended, who initiated it and the sleep phases (count, total, the latest 20
  phases). Windows: System log by provider and event ID – Kernel-General 12/13 (start, clean
  shutdown), User32 1074 (requested by param7 user via param1 program, mapped to "Start menu",
  "Windows Update", …; winlogon as LocalSystem – SID S-1-5-18 – is "power button or sign-in screen", for a restart
  "sign-in screen or setup"), Kernel-Power 41 / EventLog 6008 (unclean), Power-Troubleshooter 1
  (sleep/wake times), Kernel-Power 506/507 (modern standby); a run without clean shutdown before
  the next start is "unexpected"; a start within 5 minutes after a shutdown makes it a restart
  (the shutdown type in event 1074 is localized). With fast startup a shutdown is a hibernation
  and appears as a sleep phase. Linux: `journalctl --list-boots -o json` (first/last entry per
  boot; no sleeps, clean or not unknown). Overview card "Power history" with the sleep phases
  collapsed per run; the latest 10 runs, older ones behind "Show N more". Phones get a list with two
  short lines per run instead of the table (end date only if it differs from the start, local
  accounts without the computer name).
- **Data collection problems:** errors and warnings of a device's latest run per collector
  (`snapshots.error/warnings`, `Store.CollectionProblems`) put "⚠ N data collection problem(s)" under
  the device name in the device list (both views) and a dot on the Agent tab, which lists the full
  messages with a hint to share the raw data in a GitHub issue (it contains host names, serials, IPs
  and user names); the agent's own diagnostics log does not count (mostly temporary network errors).
  SMART: a value the agent had to leave out (unreadable type) and smartctl messages of severity
  "error" are collector warnings as well as disk messages; smartctl "warning" messages (e.g. health
  from an attribute check behind a USB adapter) and the agent's informational notes (storage API
  fallback, NVMe counter beyond 64 bits) stay on the disk card only – they are permanent and harmless.
- **SMART:** smartctl (embedded on Windows, system package on Linux, Homebrew on
  macOS), fallback to the Windows storage API – also per disk when smartctl cannot read
  it (NVMe behind Intel RST/VMD, driver `iaStorVD`, passes no NVMe commands through); NVMe health log
  counters are 128 bits wide – a value beyond 64 bits (seen: 0xDEAD in the upper bits) keeps its lower
  64 bits with a note on the disk, and a field of the wrong type is left out with a note instead of
  dropping the disk; system disk flagged; external
  disks (USB; on Windows also removable media such as built-in card readers, by `RemovableMedia` of the
  storage device descriptor) shown but excluded from alerts, disk errors of them unless the rule includes them. Disks tab: values that make a disk
  "warning"/"critical" (its own SMART data or an open alert of the disk) are coloured with a
  short reason; charts of the SMART history (up to 90 days) with value axis, dates and a
  tooltip per day – only for values that changed, the others are listed as unchanged.
  "Previously seen disks": disks of the SMART history (per serial, kept for the retention period;
  history rows also store model, connection and capacity since migration 0016) missing from the
  latest report – unplugged USB drives, replaced or failed disks – with first/last seen; no alert.
  HDD/SSD comes from the rotation rate; an ATA disk that reports none but a spin-up time (attribute 3) is an HDD.
- **Software RAID (Linux md):** per array level, size, state, members with their state
  (faulty, spare, …), running check/resync/rebuild with progress, `mismatch_cnt` (sysfs) and
  the last completed check (scrub) from the journal (120 days, all boots if the journal is
  persistent): kernel messages ("data-check done") and those of Debian/Ubuntu's `mdcheck` script
  ("finished checking /dev/mdX"; Ubuntu 26.04 with kernel 7.0 logs no kernel message), the next
  scheduled check (systemd timer `mdcheck_start`, else the `checkarray` cron job; "not scheduled");
  reported with the SMART data (also without smartctl), shown on the Disks tab. md resets
  `mismatch_cnt` when the array is assembled: if no check finished since the last boot
  (`last_sync_action` not check/repair, last check in the journal before the boot time), the
  Disks tab shows "–, reset at boot (date), no check since" instead of the count. Rules: RAID
  degraded (critical: missing/failed member or inactive array; also makes the device's disk
  status critical), RAID not checked (no completed scrub for 45 days – only if the journal
  reaches back that far and no check is running), RAID mismatches (after a finished check; while the count is reset or a check runs, an open
  alert stays until the next finished check),
  RAID member read errors (md's per-device `errors`: corrected read errors since assembly, md
  fails a device at 20 – early warning, mail on every increase) and RAID bad blocks (md's bad
  block log per device; overlapping ranges on all copies = data lost; mail when it grows).
  Windows Storage Spaces and hardware RAID are not covered.
- **Memory, slots, storage controllers:** memory slots and modules (SMBIOS type
  16/17 – Windows `GetSystemFirmwareTable`, Linux `/sys/firmware/dmi/tables/DMI`;
  macOS `system_profiler`), expansion slots per firmware (SMBIOS type 9, incl.
  M.2 – the only source for empty M.2 slots, vendor quality varies), storage
  controllers with ports: Linux exact incl. empty SATA ports (libata link state),
  NVMe and SD/MMC hosts; Windows controllers by PCI class code with attached
  disks/optical drives (device tree parent), empty ports unknown; macOS occupied
  ports only. RAID controllers behind vendor tools are not inspected.
- **Updates:** Windows Update Agent (pending incl. drivers, history with HRESULT,
  last search/install, reboot pending, WSUS, services); apt/dnf/zypper/pacman
  (pending, security, last refresh/install, unattended upgrades, reboot required,
  apt history); macOS softwareupdate. Read only – caches are not refreshed.
  Linux firmware via fwupd (`fwupdmgr --json`): devices with version and whether fwupd can update
  them, the newest available update (urgency, date, CVEs), age of the LVFS metadata (the agent never
  runs `fwupdmgr refresh` – fwupd-refresh.timer does – and never flashes), firmware update history.
- **Software:** Windows Uninstall registry (machine, 32/64-bit, loaded user hives;
  never `Win32_Product`), dpkg/rpm/pacman, snap, flatpak, macOS applications.
  The *Software* page (top navigation) lists the programs of all visible devices
  grouped by name, with each version and its devices; search by name or publisher,
  area filter. Program names on a device's Software tab link to it.
- **Autostart:** Run/RunOnce (with Task Manager enabled state), startup folders,
  scheduled tasks with boot/logon triggers, automatic services; systemd units,
  cron `@reboot`, XDG autostart, rc.local; launchd.
- **Events:** bluescreens (bug check 1001), disk/file system errors (disk 7, 11,
  51, 52, 153; Ntfs 55; stornvme/storahci 129); Linux kernel log from the
  journal (all boots, `_TRANSPORT=kernel`; `-k` would only read the current one) merged with `dmesg` (works with volatile journals/log2ram and without
  journald): I/O and file system errors, SD card/eMMC errors (`mmc`/`mmcblk`),
  USB SSD resets, OOM kills, Raspberry Pi undervoltage, graphics driver crashes (amdgpu reset/ring
  timeout/GPU fault, NVIDIA Xid, i915/xe GPU hang, nouveau faults; grouped per device and minute);
  Windows graphics driver crashes (Display 4101 "stopped responding and recovered", WER
  LiveKernelEvent 117/141 from the Application log – WER processes queued reports in a burst, often at
  the next start, so graphics events of the same kind within a minute are merged into one with
  "(+N similar)"); macOS kernel panics. The lines of
  one error burst (per disk and minute; libata ports `ataN` are mapped to their disk via
  sysfs) form one event; its message is the most telling line (the one with the sector).
- **Which disk an event means** (`internal/agent/diskident*.go`): logs only name `sdb` or
  `\Device\Harddisk1\DR4`, names another disk can have after a restart, hot swap or replugging.
  The agent notes at every check-in which disk (model, serial number, built-in or USB) is behind
  each name (`state.json`, 32 days) and assigns an event only if the name provably meant that disk at that time:
  same boot (Linux boot ID; Windows: record number and time of the Kernel-General 12 events) and, on Linux, no
  kernel line about a disk getting the name between the note and the event (compared by time since boot, not by
  wall clock – a Raspberry Pi has no clock of its own); on Windows the same device object (`DR` numbers are not
  reused within a boot, checked in CI with virtual disks). Otherwise the event says "cannot be
  identified for certain" and counts as an error of a built-in disk: better one alert too many
  than a missed disk failure. The server never derives a disk from a device name. RAID members carry
  model and serial number read together with the array state.
- **Raspberry Pi power:** throttling state from `vcgencmd get_throttled`
  (undervoltage, throttling, frequency capping, soft temperature limit – now
  and since boot), fallback to the `rpi_volt` hwmon alarm.
- **SD cards / eMMC:** listed in the disk view (no SMART); eMMC life time
  estimates and pre-EOL state are reported.

Explicitly not collected: browser data, user files, license keys, performance
time series, CPU temperatures.

## Alerts

Built-in rule catalog, each rule with enable flag, severity (warning/critical),
parameters, optional "system disk only" and optional recipient override:
device offline (default 7 days, per-device override), agent update failed (stays open while the update is offered again after the 6 h back-off – "… – retrying" – and closes once it worked), new device enrolled
(on by default; also when a known device is re-enrolled, i.e. its agent was installed again –
an event with host, OS, agent version, token name, IP and the users signed in at that moment –
sent by the agent with the enrollment, `EnrollRequest.SignedIn`; "no user signed in" for silent
installs, nothing from older agents – mailed to the area's recipients),
SMART failed / reallocated sectors and NVMe media errors (new within 7 days, or disk first reported with them – a stable old count does not alert forever) / pending / offline uncorrectable / interface CRC errors increasing (compared with the SMART history) / unexpected power losses increasing (NVMe unsafe shutdowns, ATA 174/192; on HDDs ATA 192 counts at most as much as the power cycle count grew, since Seagate drives also count normal head parking there) / disk error counters increasing (reported uncorrectable 187, command timeouts 188 – Seagate packs three 16-bit counters into its raw value, the agent reports the lowest word, the total –, spin retries 10) / temperature / SSD wear (NVMe, SATA/SAS) /
SSD critical warning (NVMe flags; available spare of NVMe and SATA SSDs), low disk space, update failed (not for 0x80240016: Windows did not start because another installation ran or a restart was pending – shown as "Postponed"; failed downloads 0x80240034/0x80246007 only if the update is still missing when Windows searches again at least 48 h later – by the last search, so a device that is off raises nothing), updates pending too long, update
check failing, reboot pending too long, firmware update failed (fwupd history: the latest attempt per device failed within 30 days; on by
default), important firmware update available (fwupd urgency high/critical; on by default), OS end of support (endoflife.date incl. Windows LTSC/IoT LTSC cycles, fetched daily and
cached in DATA_DIR/eol, no built-in table), Office/Visio/Project (perpetual releases) end of support
(detected from the software inventory; endoflife.date "office";
Microsoft 365 Apps excluded; the UI warns when endoflife.date could not
be reached for 3 days), Defender off, Defender signatures old, Secure Boot
2023 certificate update incomplete (Windows UEFI CA 2023 missing in db; present but
Windows still starts the 2011-signed boot manager – the certificates can come from
the firmware defaults; 2023 boot manager but KEK 2023 missing; without boot manager
information: servicing status not "Updated"), not activated, system drive not encrypted (off by
default), battery worn (off by default), bluescreen, disk errors, OOM,
undervoltage (Raspberry Pi; kernel events or undervoltage present right now),
no active antivirus / third-party antivirus outdated (Windows Security Center),
firewall disabled (per profile), malware not removed / malware detected (Defender
detections – read at every check-in, `AgentDiagnostics.Detections`, so they alert within about
15 minutes instead of waiting for the 12-hourly system report; "not removed" uses the newer of
check-in and system data), new local administrator, new autostart entry (non-OS, RunOnce
ignored), new Defender exclusion, new software installed (off by default; Windows
uninstall entries and macOS apps only – Linux packages and Homebrew pull in dependencies; a
program counts by its name without version numbers, across users and architectures, so updates,
a second user's copy and reinstalls do not alert; runtimes, redistributables and Windows updates
are ignored). "New" items are detected server-side against
everything ever seen on the device (`seen_items`; the first report is the
baseline, so entries that come and go with user logons do not alert) and stored
as events. Every rule can be disabled per device (Alerts tab), e.g. for a
firewall that is off on purpose.

Notifications: one mail per device and evaluation with new/still open/resolved
alerts (HTML with a plain text alternative, inline styles, light and dark colours), reminders every N hours (default 24) for state alerts – for all open alerts, for critical ones only (default; warnings then only appear in the weekly summary) or none – optional resolve mails, per-device mute.
Weekly summary (default on, Monday 08:00 server time, configurable under Alert rules): open
alerts per device (critical first), then lists with one line per device (up to 10, then "+N more"): agents that are
not up to date (version, last seen; longest not seen first; the latest version once above them, edge versions with
their date instead of the build number, which phones take for a phone number), devices enrolled during the week and data collection problems (devices whose latest collector run reported an error or warnings,
first message; muted devices left out; webhook field `collection_problems`); the global recipients and global channels get all devices, each area's recipients (minus
global ones) and channels only that area's; channels only with their "weekly summary" switch on
(default on; webhook event `weekly_summary`). Nothing to report – no message. The scheduled time
is stored after sending (`settings.summary_sent`), so a restart sends no duplicate; a summary more
than a day late is skipped.
Event alerts (bluescreens, disk error events, graphics driver crashes, OOM kills, undervoltage, malware detections, new
administrators/autostart entries/Defender exclusions/software) get no reminders – the events are in the
past and the alert closes when they leave the rule's time window; events received after the last
notification are mailed as "New events" with only the new entries. Mails and Telegram are meant to answer
what, where, when and why without opening the web UI: they show the entries of
event alerts, failed and pending updates as a list (`alertlist.go`: name, details, path/command; mails up to 10
entries, then "+N more" with a link to the device's tab; the parts are stored with the event, `events.info`; equal driver crashes once with their count, disk errors once per
disk with their count and the latest line; bluescreens with
stop code, OOM kills with the process; pending updates without optional ones, security updates first; disk alerts name
model, drive letter or device and serial number, reboot alerts the reason),
the weekly summary only their number. Stored messages, web UI and webhooks keep the one-line text;
in the web UI event alerts link to the device's Events tab.
Resolved alerts say why they closed (event rules: nothing new in the time window; others "Was: …")
and how long they were open. SSD wear only grows and cannot
be fixed: no reminders either, but another mail ("Increased") every further 10 percentage points
above the threshold (`alerts.notified_value`); above 100 % the message says the drive is beyond
its rating and whether it reports errors. Growth-based disk rules (CRC errors, unexpected power
losses, error counters 187/188/10, reallocated sectors, NVMe media errors) work the same with a
step of 1: no reminders, a mail on every further increase while the alert is open.

Channels (Settings → Channels, table `channels`): webhooks and Telegram chats get the same
notifications as the mails, one message per device and evaluation, each channel with a minimum
severity (warning and critical, or critical only) and on/off. Global channels (superadmins) cover
all areas, area channels (managed by the area's users) only their area's devices. Webhooks POST
JSON (`event` alerts/test, `instance`, `device` with name, hostname, area, url, `alerts` with
state opened/reminder/new_events/increased/resolved, rule, title, severity, message, opened_at);
with a secret, `X-Inventory-Signature: sha256=<HMAC-SHA256 of the body>`. Telegram: Bot API
`sendMessage` with HTML text and a link to the device (needs outbound access to
api.telegram.org). Secrets and bot tokens are encrypted like the SMTP password. An alert counts as
notified once mail or any channel delivered it; failed deliveries are not queued but shown on the
channel (last error) and logged.

## Areas

- Every device and enrollment token belongs to exactly one area; a user can be
  a member of several areas. Existing data moved to the area "Default" on
  upgrade, existing users became superadmins.
- **Superadmins** may do everything: global settings (updates, collection,
  alert rules, SMTP, general), users, areas, moving devices between areas.
- **Area users** see only the devices, enrollment tokens, alerts and audit
  entries of their areas (devices of other areas answer 404, also via direct
  URLs). They may change everything per device (name, notes, ring, pin, update
  now, collect now, mute, rules, offline threshold, revoke, delete), create and
  revoke tokens of their areas and set the alert recipients of their areas.
  No read-only role (could be added later). Area users cannot create users.
- Membership: OIDC groups set on the area (synchronised at every login: a new
  group adds the area, a removed group removes it) and/or manual assignment
  in the UI (kept across logins). `OIDC_ADMIN_GROUP` grants superadmin rights
  (synchronised at login); without it, superadmin rights of SSO users are
  managed in the UI. SSO users are created at their first login only if a
  group grants them access. Users who are neither superadmin nor member of an
  area cannot sign in. Rights are read on every request.
- Enrollment: a device is only recognised again (re-enrollment) within the
  area of the token used. Enrolling the same hardware with a token of another
  area creates a new device there; the old one stays in its area, goes offline
  and raises the offline alert there. Superadmins see a hint on both devices
  and can move a device with its history.
- Notifications: the recipients of a device's area get its alerts in addition
  to the global (or rule specific) recipients, without duplicate mails.
- Areas are created, renamed and deleted by superadmins; a new area gets a first
  enrollment token named after it (further tokens can be created by its users). Only empty areas
  can be deleted (their tokens are deleted with them), the last area cannot.
  The last active superadmin cannot be disabled, deleted or demoted.
- Audit entries carry their area; entries without area (logins, users, global
  settings, unknown enrollment tokens) are visible to superadmins only.
- Install page: "your tokens" are those of the areas the user is a member of,
  also for superadmins (the initial admin and existing superadmins are members
  of the first area). Superadmins additionally see a plain list (name, area,
  created, uses, state – no token values or links) of the tokens of other areas.
- Support sessions: superadmins can *sign in as* an active area user (not as
  superadmins or disabled users) from the users page. The session then has
  exactly that user's rights; a banner shows it and leads back to the own
  account without a new login. Start, end and every action are audited as
  "admin (as bob)", globally and in the user's areas; the user is not notified,
  no login time is recorded for them and their password cannot be changed.
  Signing out or the session expiring ends it; it also ends when the superadmin
  loses the superadmin rights or is disabled.

## Policies (enforced settings)

- The only thing the server can change on clients. The list is fixed in the
  agent (`protocol.EnforceableSettings`): the server only sends the names of the
  settings to enforce (`AgentConfig.Enforce`), never registry paths,
  values or commands; agents ignore names they do not know. New settings come
  only with an agent update – never make the list configurable on the server.
- Settings: `fast_startup_off` (HiberbootEnabled = 0; takes effect at the next
  shutdown) and `full_context_menu` (Windows 11: empty `InprocServer32` default
  value of CLSID {86ca1aa0-34aa-4e8b-a509-50c905bae2a2} – the state follows this key –
  and {51668040-5e31-4023-bbe3-149163bd80f1} (reported by the community to be needed since
  the November 2026 update KB5132061, not confirmed on our clients: a 26H2 client with the
  December update works with the first key alone) in the classes hive of every
  signed-in user, `HKEY_USERS\<SID>_Classes`; users who are not signed in get it at
  the first check-in after they sign in; takes effect after the next sign-in or
  Explorer restart; not an official setting, a feature update may break it),
  `battery_percent` (Windows 11 24H2+, devices with a battery: per-user DWORD
  `IsBatteryPercentageEnabled` = 1 under `Explorer\Advanced`) and
  `start_mobile_device_off` (per-user DWORD `IsEnabled` = 0 under
  `Start\Companions\Microsoft.YourPhone_8wekyb3d8bbwe`), `show_file_extensions`
  (`HideFileExt` = 0), `show_hidden_files` (`Hidden` = 1; protected system files,
  `ShowSuperHidden`, stay hidden on purpose) and `explorer_this_pc` (`LaunchTo` = 1), all
  per-user DWORDs under `Explorer\Advanced`, and `start_web_search_off` (per-user policy
  `Software\Policies\Microsoft\Windows\Explorer\DisableSearchBoxSuggestions` = 1 – the
  documented group policy that also turns off the web results of the Start/taskbar
  search; side effect: no recent searches in Explorer's search box – plus, for the search
  rebuilt with the December 2026 update (KB5135566), the Settings toggle "Allow web search
  apps to show results", `Software\Microsoft\Windows\CurrentVersion\SearchSettings\
  IsGlobalWebSearchProviderToggleEnabled` = 0, absent = on, found by a before/after registry
  export; off when either switch is off, enforcing sets both. "On" means allowed: in the EU,
  web results come only from installed web search apps and may not appear at all). The per-user
  settings are set for every signed-in user and take effect after the next sign-in
  (Explorer settings possibly earlier, after an Explorer restart); apart from
  `start_web_search_off` the registry values are what the Settings/Explorer toggles
  write, not documented policies.
- Order: the lists show the settings by group (System, Explorer, Start and taskbar –
  `policySetting.Group`), then by name; `protocol.EnforceableSettings` follows the same
  order (`TestPolicyCatalogOrder`). New settings are sorted in, not appended.
- Policies (`policies` table, Settings → Policies): per setting a mode for the
  scope Global, each area and each device – *not managed* (state only shown),
  *monitor* (target value, deviations reported, nothing changed) or *enforce*
  (the agent keeps the target value). Areas and devices *inherit* by default;
  the effective mode is device > area > global. The page is a matrix (settings
  grouped by OS × Global and the visible areas) that counts per cell the devices
  the cell applies to and keep the target (devices with their own policy are only
  noted), with the deviating devices as links. Device overrides are set on the
  device's Policies tab, which shows state, effective mode and its source.
- Rights: superadmins everything; area users the columns of their areas and the
  overrides of their devices; Global is read-only for them. Changes are audited
  (`policy.changed`, `device.policy`). The former per-area checkboxes became
  enforce policies of the areas (migration 0013).
- Enforced: the agent checks at every check-in and sets the value back whenever
  it differs. It checks before the check-in, so a changed policy list (received
  with the check-in response) triggers an extra check-in after 30 s that applies
  and reports it. Moving away from *enforce* leaves the devices as they are (no
  restore); both policy pages say so, and the save message repeats it when a setting
  stops being enforced.
- The agent reports the state of all settings at every check-in (also when not
  managed; in the agent diagnostics) with the time it last changed one; per-user
  settings list each signed-in user with whether they have the target state. The UI
  names each setting by its subject with two fixed state words (target / Windows
  default, e.g. Fast startup Off / On, Right-click menu Full / Compact) and shows the
  state as badges (green as required, yellow deviating, grey not managed); the device's
  policy choice is one select that also shows what "inherit" resolves to.
  `inventory-agent settings` prints the state locally.
- Alerts: `policy_deviation` (on by default) for monitored or enforced settings
  that are not at the target value (enforce: the agent could not set it; an
  unknown state – old agent, nobody signed in, enforcement not picked up yet –
  keeps an open alert); `policy_reapplied` (event rule, on by default): the agent
  set an enforced setting again although it had been as required at the previous
  check-in (changed back by a user or tool, or a new user signed in); the first
  enforcement is no event. Both do nothing without monitor/enforce policies.

## What's new

The image build bundles a changelog: the titles of the squash-merged pull requests per
release (for edge builds: since the last release) that change more than documentation,
tests, CI or scripts. After an update every user sees the new entries once as a notice
("What's new", dismissed with "Got it"); new users start with everything seen, users who
never dismissed see the changes of the current release. `/changelog` lists all entries.

## Server security

- Local users with bcrypt passwords, forced change of the initial
  password, login rate limiting; OIDC (Authentik, Authelia, …) with group
  based superadmin rights and areas; local login can be disabled. Roles:
  superadmin and area user (see Areas).
- Sessions in the database, `HttpOnly`/`SameSite=Lax` cookies, CSRF tokens,
  strict Content Security Policy.
- Per-installation secrets generated on first start (`DATA_DIR/secrets`), SMTP
  password stored encrypted (AES-GCM).
- Agent API separated under `/api/agent/` so it can be excluded from forward auth.
- Audit log of administrative actions (per area for area users).
