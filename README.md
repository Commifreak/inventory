# Inventory

[![CI](https://github.com/Commifreak/inventory/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Commifreak/inventory/actions/workflows/ci.yml)
[![Vulnerability check](https://github.com/Commifreak/inventory/actions/workflows/vulncheck.yml/badge.svg?branch=main)](https://github.com/Commifreak/inventory/actions/workflows/vulncheck.yml)
[![Image](https://github.com/Commifreak/inventory/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/Commifreak/inventory/actions/workflows/release.yml)
[![Release](https://img.shields.io/github/v/release/Commifreak/inventory)](https://github.com/Commifreak/inventory/releases/latest)
[![Docker image](https://img.shields.io/badge/docker-ghcr.io%2Fcommifreak%2Finventory-2496ED?logo=docker&logoColor=white)](https://github.com/Commifreak/inventory/pkgs/container/inventory)
[![License: MIT](https://img.shields.io/github/license/Commifreak/inventory)](LICENSE)

Self-hosted inventory and health monitoring for a handful (or a few hundred) of
Windows, Linux and macOS clients and Home Assistant OS – disk health (SMART), update
status, software inventory and e-mail alerts, in one Docker container.

- **One-click agent install** – the server generates the installer with its own
  address and an enrollment token embedded. No configuration on the client.
- **Zero-touch** – agents get all settings from the server and update themselves
  (signed updates, rollout rings, pause, manual update, automatic rollback).
- **Monitoring, not remote control** – agents only report; the server cannot run commands
  on clients. Two exceptions, both opt-in: an internet speed test you start on the device page
  (against Cloudflare, limits fixed in the agent), and policies for a short, fixed list of Windows
  settings (fast startup off, full right-click menu, battery percentage, no phone panel in
  Start, file name extensions and hidden files shown, Explorer opens to This PC, no web
  results in the Start search), monitored or enforced globally, per area or per device – the server only names
  them, the agent knows what to change.
- **Home Assistant OS** – the agent also runs as a Home Assistant add-on.
- **Installable web app** – the UI works on phones and can be installed as an app.
- **Exports** – device list and software as CSV for Excel/LibreOffice, raw data as JSON/ZIP.
- **Areas** – several users manage their own devices and enrollment tokens on one
  server (assigned via SSO groups or manually); superadmins see everything.

| Area | What is collected |
|---|---|
| Disks | SMART for all disks (system disk highlighted): health, temperature, reallocated/pending/uncorrectable sectors, NVMe wear and spare, trends; previously seen disks (unplugged or replaced) |
| Updates | Windows Update (pending, history incl. failures with error codes, reboot pending, WSUS, services) · apt/dnf/zypper/pacman · macOS softwareupdate |
| Software | Installed software with change log (installed / updated / removed); search across all devices – which devices have a program, in which version |
| System | OS and build, end of support, hardware (memory modules, slots, storage controllers, graphics cards and drivers, displays with model, size, resolution, year and serial number), volumes (incl. USB sticks and memory cards), network (link speed, IPs, gateway, DNS, Wi-Fi; internet speed test on demand), time servers, boot duration and what slowed it down, power history (starts, sleeps, shutdowns and who triggered them), last logons and administrators |
| Firmware | Linux (fwupd): devices, available and failed firmware updates, platform security (HSI) |
| Software RAID | Linux md arrays: state, rebuilds, last scrub, mismatches, read errors and bad blocks |
| Security | Defender (incl. passive mode), Smart App Control, Secure Boot, the 2023 UEFI CA certificates and the boot manager they sign, TPM, activation, BitLocker / LUKS / FileVault, battery health – also as a security view of all devices in the device list |
| Autostart | Run keys, startup folders, scheduled tasks, services · systemd, cron @reboot, XDG · launchd |
| Events | Bluescreens / kernel panics, graphics driver crashes, disk and SD card errors, out-of-memory kills, Raspberry Pi undervoltage |
| Policies | State of the settings policies can monitor or enforce (see above), with the policy that applies |

Alerts (e-mail, webhooks, Telegram; plus a weekly summary of what is still open, incl. data collection problems) are rule based and configurable in the UI, per rule and per device:
SMART failures, thresholds and growing error counters, low disk space, failed or long
pending updates, pending reboots, end of support, Defender off, incomplete Secure Boot
certificate update, degraded RAID arrays, firmware updates, bluescreens and graphics driver
crashes, disk errors, devices offline, newly enrolled devices, new administrators,
autostart entries or Defender exclusions, newly installed software, settings that differ
from their policy and more.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
  <img src="docs/screenshots/dashboard.png" alt="Device list with status, system disk, updates, last report and agent version per device">
</picture>

<table>
  <tr>
    <td width="50%"><a href="docs/screenshots/device-overview.png"><img src="docs/screenshots/device-overview.png" alt="Device overview"></a><br><b>Device overview</b> – OS and end of support, hardware and graphics, time sync, boot duration and what slowed it down</td>
    <td width="50%"><a href="docs/screenshots/device-disks.png"><img src="docs/screenshots/device-disks.png" alt="Disks"></a><br><b>Disks</b> – software RAID, SMART values with trends, storage controllers and their ports</td>
  </tr>
  <tr>
    <td><a href="docs/screenshots/device-updates.png"><img src="docs/screenshots/device-updates.png" alt="Updates"></a><br><b>Updates</b> – pending updates, security updates, history with failures</td>
    <td><a href="docs/screenshots/device-firmware.png"><img src="docs/screenshots/device-firmware.png" alt="Firmware"></a><br><b>Firmware</b> – Linux package updates and firmware updates via fwupd</td>
  </tr>
  <tr>
    <td><a href="docs/screenshots/policies.png"><img src="docs/screenshots/policies.png" alt="Policies"></a><br><b>Policies</b> – monitor or enforce settings globally and per area, with how many devices comply</td>
    <td><a href="docs/screenshots/alerts.png"><img src="docs/screenshots/alerts.png" alt="Alerts"></a><br><b>Alerts</b> – open and resolved alerts of all devices</td>
  </tr>
  <tr>
    <td><a href="docs/screenshots/alert-rules.png"><img src="docs/screenshots/alert-rules.png" alt="Alert rules"></a><br><b>Alert rules</b> – thresholds, severity and recipients per rule</td>
    <td><a href="docs/screenshots/install.png"><img src="docs/screenshots/install.png" alt="Install agents"></a><br><b>Install agents</b> – installers and install commands per enrollment token, Home Assistant add-on</td>
  </tr>
  <tr>
    <td><a href="docs/screenshots/areas.png"><img src="docs/screenshots/areas.png" alt="Areas"></a><br><b>Areas</b> – users manage their own devices; SSO groups and alert recipients per area</td>
    <td><a href="docs/screenshots/software.png"><img src="docs/screenshots/software.png" alt="Software"></a><br><b>Software</b> – installed programs of all devices by name and version, with the devices</td>
  </tr>
  <tr>
    <td><a href="docs/screenshots/security.png"><img src="docs/screenshots/security.png" alt="Security view"></a><br><b>Security view</b> – Secure Boot, encryption, firewall, antivirus, TPM, end of support and security updates of all devices at a glance</td>
    <td><a href="docs/screenshots/channels.png"><img src="docs/screenshots/channels.png" alt="Channels"></a><br><b>Channels</b> – alerts to webhooks (e.g. Home Assistant) and Telegram chats, global or per area</td>
  </tr>
  <tr>
    <td><a href="docs/screenshots/phone.png"><img src="docs/screenshots/phone.png" alt="Phone" width="60%"></a><br><b>On the phone</b> – responsive, installable as an app</td>
    <td></td>
  </tr>
</table>

All screenshots show fictional demo data (regenerated with `scripts/screenshots.sh`).

## Quick start

```yaml
# docker-compose.yml – see docker-compose.example.yml for Traefik labels
services:
  inventory:
    image: ghcr.io/commifreak/inventory:latest
    restart: unless-stopped
    ports:
      - "8080:8080" # not needed behind a reverse proxy
    environment:
      # The address you open in the browser and the agents connect to:
      # http://SERVER-IP:8080 without a reverse proxy, your https:// domain with one.
      BASE_URL: http://192.0.2.10:8080
      TZ: Europe/Berlin
    volumes:
      - inventory-data:/data
volumes:
  inventory-data:
```

1. `docker compose up -d`, then read the initial `admin` password from the log:
   `docker compose logs inventory` (or set `INITIAL_ADMIN_PASSWORD`).
2. Open `BASE_URL`, sign in and change the password. Use exactly that address: with
   an `https://` `BASE_URL` the session cookie is only sent over HTTPS, so signing in
   via `http://…` does not work.
3. **Settings → E-mail**: configure SMTP; **Settings → Alert rules**: add recipients.
4. **Settings → Install agents**: download the Windows installer, copy the
   Linux/macOS command or add the Home Assistant add-on, and run it on a client.

The image `ghcr.io/commifreak/inventory` is pulled without credentials once its
GHCR package is public. For a private package (e.g. in a fork), run
`docker login ghcr.io` with a personal access token (`read:packages`), or give
Portainer the registry credentials.

## Documentation

- [Configuration](docs/CONFIGURATION.md) – environment variables, reverse proxy, single sign-on
- [Agent](docs/AGENT.md) – installation, data collected, files, CLI, troubleshooting
- [Signing](docs/SIGNING.md) – update signing key, SmartScreen, code signing options
- [Specification](docs/SPEC.md) and [Roadmap](docs/ROADMAP.md)
- [Development](docs/DEVELOPMENT.md)

## Security

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). Windows agents embed `smartctl.exe` from
[smartmontools](https://www.smartmontools.org/) (GPL-2.0), see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
