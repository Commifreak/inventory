# Roadmap

| # | Milestone | State |
|---|---|---|
| 1 | Server core: database, local login, web UI, agent API, Docker image | done |
| 2 | Windows agent: installer, service, SMART, Windows Update, software, extras | done – collectors verified on a Windows CI runner; installer/service need a test on a real client |
| 3 | Alerts via SMTP with configurable rules | done |
| 4 | Agent self-updates: signing, rings, pause, pin, update now, rollback | done |
| 5 | Linux agent (x64, arm64, armv7) with install script | done |
| 6 | OIDC login (Authentik, Authelia) | done – needs testing against the IdPs |
| 7 | macOS agent | basic implementation, untested |
| 8 | Areas: users manage their own devices and tokens, superadmins everything; support sessions ("sign in as") | done – needs a field test with OIDC groups |

## Next steps

- Field test on Windows 10/11 clients (x64 and ARM64) and Linux distributions;
  fix collector edge cases.
- Authenticode signing of Windows installers (tag stored in the certificate
  table), see [SIGNING.md](SIGNING.md).
- Read the Windows event log via the native API instead of `wevtutil`.
- `.deb`/`.rpm` packages for manual installation.
- More notification channels (ntfy, Gotify; webhooks and Telegram exist).
- macOS: notarised builds, field test.
- Public key rotation helper.

## Recurring

- Check the methods of the enforced Windows settings after Windows feature updates and before
  releases (fast startup registry value; full context menu via an unofficial CLSID trick that
  Microsoft may break or replace by an official setting) – see CLAUDE.md "Recurring checks".

## Ideas (not planned)

- Microsoft Store (Appx) app inventory
- winget based "outdated software" report (stage 1, read-only): once a day
  `winget upgrade --source winget --accept-source-agreements --disable-interactivity`,
  parsed by the column positions of the `-----` line with the package ID as key (names are
  truncated, headers localized); per program installed and available version on the Software
  tab/page and in the CSV; optional alert rule (off by default, ignore list per package ID –
  self-updating apps like Edge, version mix-ups like Teams). Open: what winget sees as SYSTEM
  (machine-scope installs only?) – test with a one-time scheduled task as SYSTEM; LTSC has no
  winget. Stage 2 (install/update a fixed list via policies) needs an explicit decision against
  the read-only principle.
- Per-device alert rule overrides beyond the offline threshold
- Read-only role for areas; area users creating users for their area
- Remote support: not built into the agent (read-only principle, attack surface);
  possible later: show the RustDesk/MeshCentral ID of a client with a connect link
- RAID controller details via vendor tools (storcli etc.)
- Read-only system checks on demand or monthly: `chkdsk` without repair, DISM
  `/checkhealth`/`/scanhealth` (via dismapi), `sfc /verifyonly` (output is localized –
  CBS log parsing needed). Repairs stay manual (read-only principle).
- PCIe bus errors (NVMe has no CRC counter in its SMART log): Windows WHEA events,
  Linux PCIe AER messages, as event rule.
- macOS disk errors: the macOS agent reports only kernel panics as events. I/O errors from
  the unified log (`log show` filtered on disk/I/O errors – slow, run incrementally since the
  last collection) for the "Disk errors" rule. Wait for a real Mac to test with (the macOS
  agent itself is not field-tested yet).
- Boot performance alert ("boot takes longer than X s" or much slower than the device's median),
  once real values show what is normal; macOS boot times (no reliable source yet).

## Decided against

- Android agent: no silent installation or self-updates without the Play Store or
  device management, limited data without root (no SMART, logs or serial numbers).
- "Feature update available" hint on Windows clients.
- Smart App Control policy: turning it off could not be undone without reinstalling Windows.
- Reading RAM details from the SPD chips directly (needs a kernel driver and SMBus access);
  the agent shows what the BIOS puts into SMBIOS.
- Office license status, alert noise suppression for freshly installed PCs (transient
  Windows Update errors, outdated Defender signatures in the first hours), collecting all
  data right after every reboot: not wanted for now.
