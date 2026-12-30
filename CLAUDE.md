# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Working rules

- Talk to the maintainer in **German**; everything in the repository (code, comments,
  UI texts, mails, docs, commit messages) is **English**. Only exception: the Windows
  installer dialogs (`internal/agent/dialogs.go`) also have German texts.
- Clarify open questions before starting larger changes; small, obvious fixes can be done directly.
- Before writing code, give the maintainer a short summary of the planned change (what,
  where, how users notice it) and wait for the go-ahead. Small, obvious fixes (typos,
  wording, an evident one-line bug) are exempt.
- Every change goes through a pull request – in both repositories – which Claude merges right
  away with **squash merge** (no review wait). The PR title becomes the commit subject on
  `main` and the changelog line: short, user-facing English ("Show pending add-on updates for
  Home Assistant devices"). One topic per PR. Work on the session branch, merge, then reset
  the branch to the new `main` for the next PR. Both repositories are public: never commit
  personal data (domains, names, IPs, serial numbers of clients).
- The product is **read-only monitoring**: agents report data, the server never executes
  anything on clients. Do not add remote actions without an explicit decision. Two exceptions:
  the fixed list of settings policies can enforce (`internal/agent/settings_windows.go`, catalog
  in `internal/server/policy.go`, SPEC "Policies (enforced settings)") – the server sends only
  setting names, never paths, values or commands; new settings only via agent code. And the
  internet speed test requested on the device page (`internal/agent/speedtest.go`, SPEC "Speed test"):
  the server only says "measure", the address (Cloudflare), time and data limits are fixed in the agent.
- Decisions are documented in `docs/SPEC.md`, status and ideas in `docs/ROADMAP.md` – keep both current.
- Keep `README.md` (feature list, collected data, alerts, quick start) and the user docs
  (`docs/AGENT.md`, `docs/CONFIGURATION.md`) current – in the same PR that changes what users
  see or do. The README screenshots (`docs/screenshots/`, fictional demo data only) belong to
  that too: refresh the affected ones when a shown page changes noticeably or a new feature
  deserves one – `./scripts/screenshots.sh` (demo data in `internal/server/screenshots_test.go`,
  shot list in `scripts/screenshots.js`; Playwright is preinstalled in Claude sessions). Commit only
  the PNGs that visibly changed.
- For visible changes the maintainer likes a before/after picture with fictional data together with
  the summary, before the go-ahead.
- Do not present unverified claims as facts: name the source or say it is an assumption. What only
  a real client can show goes to "Verification status" below.

## Pull requests from Claude sessions

GitHub is reached with `gh api` (REST); `gh pr` and other GraphQL commands do not work there.

1. Create: `gh api repos/Commifreak/inventory/pulls -f title=… -f head=<session branch> -f base=main -F body=@<file>`.
2. Wait in the background until all 6 checks of the commit are finished and green (about 10 minutes):
   `test`, `windows`, `ha-addon-image`, `govulncheck (linux|windows|darwin)` –
   `gh api repos/Commifreak/inventory/commits/<sha>/check-runs`. Dependabot jobs are not among them.
3. After agent changes read the log of the `windows` job (`gh api repos/Commifreak/inventory/actions/jobs/<id>/logs`):
   errors and warnings per collector, disk identification, `settings:` line.
4. Merge in a separate step: `gh api -X PUT repos/Commifreak/inventory/pulls/<n>/merge -f merge_method=squash
   -f commit_title="<title> (#<n>)" -f sha=<sha>`, then reset the branch to `origin/main`.

## Commands

```bash
go test ./...                                  # unit + end-to-end tests (server e2e, agent lifecycle)
go vet ./...
for p in windows/amd64 windows/arm64 linux/arm64 darwin/arm64; do \
  GOOS=${p%/*} GOARCH=${p#*/} go vet ./internal/agent/ ./cmd/inventory-agent/; done
gofmt -l .                                     # CI fails on unformatted code
go run ./cmd/inventory-agent collect [name]    # run collectors of this machine, prints JSON
go run ./cmd/inventory-agent proxy [URL]       # proxy the agent would use and its source
SMARTCTL_SKIP=1 ./scripts/build-agents.sh      # build all 7 agent platforms (unsigned)
REAL_REPORTS=<dir> go test ./internal/server/ -run TestRealReports -v   # raw exports, see below
DATA_DIR=./data AGENTS_DIR=./dist/agents INITIAL_ADMIN_PASSWORD=dev-password-123 \
  LISTEN_ADDR=127.0.0.1:8080 go run ./cmd/inventory-server
```

`.github/workflows/vulncheck.yml` runs `govulncheck` for linux/windows/darwin on every change
and weekly; its Go version must match `GO_VERSION` in the Dockerfiles. A finding fails the run:
update the module (or Go) in a PR, then ask the maintainer for a patch release.
Dependabot (`.github/dependabot.yml`) opens one grouped PR per week for Go modules and one for
GitHub Actions. Merge them like any PR once CI is green, but give Go module updates a
user-facing squash title ("Update Go dependencies") – it becomes the changelog line.

Windows code cannot run here (Linux container): compile/vet it with `GOOS=windows`; the CI
job on `windows-latest` (a Hyper-V VM) runs the real collectors (`inventory-agent collect`,
prints memory modules, slots and storage controllers) and checks the WinHTTP proxy path.
Read its log after pushing Windows changes.

UI changes: render pages in a throwaway test (`newTestServer` + `sampleReport`, inline
`app.css`) and screenshot them with Playwright before pushing. Mails the same way (write the HTML of
`renderMailHTML`/`summaryMail` to a file): at phone width (393 and 340 px), light and dark, and with
long device names and versions – they break layouts that look fine with short ones.

The slowest tests are those of `internal/server`: run `-run '^Test[A-F]'` and `-run '^Test[G-Z]'` in
parallel, next to the other packages and `go vet`.

## Layout

| Path | |
|---|---|
| `cmd/inventory-server`, `cmd/inventory-agent`, `cmd/inventory-release` | entry points (server, agent CLI/installer, manifest + signing tool) |
| `internal/protocol` | wire format shared by agent and server (`data.go` = collector payloads) |
| `internal/server` | HTTP handlers, ingest, alert rules (`alerts.go` catalog), update targeting (`agents.go`), end-of-support data (`eol.go`), OIDC, areas/access (`access.go`, `handlers_areas.go`), web UI (`web/templates`, `web/static`) |
| `internal/server/store` | SQLite access; schema changes only via new files in `migrations/` (next: `0020_*.sql`) |
| `internal/agent` | agent loop, self-update, collectors per OS (`*_windows.go`, `*_linux.go`, `*_darwin.go`), installers; shared parsers: `smbios.go` (memory/slots), `sysprofiler.go` (macOS), `proxy.go` (system proxy), `diag.go` (agent diagnostics), `edid.go` (displays), `power.go` (power history), `diskident*.go` (which disk a log event means) |
| `internal/release` | Ed25519 signing; trusted public key in `keys/official.pub` |
| `ha-addon/Dockerfile` | image of the Home Assistant add-on (definition in the separate repo `Commifreak/inventory-ha-addon`); add-on mode of the agent: `internal/agent/addon_linux.go` |
| `internal/tag` | install tag (server URL + enrollment token) appended to Windows installers |

## Conventions and pitfalls

- New collector fields: add to `internal/protocol/data.go` (use `omitzero` for `time.Time`),
  fill them in every OS collector where possible, render in `device.html`, extend
  `internal/server/server_test.go` sample data. Old agents send the field absent – the UI
  must handle nil/zero values.
- New alert rules: add to `RuleCatalog` in `internal/server/alerts.go` and evaluate in
  `evaluateDevice`; rules that could not be evaluated must not resolve open alerts.
  Lifetime SMART counters (CRC errors, power losses, …) alert on growth: use `evalCounter`
  (compares with `smart_history`; new counters need a history column).
- Windows COM (go-ole): `forEach` releases each collection item itself – callbacks must not
  call `Release()` (double release crashes the process). Run COM in a goroutine with
  `runtime.LockOSThread()` and recover panics.
- Windows data must be language independent (German systems!): use IDs/SIDs/GUIDs
  (e.g. update classification IDs, `S-1-5-32-544`), not display names.
- The Windows agent is built with `-H windowsgui`; `attachParentConsole` makes CLI output visible.
- The server distributes only agent versions bundled in its image (`AGENTS_DIR`, copied to
  `DATA_DIR/agents`); agents update only after the image is re-pulled.
- Agents refuse unsigned updates. CI signs with the GitHub secret `RELEASE_SIGNING_KEY`
  passed via `secret-envs` (the `secrets` input of build-push-action breaks multi-line PEM);
  the build arg `REQUIRE_SIGNATURE=1` makes the image build fail if the key does not arrive.
- After an agent version change all collectors run once immediately (`resetOnVersionChange`).
- Linux software RAID: `raid_linux.go` (`mdArrays` reads sysfs, `sys` relocatable for tests;
  last scrub from the journal: kernel messages and the `mdcheck` script) fills `SmartData.Arrays`; rules `raid_degraded`,
  `raid_scrub`, `raid_mismatch`, `raid_read_errors`, `raid_bad_blocks` in `evalRAID`; `raidIssue` also feeds the dashboard disk status.
- Windows SMART: disks smartctl cannot read (no model/serial/health, e.g. NVMe behind Intel
  RST/VMD) are filled from the storage API (`fillFromStorageAPI` in `storage_api.go`, testable
  on Linux) with a note in the disk's messages.
- Never identify a disk by a changeable name (`sdb`, `Disk 1`, `\Device\Harddisk1`, a drive letter) across time:
  after a restart, hot swap or replugging it can be another disk, and a wrong serial number makes someone pull
  the wrong one. Match by serial number, or join by name only within one reading (one collector run). Log
  events are assigned by the agent (`diskident*.go`, SPEC "Which disk an event means"); the server never looks a
  name up in other data. If it is not certain, say so and still alert – never guess, never drop the alert.
  The same goes for other reused names and numbers (interfaces, displays, GPUs, process IDs).
- Hardware quirks are handled by data, not names: Windows storage controller types come from
  the PCI class code (`CC_0106…`), vendors from the PCI vendor ID; M.2 slots are also
  recognised by designation (HP reports them as PCIe slot types).
- End-of-support data comes only from endoflife.date (cached in `DATA_DIR/eol`, no built-in
  table); the UI warns when fetching fails for 3 days. OS and Office rules use it.
- The agent uses the system proxy (env → Windows WinHTTP → user WinINet incl. PAC/WPAD;
  Linux `/etc/environment`; macOS `scutil`). Warnings/errors of the agent are kept in
  `diag.json` and sent with every check-in (shown on the Agent tab).
- Change alerts (new admin/autostart/Defender exclusion) compare against everything ever seen
  per device (`seen_items`, first report = baseline) and are stored as events; evaluate them
  in the event-rule loop. Event-rule alerts get no reminders: their findings carry an `eventSpec`, and
  events received after the last notification are mailed as "New events". Values that only grow
  and cannot be fixed (SSD wear; lifetime counters via `evalCounter`, `counterLevel`) carry a
  `levelSpec`: no reminders, a mail per step. Rules can be disabled per device (`devices.disabled_rules`).
- Events the server creates carry their parts in `events.info` (`store.EventInfo`: name, details, user,
  command) next to the one-line message; mails/Telegram build their lists from it (`alertlist.go`).
  New event kinds set it – do not parse messages.
- Level of detail in mails (alerts, Telegram, other notifications): the reader must know **what, where,
  when and why** without opening the web UI. A bare count is not enough: attach an `alertList` with one
  entry per item (name, details, raw message/command). Name the exact object – disks with
  `diskLabel` (model, drive letter/device, serial: identical models are common), volumes with their label,
  updates/programs/processes by name, errors with their code – and the time of the latest event. Merge
  repeats ("3 errors · latest …"), put the important ones first (security updates), leave out what
  the rule does not count, use plain words instead of field names (`real-time protection=false`).
  Limits: 10 entries, then "+N more" with a link. Only the weekly summary stays short (`shortMessage`;
  alerts first, then `mailList`s with one line per device). No long digit strings such as edge build
  numbers in mails: iOS turns them into phone links (`versionBuilt`).
  New rules: check the rendered mail, not just the message.
- Rejected enrollments/installer downloads (unknown/revoked token) are logged to the server
  log and audit log with only a token prefix.
- Tests must not depend on the host (e.g. `pci.ids`, `/etc/environment`) and must not write
  outside temp dirs: Linux paths are relocatable via `testRoot`/`sys` parameters, the
  diagnostics log via `diagLog.path`.
- Raw exports from the maintainer: unpack the ZIP outside the repository and run `TestRealReports`
  over it (alerts of every device, all pages rendered). Exports are private: never commit them, not
  even anonymised. Agent parser bugs get a test with the relevant lines of the tool's raw output.
- UI: strict CSP – no inline scripts or `style=` attributes; JS lives in `web/static/app.js`.
  Explain jargon with `{{template "tip" "text"}}` (an "i" marker; app.js shows the text on hover,
  focus or tap in a fixed box, so tables do not clip it) – `title=` alone does not work on phones.
- Areas: every device/token belongs to an area. New UI handlers must check access:
  devices via `loadDevice` (404 for other areas), lists via `visibleDevices`/`accessFrom(ctx).sees`,
  global settings via `requireSuper`. Audit device/token actions with `auditArea`.
  `TestAreaIsolation` must cover new routes. Re-enrollment matches only within the
  token's area (`FindDeviceByIdentity(areaID, …)`).
- Support sessions (superadmin signed in as an area user): the session belongs to the user,
  `sessions.impersonator_id` holds the superadmin (`impersonatorFrom(ctx)`). Always audit with
  `actor(r)` ("admin (as bob)"), never with the plain user name.
- OIDC: `OIDC_ISSUER` is used as given (Authentik's issuer ends with `/`; the other spelling
  is tried on a mismatch). Groups/name/e-mail fall back to the userinfo endpoint
  (Authelia 4.39+ puts only minimal claims into the ID token).
- Home Assistant add-on mode (`inventory-agent addon`): the container hides host mounts,
  `/sys/firmware` and `/etc/machine-id`; use the Supervisor API with the default role
  (only `…/info` endpoints – `/addons` returns 403, installed add-ons come from
  `/supervisor/info`, host DNS/DHCP/Wi-Fi from `/network/info`). The system disk is the one
  with the `hassos-*` partitions (also via USB); SMART needs `privileged: [SYS_RAWIO]` in the
  add-on config and the add-on's protection mode turned off (`full_access` only applies to
  unprotected add-ons; otherwise smartctl gets "Operation not permitted"). Add-on agents
  report `managed: home-assistant` and never self-update.

## Recurring checks

- Enforced Windows settings (`internal/agent/settings_windows.go`): every now and then – at
  least when a new Windows feature update (25H2, 26H2, …) or Insider build changes Explorer or
  power settings, and before each release – check that the methods still work and are still
  the right ones. Fast startup: `HiberbootEnabled` under `Session Manager\Power`. Full context
  menu: the empty `InprocServer32` of CLSIDs `{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}` and
  `{51668040-5e31-4023-bbe3-149163bd80f1}` (community reports say it is needed since KB5132061,
  November 2026 – not confirmed: a 26H2 client with the December update works with the first key
  alone; the state follows the first key, enforcing sets both) in the
  user's classes – an unofficial trick Microsoft broke once already and may replace by an official setting
  (policy/registry value); switch to an official one as soon as it exists. Battery percentage
  (`IsBatteryPercentageEnabled`) and the Start mobile device panel (`Start\Companions\…YourPhone…`
  `IsEnabled`) are the undocumented per-user values behind the Settings toggles; the Explorer
  options (`HideFileExt`, `Hidden`, `LaunchTo` under `Explorer\Advanced`) are long-stable but
  also undocumented; web results in Start use the documented user policy
  `DisableSearchBoxSuggestions` plus the undocumented Settings toggle
  `SearchSettings\IsGlobalWebSearchProviderToggleEnabled` = 0 of the search rebuilt in
  December 2026 (check both still remove them). Search for reports
  of it no longer working, read the Windows CI log (`settings:` line, `TestEnforceSettings`) and
  ask the maintainer for a raw export / the device's "Policies" tab of a current client.
  Mention the result to the maintainer; fix in a PR if needed.
- Secure Boot (`windowsSecureBoot` in `internal/agent/collect_windows.go`, rule `secureboot_certs`):
  every now and then and before each release, check Microsoft's Secure Boot certificate
  guidance (KB5062710 and the articles it links) for news: new certificates in db/KEK,
  the DBX revocation of "Windows Production PCA 2011" (announced without a date, irreversible),
  SVN updates, new `UEFICA2023Status` values or registry/event IDs (TPM-WMI 1795–1808).
  Compare with what the agent reads and what the rule and the Security card show; ask the
  maintainer for a raw export of a current client. Mention the result; fix in a PR if needed.

## Releases

- Push to `main` → `ghcr.io/commifreak/inventory:edge`, agent version from `scripts/version.sh`:
  newest tag with patch+1 plus `-edge.<timestamp>` (e.g. `0.2.1-edge…` after `v0.2.0`), so edge
  sorts above the last release and below every following one. No version file to bump. Changes only
  to `docs/` and the Markdown files in the root build no image.
- Tag `vX.Y.Z` → `:X.Y.Z`, `:X.Y`, `:latest`, and `:edge` if `main` holds nothing newer (apart from
  documentation): edge users then run the release until the next change. Tags also build
  `ghcr.io/commifreak/inventory-ha-agent:X.Y.Z` and set the version in the add-on repo
  (secret `ADDON_REPO_TOKEN`); the CI builds the add-on image (without push) on every push.
  The Home Assistant add-on only follows these stable releases. Its `CHANGELOG.md` entry is
  generated by `scripts/addon-changelog.sh`: the titles of the squash-merged PRs since the
  previous tag that touch `internal/agent/`, `internal/protocol/`, `cmd/inventory-agent/` or
  `ha-addon/`. GitHub release notes: "Generate release notes" (lists the merged PRs).
- The image build generates `internal/server/changelog.json` (`inventory-release changelog`, the
  committed file is empty): PR titles per release that change more than docs/tests/CI/scripts.
  Every user sees them once as "What's new" (`users.changelog_seen_at`) and on `/changelog`.
- Claude sessions cannot push tags (git proxy rejects them with 403): the maintainer creates
  releases in the GitHub UI (tag `vX.Y.Z` on `main`; `git tag` lists them, no note needed here). If the add-on job fails with
  "Bad credentials", the `ADDON_REPO_TOKEN` secret expired: the maintainer renews it, then re-run
  the failed job.

## Verification status

Verified: tests/CI, several real Windows 11 clients (two notebooks of different vendors and an
AMD desktop; data reviewed via raw exports, incl. memory modules, M.2 slots, NVMe controller,
agent self-update), OIDC login with Authelia, Home Assistant add-on on a
Raspberry Pi 4 (HAOS 18.5, SD card) and Pi 5 (USB SSD as system disk, SMART via USB with the
add-on's protection mode off), Linux install via systemd (Ubuntu 26.04 desktop: no utmp/wtmp –
users come from loginctl and the systemd-logind journal), SMTP delivery of alert mails, displays
(EDID) on a Windows notebook with its panel and two external monitors (size, resolution, highest
refresh rate incl. a 144 Hz monitor matched Windows' display settings), the settings policies
(Explorer options, phone panel, full context menu, battery percentage) on real Windows 11 clients,
power history on a real Windows desktop (restarts by user/Windows Update/setup, a sleep phase) and
a notebook with modern standby (sleep phases, shutdowns by power button), Smart App Control state
("off"), a Defender detection (EICAR test file, quarantined) reported at the next check-in about
14 minutes after the detection, incl. the "Malware detected" mail, the last RAID check from the
`mdcheck` script's journal lines (Ubuntu 26.04), a built-in card reader recognised as external on a real
Windows notebook, Wi-Fi link speed on the same one. In CI: Windows does not reuse device object
numbers (`DR4`) within a boot (virtual disks).
Not yet verified on real systems: OIDC with
Authentik, macOS, Raspberry Pi undervoltage/SD card error detection with real faults,
proxy via Windows user settings/PAC/WPAD, SATA controllers on Windows, displays on Linux/macOS clients,
power history with fast startup, Smart App Control "on"/"evaluation",
enforcing the web search toggle of the new Windows search, the "Malware not removed" alert
with a detection Defender could not remove, the internet speed test on real clients and its mail for
late results, areas with real OIDC groups (Authelia/Authentik), the disk named for a real disk error
(Windows and Linux, incl. after a restart) and in RAID alerts, link speed on Linux/macOS, updating first
after an installation with an old installer, the false display collection problem with a monitor that is
switched off (fixed in 1.4.5), the layout of the mails incl. the weekly summary in the iPhone's Mail app.
When the maintainer sends a raw export, check it for these points and move what is confirmed.
