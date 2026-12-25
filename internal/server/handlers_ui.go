package server

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

func (w *webUI) routes(mux *http.ServeMux) {
	s := w.s
	static, _ := fs.Sub(webFS, "web/static")
	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(static)))
	mux.Handle("GET /static/", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(rw, r)
	}))

	mux.HandleFunc("GET /manifest.webmanifest", w.handleManifest)
	mux.HandleFunc("GET /login", w.handleLoginPage)
	mux.HandleFunc("POST /login", w.handleLogin)
	mux.HandleFunc("POST /logout", s.requireUser(w.handleLogout))
	if s.oidc != nil {
		mux.HandleFunc("GET /auth/oidc/login", s.oidc.handleLogin)
		mux.HandleFunc("GET /auth/oidc/callback", s.oidc.handleCallback)
	}
	mux.HandleFunc("POST /impersonate/stop", s.requireUser(w.handleImpersonateStop))
	mux.HandleFunc("GET /changelog", s.requireUser(w.handleChangelogPage))
	mux.HandleFunc("POST /changelog/seen", s.requireUser(w.handleChangelogSeen))
	mux.HandleFunc("GET /account/password", s.requireUser(w.handlePasswordPage))
	mux.HandleFunc("POST /account/password", s.requireUser(w.handlePasswordChange))

	mux.HandleFunc("GET /{$}", s.requireUser(w.handleDashboard))
	mux.HandleFunc("GET /devices/{id}", s.requireUser(w.handleDevice))
	mux.HandleFunc("GET /devices/{id}/raw.json", s.requireUser(w.handleDeviceRaw))
	mux.HandleFunc("GET /devices/raw.zip", s.requireUser(w.handleDevicesRaw))
	mux.HandleFunc("GET /devices/devices.csv", s.requireUser(w.handleDevicesCSV))
	mux.HandleFunc("POST /devices/{id}/settings", s.requireUser(w.handleDeviceSettings))
	mux.HandleFunc("POST /devices/{id}/rules", s.requireUser(w.handleDeviceRules))
	mux.HandleFunc("POST /devices/{id}/policies", s.requireUser(w.handleDevicePolicies))
	mux.HandleFunc("POST /devices/{id}/update-now", s.requireUser(w.handleDeviceUpdateNow))
	mux.HandleFunc("POST /devices/{id}/collect", s.requireUser(w.handleDeviceCollect))
	mux.HandleFunc("POST /devices/{id}/speedtest", s.requireUser(w.handleDeviceSpeedTest))
	mux.HandleFunc("POST /devices/{id}/revoke", s.requireUser(w.handleDeviceRevoke))
	mux.HandleFunc("POST /devices/{id}/delete", s.requireUser(w.handleDeviceDelete))
	mux.HandleFunc("POST /devices/{id}/area", s.requireSuper(w.handleDeviceArea))
	mux.HandleFunc("POST /devices/bulk", s.requireUser(w.handleDevicesBulk))
	mux.HandleFunc("GET /alerts", s.requireUser(w.handleAlerts))
	mux.HandleFunc("GET /software", s.requireUser(w.handleSoftwarePage))
	mux.HandleFunc("GET /software.csv", s.requireUser(w.handleSoftwareCSV))

	mux.HandleFunc("GET /settings", s.requireUser(func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/settings/install", http.StatusSeeOther)
	}))
	mux.HandleFunc("GET /settings/install", s.requireUser(w.handleInstallPage))
	mux.HandleFunc("POST /settings/tokens", s.requireUser(w.handleTokenCreate))
	mux.HandleFunc("POST /settings/tokens/{id}/revoke", s.requireUser(w.handleTokenRevoke))
	mux.HandleFunc("GET /downloads/windows/{token}/{arch}", s.requireUser(w.handleWindowsDownload))
	mux.HandleFunc("GET /settings/policies", s.requireUser(w.handlePoliciesPage))
	mux.HandleFunc("POST /settings/policies", s.requireUser(w.handlePoliciesSave))
	mux.HandleFunc("GET /settings/areas", s.requireUser(w.handleAreasPage))
	mux.HandleFunc("POST /settings/areas", s.requireSuper(w.handleAreaCreate))
	mux.HandleFunc("POST /settings/areas/{id}", s.requireUser(w.handleAreaSave))
	mux.HandleFunc("POST /settings/areas/{id}/delete", s.requireSuper(w.handleAreaDelete))
	mux.HandleFunc("GET /settings/audit", s.requireUser(w.handleAuditPage))
	// Global settings: superadmins only.
	mux.HandleFunc("GET /settings/updates", s.requireSuper(w.handleUpdatesPage))
	mux.HandleFunc("POST /settings/updates", s.requireSuper(w.handleUpdatesSave))
	mux.HandleFunc("POST /settings/updates/promote", s.requireSuper(w.handleUpdatesPromote))
	mux.HandleFunc("GET /settings/collection", s.requireSuper(w.handleCollectionPage))
	mux.HandleFunc("POST /settings/collection", s.requireSuper(w.handleCollectionSave))
	mux.HandleFunc("GET /settings/alerts", s.requireSuper(w.handleAlertSettingsPage))
	mux.HandleFunc("POST /settings/alerts", s.requireSuper(w.handleAlertSettingsSave))
	mux.HandleFunc("GET /settings/smtp", s.requireSuper(w.handleSMTPPage))
	mux.HandleFunc("GET /settings/channels", s.requireUser(w.handleChannelsPage))
	mux.HandleFunc("POST /settings/channels", s.requireUser(w.handleChannelCreate))
	mux.HandleFunc("POST /settings/channels/{id}/{action}", s.requireUser(w.handleChannelAction))
	mux.HandleFunc("POST /settings/smtp", s.requireSuper(w.handleSMTPSave))
	mux.HandleFunc("POST /settings/smtp/test", s.requireSuper(w.handleSMTPTest))
	mux.HandleFunc("GET /settings/users", s.requireSuper(w.handleUsersPage))
	mux.HandleFunc("POST /settings/users", s.requireSuper(w.handleUserCreate))
	mux.HandleFunc("POST /settings/users/{id}/{action}", s.requireSuper(w.handleUserAction))
	mux.HandleFunc("GET /settings/general", s.requireSuper(w.handleGeneralPage))
	mux.HandleFunc("POST /settings/general", s.requireSuper(w.handleGeneralSave))
}

// actor names the acting user for the audit log; in a support session
// "admin (as bob)".
func actor(r *http.Request) string {
	u := userFrom(r.Context())
	if u == nil {
		return ""
	}
	if imp := impersonatorFrom(r.Context()); imp != nil {
		return imp.Username + " (as " + u.Username + ")"
	}
	return u.Username
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

func (w *webUI) renderLogin(rw http.ResponseWriter, r *http.Request, errMsg string) {
	w.render(rw, r, "login", page{Title: "Sign in", Error: errMsg, Data: map[string]string{"Next": safeNext(r.URL.Query().Get("next"))}})
}

func (w *webUI) handleLoginPage(rw http.ResponseWriter, r *http.Request) {
	if u, _ := w.s.loadSession(r); u != nil {
		http.Redirect(rw, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	if r.URL.Query().Get("check") != "" {
		// Redirected here after a successful sign-in, but the session cookie
		// did not come back: the browser dropped it.
		w.s.log.Warn("session cookie not returned after sign-in", "ip", w.s.clientIP(r), "base_url", w.s.cfg.BaseURL, "request_url", w.s.requestURL(r))
		w.renderLogin(rw, r, w.s.cookieHint(r))
		return
	}
	w.renderLogin(rw, r, "")
}

// cookieHint explains a session cookie the browser did not keep. Usually
// BASE_URL starts with https:// while the page is opened via http://: the
// cookie is then marked Secure and only sent over HTTPS.
func (s *Server) cookieHint(r *http.Request) string {
	msg := "Sign-in succeeded, but the browser did not keep the session cookie."
	req := s.requestURL(r)
	base := s.cfg.BaseURL
	switch {
	case strings.HasPrefix(base, "https://") && strings.HasPrefix(req, "http://"):
		return msg + fmt.Sprintf(" This page was opened via %s, but BASE_URL is %s – the cookie is then only sent over HTTPS. Open %s, or set BASE_URL to the address you use in the browser (for a test without HTTPS: INSECURE_COOKIES=true).", req, base, base)
	case base != "" && !strings.EqualFold(base, req):
		return msg + fmt.Sprintf(" BASE_URL is %s, but this page was opened via %s – set BASE_URL to the address you use in the browser, and allow cookies for it.", base, req)
	}
	return msg + " Allow cookies for this site and try again."
}

func (w *webUI) handleLogin(rw http.ResponseWriter, r *http.Request) {
	s := w.s
	if !s.cfg.LocalLogin {
		http.Error(rw, "local login is disabled", http.StatusForbidden)
		return
	}
	ip := s.clientIP(r)
	username := strings.TrimSpace(r.PostFormValue("username"))
	if !s.limiter.allow("login:"+ip, 10, 2) || !s.limiter.allow("loginuser:"+strings.ToLower(username), 10, 2) {
		w.renderLogin(rw, r, "Too many login attempts. Please wait a few minutes.")
		return
	}
	u, err := s.store.UserByName(r.Context(), username)
	pw := r.PostFormValue("password")
	if err != nil {
		_ = checkPassword(string(dummyHash), pw)
		s.log.Warn("login failed", "user", username, "ip", ip)
		w.renderLogin(rw, r, "Invalid user name or password.")
		return
	}
	if u.Disabled || !checkPassword(u.PasswordHash, pw) {
		s.log.Warn("login failed", "user", username, "ip", ip)
		w.renderLogin(rw, r, "Invalid user name or password.")
		return
	}
	if acc, err := s.loadAccess(r.Context(), u); err != nil || (!acc.Super && len(acc.Areas) == 0) {
		s.log.Warn("login refused: no area", "user", username, "ip", ip)
		w.renderLogin(rw, r, errNoArea)
		return
	}
	if err := s.newSession(rw, r, u); err != nil {
		w.renderLogin(rw, r, "Could not create session.")
		return
	}
	s.store.Audit(r.Context(), u.Username, "login", ip)
	next := safeNext(r.PostFormValue("next"))
	if u.MustChangePassword {
		next = "/account/password"
	}
	// Via the login page: if the browser dropped the cookie, it explains why
	// instead of silently showing the login form again.
	http.Redirect(rw, r, "/login?check=1&next="+url.QueryEscape(next), http.StatusSeeOther)
}

func (w *webUI) handleLogout(rw http.ResponseWriter, r *http.Request) {
	w.s.clearSession(rw, r)
	http.Redirect(rw, r, "/login", http.StatusSeeOther)
}

func (w *webUI) handlePasswordPage(rw http.ResponseWriter, r *http.Request) {
	w.render(rw, r, "password", page{Title: "Change password", Nav: "account"})
}

func (w *webUI) handlePasswordChange(rw http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	if impersonatorFrom(r.Context()) != nil {
		redirectError(rw, r, "/", "The password cannot be changed in a support session.")
		return
	}
	if u.PasswordHash == "" {
		redirectError(rw, r, "/account/password", "This account signs in via single sign-on and has no local password.")
		return
	}
	if !checkPassword(u.PasswordHash, r.PostFormValue("current")) {
		redirectError(rw, r, "/account/password", "The current password is wrong.")
		return
	}
	pw := r.PostFormValue("new")
	if pw != r.PostFormValue("confirm") {
		redirectError(rw, r, "/account/password", "The new passwords do not match.")
		return
	}
	if err := validatePassword(pw); err != nil {
		redirectError(rw, r, "/account/password", err.Error())
		return
	}
	if pw == r.PostFormValue("current") {
		redirectError(rw, r, "/account/password", "Please choose a new password.")
		return
	}
	hash, err := hashPassword(pw)
	if err != nil {
		redirectError(rw, r, "/account/password", "internal error")
		return
	}
	_ = w.s.store.SetPassword(r.Context(), u.ID, hash, false)
	_ = w.s.store.DeleteUserSessions(r.Context(), u.ID, sessionFrom(r.Context()).IDHash)
	w.s.store.Audit(r.Context(), u.Username, "password.changed", "")
	redirectFlash(rw, r, "/", "Password changed.")
}

// ---------------------------------------------------------------------------
// dashboard
// ---------------------------------------------------------------------------

func (w *webUI) handleDashboard(rw http.ResponseWriter, r *http.Request) {
	s := w.s
	ctx := r.Context()
	acc := accessFrom(ctx)
	all, err := s.store.ListDevices(ctx)
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	var dupes map[string][]store.Device
	if acc.Super {
		dupes = duplicateIdentities(all)
	}
	devices := slices.DeleteFunc(all, func(d store.Device) bool { return !acc.sees(d.AreaID) })
	visible := map[string]bool{}
	for _, d := range devices {
		visible[d.ID] = true
	}
	view := r.URL.Query().Get("view")
	if view != "security" {
		view = "list"
	}
	collectors := []string{protocol.CollectSMART, protocol.CollectUpdates}
	if view == "security" {
		collectors = append(collectors, protocol.CollectSystem)
	}
	snaps, _ := s.store.AllSnapshots(ctx, collectors...)
	collProblems, _ := s.store.CollectionProblems(ctx)
	alerts, _ := s.store.OpenAlerts(ctx)
	alerts = slices.DeleteFunc(alerts, func(a store.Alert) bool { return !visible[a.DeviceID] })
	areaFilter, _ := strconv.ParseInt(r.URL.Query().Get("area"), 10, 64)
	lastReports, _ := s.store.LastReports(ctx)
	now := time.Now()
	checkin := s.collectionConfig(ctx).CheckinIntervalSec
	var rows []DeviceRow
	counts := map[string]int{}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	problems := r.URL.Query().Get("problems") == "1"
	for _, d := range devices {
		row := s.deviceRow(d, snaps[d.ID], alerts, now, checkin)
		row.LastReport = lastReports[d.ID]
		row.Problems = problemCount(collProblems[d.ID])
		if latest := s.agents.Latest(d.OS, d.Arch, true); d.Managed == "" && latest != "" && CompareVersions(latest, d.AgentVersion) > 0 {
			row.AgentLatest = latest
		}
		row.Duplicates = dupes[d.ID]
		if view == "security" {
			row.Sec = s.securityRow(d, snaps[d.ID], now)
		}
		if areaFilter != 0 && d.AreaID != areaFilter {
			continue
		}
		counts["total"]++
		counts[row.Online]++
		counts[row.Overall]++
		if q != "" && !strings.Contains(strings.ToLower(d.Name()+" "+d.Hostname+" "+d.OSName+" "+d.LastIP), q) {
			continue
		}
		if problems && row.Overall == stOK && row.Online == "online" {
			continue
		}
		rows = append(rows, row)
	}
	sortBy := r.URL.Query().Get("sort")
	if sortBy == "" {
		sortBy = "status"
	}
	sortRows(rows, sortBy)
	filter := url.Values{}
	for _, k := range []string{"q", "area", "problems", "sort"} {
		if v := r.URL.Query().Get(k); v != "" {
			filter.Set(k, v)
		}
	}
	w.render(rw, r, "dashboard", page{Title: "Devices", Nav: "devices", Wide: true, Data: map[string]any{
		"Rows": rows, "Counts": counts, "Q": r.URL.Query().Get("q"), "Problems": problems, "Sort": sortBy, "Area": areaFilter,
		"View": view, "Filter": filter.Encode(),
		"OpenAlerts": len(alerts), "Versions": s.agents.Versions(),
	}})
}

// ---------------------------------------------------------------------------
// device detail
// ---------------------------------------------------------------------------

func (w *webUI) loadDevice(rw http.ResponseWriter, r *http.Request) *store.Device {
	d, err := w.s.store.DeviceByID(r.Context(), r.PathValue("id"))
	// Devices of other areas do not exist for the user (no 403: no hint).
	if err != nil || !accessFrom(r.Context()).sees(d.AreaID) {
		http.NotFound(rw, r)
		return nil
	}
	return d
}

func (w *webUI) handleDevice(rw http.ResponseWriter, r *http.Request) {
	s := w.s
	ctx := r.Context()
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	tab := r.URL.Query().Get("tab")
	switch tab {
	case "":
		tab = "overview"
	case "settings": // renamed
		tab = "policies"
	}
	snaps, _ := s.store.Snapshots(ctx, d.ID)
	alerts, _ := s.store.DeviceAlerts(ctx, d.ID, 100)
	now := time.Now()
	row := s.deviceRow(*d, snaps, alerts, now, s.collectionConfig(ctx).CheckinIntervalSec)
	cfg := s.collectionConfig(ctx)
	data := map[string]any{"D": d, "Row": row, "Tab": tab, "Snaps": snaps, "Problems": collectionProblems(snaps), "Alerts": alerts, "Config": cfg, "Meta": sectionMetas(d, snaps, cfg, now),
		"HasPolicies": hasPolicies(d.OS),
		"NextCheckin": d.LastSeenAt.Add(time.Duration(cfg.CheckinIntervalSec) * time.Second),
		// The agent adds up to 10 % jitter; like the online state, a check-in
		// is only overdue after twice the interval.
		"CheckinOverdue": now.Sub(d.LastSeenAt) > 2*time.Duration(cfg.CheckinIntervalSec)*time.Second}
	if accessFrom(ctx).Super {
		all, _ := s.store.ListDevices(ctx)
		data["Duplicates"] = duplicateIdentities(all)[d.ID]
		data["AllAreas"] = s.visibleAreas(ctx)
	}

	var bootTime time.Time
	if sys, ok := decodeSnap[protocol.SystemInfo](snaps, protocol.CollectSystem); ok {
		data["Sys"] = sys
		bootTime = sys.OS.BootTime
		if info, known := s.eol.Lookup(sys.OS); known {
			data["EOL"] = info
		}
	}
	switch tab {
	case "overview":
		tests, _ := s.store.SpeedTests(ctx, d.ID)
		data["SpeedTest"] = newSpeedTestView(tests, now)
	case "disks":
		if smart, ok := decodeSnap[protocol.SmartData](snaps, protocol.CollectSMART); ok {
			var disks []diskView
			for _, dk := range smart.Disks {
				var hist []store.SmartPoint
				if dk.Serial != "" {
					hist, _ = s.store.SmartHistory(ctx, d.ID, dk.Serial, now.AddDate(0, 0, -90))
				}
				dv := newDiskView(dk, alerts, hist)
				disks = append(disks, dv)
			}
			sort.SliceStable(disks, func(i, j int) bool { return disks[i].System && !disks[j].System })
			data["Smart"] = smart
			data["Disks"] = disks
			data["RAID"] = raidViews(smart.Arrays, bootTime)
			data["FormerDisks"] = s.formerDisks(ctx, d.ID, smart.Disks)
		}
	case "updates":
		if up, ok := decodeSnap[protocol.UpdatesData](snaps, protocol.CollectUpdates); ok {
			data["Updates"] = up
		}
	case "software":
		if sw, ok := decodeSnap[protocol.SoftwareData](snaps, protocol.CollectSoftware); ok {
			sort.Slice(sw.Items, func(i, j int) bool { return strings.ToLower(sw.Items[i].Name) < strings.ToLower(sw.Items[j].Name) })
			data["Software"] = sw
			data["Office"] = s.eol.OfficeLookup(sw.Items)
		}
		changes, _ := s.store.SoftwareChanges(ctx, d.ID, 300)
		data["Changes"] = changes
	case "autostart":
		if as, ok := decodeSnap[protocol.AutostartData](snaps, protocol.CollectAutostart); ok {
			sort.SliceStable(as.Items, func(i, j int) bool {
				if as.Items[i].Location != as.Items[j].Location {
					return as.Items[i].Location < as.Items[j].Location
				}
				return strings.ToLower(as.Items[i].Name) < strings.ToLower(as.Items[j].Name)
			})
			data["Autostart"] = as
		}
	case "events":
		ev, _ := s.store.Events(ctx, d.ID, now.AddDate(0, 0, -365), 500)
		data["Events"] = ev
	case "agent":
		target, reason := TargetVersion(d, s.updatePolicy(ctx), s.agents)
		data["Target"], data["TargetReason"] = target, reason
		data["Versions"] = s.agents.Versions()
		data["Latest"] = s.agents.Latest(d.OS, d.Arch, true)
		logs, _ := s.store.ListAgentUpdates(ctx, d.ID, 30)
		data["UpdateLog"] = logs
		data["OfflineDefault"] = s.alertSettings(ctx).Rules["offline"].Params["hours"]
		if diag, _ := s.store.GetAgentDiagnostics(ctx, d.ID); diag != nil {
			data["Diag"] = diag
			rev := slices.Clone(diag.Data.Log)
			slices.Reverse(rev)
			data["DiagLog"] = rev
		}
	case "alerts":
		global := map[string]bool{}
		for id, rc := range s.alertSettings(ctx).Rules {
			global[id] = rc.Enabled
		}
		data["GlobalRules"] = global
	case "policies":
		diag, _ := s.store.GetAgentDiagnostics(ctx, d.ID)
		all, _ := s.store.ListPolicies(ctx)
		area, _ := s.store.AreaByID(ctx, d.AreaID)
		data["Area"] = area
		data["Policies"] = policyViews(d, all, diag, d.BootTime)
		if diag != nil {
			data["DiagAt"] = diag.ReceivedAt
		}
	case "raw":
		data["Diag"], _ = s.store.GetAgentDiagnostics(ctx, d.ID)
	}
	w.render(rw, r, "device", page{Title: d.Name(), Nav: "devices", Data: data})
}

// handleDeviceRaw exports everything known about a device as JSON (diagnostics).
func (w *webUI) handleDeviceRaw(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="inventory-%s-%s.json"`, safeFile(d.Hostname), time.Now().Format("20060102-1504")))
	_ = w.writeDeviceRaw(r.Context(), rw, d)
}

// handleDevicesRaw exports the raw data of all visible devices (optionally of
// one area: ?area=ID) as a ZIP with one JSON file per device.
func (w *webUI) handleDevicesRaw(rw http.ResponseWriter, r *http.Request) {
	devices, err := w.s.visibleDevices(r.Context())
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	if area, _ := strconv.ParseInt(r.URL.Query().Get("area"), 10, 64); area != 0 {
		devices = slices.DeleteFunc(devices, func(d store.Device) bool { return d.AreaID != area })
	}
	w.writeRawZip(rw, r, devices)
}

// writeRawZip sends the raw data of the devices as a ZIP (one JSON file per
// device, the same content as the per-device export) and audits the export.
func (w *webUI) writeRawZip(rw http.ResponseWriter, r *http.Request, devices []store.Device) {
	ctx := r.Context()
	now := time.Now()
	rw.Header().Set("Content-Type", "application/zip")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="inventory-raw-%s.zip"`, now.Format("20060102-1504")))
	zw := zip.NewWriter(rw)
	perArea := map[int64]int{}
	for _, d := range devices {
		// Hostnames are not unique (re-enrolled machines, several areas).
		f, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("%s-%s.json", safeFile(d.Hostname), safeFile(d.ID)), Method: zip.Deflate, Modified: now})
		if err != nil {
			break
		}
		if err := w.writeDeviceRaw(ctx, f, &d); err != nil {
			break
		}
		perArea[d.AreaID]++
	}
	_ = zw.Close()
	for area, n := range perArea {
		w.s.auditArea(r, area, "devices.export", fmt.Sprintf("raw data of %d device(s)", n))
	}
}

// writeDeviceRaw writes everything known about a device as indented JSON.
func (w *webUI) writeDeviceRaw(ctx context.Context, out io.Writer, d *store.Device) error {
	snaps, _ := w.s.store.Snapshots(ctx, d.ID)
	events, _ := w.s.store.Events(ctx, d.ID, time.Now().AddDate(0, 0, -90), 1000)
	diag, _ := w.s.store.GetAgentDiagnostics(ctx, d.ID)
	type section struct {
		CollectedAt time.Time       `json:"collected_at"`
		DurationMs  int64           `json:"duration_ms"`
		Error       string          `json:"error,omitempty"`
		Warnings    []string        `json:"warnings,omitempty"`
		Data        json.RawMessage `json:"data,omitempty"`
	}
	raw := struct {
		Exported time.Time          `json:"exported"`
		Server   string             `json:"server_version"`
		Device   map[string]any     `json:"device"`
		Sections map[string]section `json:"sections"`
		Events   []store.Event      `json:"events"`
		// AgentDiagnostics: proxy and latest agent warnings/errors.
		AgentDiagnostics *store.AgentDiagnostics `json:"agent_diagnostics,omitempty"`
	}{Exported: time.Now().UTC(), Server: w.s.cfg.Version, Sections: map[string]section{}, Events: events, AgentDiagnostics: diag,
		Device: map[string]any{"id": d.ID, "hostname": d.Hostname, "os": d.OS, "arch": d.Arch, "agent_version": d.AgentVersion,
			"enrolled_at": d.EnrolledAt, "last_seen_at": d.LastSeenAt, "ring": d.Ring, "update_state": d.UpdateState, "update_error": d.UpdateError}}
	for name, sn := range snaps {
		raw.Sections[name] = section{CollectedAt: sn.CollectedAt, DurationMs: sn.DurationMs, Error: sn.Error, Warnings: sn.Warnings, Data: sn.Data}
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(raw)
}

func safeFile(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, s)
}

// handleDeviceRules saves the alert rules disabled for a device.
func (w *webUI) handleDeviceRules(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	_ = r.ParseForm()
	var rules []string
	if r.PostFormValue("form") == "enabled" {
		// Checked = evaluated; every unchecked rule is disabled for the device.
		enabled := r.PostForm["enabled"]
		for _, def := range RuleCatalog {
			if !slices.Contains(enabled, def.ID) {
				rules = append(rules, def.ID)
			}
		}
	} else {
		for _, id := range r.PostForm["disabled"] { // form of older pages
			if ruleDef(id) != nil && !slices.Contains(rules, id) {
				rules = append(rules, id)
			}
		}
	}
	if err := w.s.store.SetDisabledRules(r.Context(), d.ID, rules); err != nil {
		redirectError(rw, r, "/devices/"+d.ID+"?tab=alerts", err.Error())
		return
	}
	w.s.auditArea(r, d.AreaID, "device.rules", fmt.Sprintf("%s: disabled %s", d.ID, strings.Join(rules, ", ")))
	w.s.kickAlerts(d.ID)
	redirectFlash(rw, r, "/devices/"+d.ID+"?tab=alerts", "Alert rules for this device saved.")
}

func (w *webUI) handleDeviceSettings(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	ring := r.PostFormValue("ring")
	if !slices.Contains(Rings, ring) {
		ring = RingStable
	}
	ds := store.DeviceSettings{
		DisplayName:   strings.TrimSpace(r.PostFormValue("display_name")),
		Notes:         strings.TrimSpace(r.PostFormValue("notes")),
		Ring:          ring,
		PinnedVersion: r.PostFormValue("pinned_version"),
		AlertsMuted:   r.PostFormValue("alerts_muted") == "1",
	}
	if v := strings.TrimSpace(r.PostFormValue("offline_alert_hours")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			redirectError(rw, r, "/devices/"+d.ID+"?tab=agent", "Offline alert must be a number of hours (0 = disabled).")
			return
		}
		ds.OfflineAlertHours = sql.NullInt64{Int64: int64(n), Valid: true}
	}
	if err := w.s.store.UpdateDeviceSettings(r.Context(), d.ID, ds); err != nil {
		redirectError(rw, r, "/devices/"+d.ID+"?tab=agent", err.Error())
		return
	}
	w.s.auditArea(r, d.AreaID, "device.settings", d.ID)
	w.s.kickAlerts(d.ID)
	redirectFlash(rw, r, "/devices/"+d.ID+"?tab=agent", "Settings saved.")
}

func (w *webUI) handleDeviceUpdateNow(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	v := r.PostFormValue("version")
	if v == "" {
		v = w.s.agents.Latest(d.OS, d.Arch, true)
	}
	if b, _, ok := w.s.agents.Binary(v, d.OS, d.Arch); !ok || b.Signature == "" {
		redirectError(rw, r, "/devices/"+d.ID+"?tab=agent", "No signed agent "+v+" available for "+d.OS+"/"+d.Arch+".")
		return
	}
	_ = w.s.store.SetUpdateNow(r.Context(), d.ID, v)
	_ = w.s.store.SetUpdateState(r.Context(), d.ID, v, "", "")
	w.s.auditArea(r, d.AreaID, "device.update_now", d.ID+" -> "+v)
	redirectFlash(rw, r, "/devices/"+d.ID+"?tab=agent", "The agent will update to "+v+" at its next check-in.")
}

func (w *webUI) handleDeviceCollect(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	_ = w.s.store.SetCollectNow(r.Context(), d.ID, strings.Join(protocol.AllCollectors, ","))
	redirectFlash(rw, r, "/devices/"+d.ID+"?tab="+urlQuery(r.PostFormValue("tab")), "All data will be collected at the next check-in.")
}

func (w *webUI) handleDeviceRevoke(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	_ = w.s.store.RevokeDevice(r.Context(), d.ID)
	w.s.auditArea(r, d.AreaID, "device.revoked", d.ID+" "+d.Hostname)
	redirectFlash(rw, r, "/devices/"+d.ID+"?tab=agent", "Device revoked. The agent stops reporting; reinstalling it re-enrolls the device.")
}

func (w *webUI) handleDeviceDelete(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	_ = w.s.store.DeleteDevice(r.Context(), d.ID)
	w.s.auditArea(r, d.AreaID, "device.deleted", d.ID+" "+d.Hostname)
	redirectFlash(rw, r, "/", "Device "+d.Name()+" deleted.")
}

// handleDeviceArea moves a device with its history to another area (superadmins).
func (w *webUI) handleDeviceArea(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	id, _ := strconv.ParseInt(r.PostFormValue("area_id"), 10, 64)
	area, err := w.s.store.AreaByID(r.Context(), id)
	if err != nil {
		redirectError(rw, r, "/devices/"+d.ID, "Unknown area.")
		return
	}
	if err := w.s.store.SetDeviceArea(r.Context(), d.ID, area.ID); err != nil {
		redirectError(rw, r, "/devices/"+d.ID, err.Error())
		return
	}
	msg := fmt.Sprintf("%s %s moved to area %s", d.ID, d.Hostname, area.Name)
	w.s.auditArea(r, d.AreaID, "device.moved", msg)
	w.s.auditArea(r, area.ID, "device.moved", msg)
	redirectFlash(rw, r, "/devices/"+d.ID, "Device moved to area "+area.Name+".")
}

func (w *webUI) handleDevicesBulk(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_ = r.ParseForm()
	ids := r.PostForm["ids"]
	action := r.PostFormValue("action")
	if len(ids) == 0 {
		redirectError(rw, r, "/", "No devices selected.")
		return
	}
	if action == "raw" || action == "csv" {
		var devices []store.Device
		for _, id := range ids {
			if d, err := w.s.store.DeviceByID(ctx, id); err == nil && accessFrom(ctx).sees(d.AreaID) {
				devices = append(devices, *d)
			}
		}
		if action == "csv" {
			w.writeDevicesCSV(rw, r, devices)
		} else {
			w.writeRawZip(rw, r, devices)
		}
		return
	}
	n := 0
	perArea := map[int64]int{}
	for _, id := range ids {
		d, err := w.s.store.DeviceByID(ctx, id)
		if err != nil || !accessFrom(ctx).sees(d.AreaID) {
			continue
		}
		before := n
		switch {
		case strings.HasPrefix(action, "ring:"):
			ring := strings.TrimPrefix(action, "ring:")
			if slices.Contains(Rings, ring) {
				_ = w.s.store.SetDeviceRing(ctx, id, ring)
				n++
			}
		case action == "update":
			if v := w.s.agents.Latest(d.OS, d.Arch, true); v != "" {
				_ = w.s.store.SetUpdateNow(ctx, id, v)
				n++
			}
		case action == "collect":
			_ = w.s.store.SetCollectNow(ctx, id, strings.Join(protocol.AllCollectors, ","))
			n++
		}
		perArea[d.AreaID] += n - before
	}
	for area, cnt := range perArea {
		if cnt > 0 {
			w.s.auditArea(r, area, "devices.bulk", fmt.Sprintf("%s on %d devices", action, cnt))
		}
	}
	redirectFlash(rw, r, "/", fmt.Sprintf("Applied to %d device(s).", n))
}

// ---------------------------------------------------------------------------
// alerts
// ---------------------------------------------------------------------------

func (w *webUI) handleAlerts(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	alerts, _ := w.s.store.RecentAlerts(ctx, 500)
	devices, _ := w.s.visibleDevices(ctx)
	names, areas := map[string]string{}, map[string]int64{}
	for _, d := range devices {
		names[d.ID], areas[d.ID] = d.Name(), d.AreaID
	}
	alerts = slices.DeleteFunc(alerts, func(a store.Alert) bool { _, ok := names[a.DeviceID]; return !ok })
	w.render(rw, r, "alerts", page{Title: "Alerts", Nav: "alerts", Data: map[string]any{"Alerts": alerts, "Names": names, "Areas": areas, "SMTP": w.s.smtpSettings(ctx).Configured()}})
}

// ---------------------------------------------------------------------------
// settings: install & tokens
// ---------------------------------------------------------------------------

func (w *webUI) handleInstallPage(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	toks, _ := w.s.store.ListTokens(ctx)
	acc := accessFrom(ctx)
	// "My tokens": those of the areas the user is a member of (also for
	// superadmins). Superadmins see the others only as a short list.
	var mine, others []store.EnrollmentToken
	for _, t := range toks {
		switch {
		case slices.Contains(acc.Areas, t.AreaID):
			mine = append(mine, t)
		case acc.Super:
			others = append(others, t)
		}
	}
	latest := map[string]string{}
	for _, p := range []string{"windows/amd64", "windows/arm64", "linux/amd64", "linux/arm64", "linux/arm", "darwin/arm64", "darwin/amd64"} {
		goos, goarch, _ := strings.Cut(p, "/")
		latest[p] = w.s.agents.Latest(goos, goarch, false)
	}
	w.render(rw, r, "settings_install", page{Title: "Install agents", Nav: "settings", Data: map[string]any{
		"Tokens": mine, "Others": others, "BaseURL": w.s.baseURL(r), "BaseURLSet": w.s.cfg.BaseURL != "", "APIPrefix": protocol.APIPrefix, "Latest": latest,
		"HAAddonRepo": w.s.cfg.HAAddonRepo,
	}})
}

func (w *webUI) handleTokenCreate(rw http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		name = "Token " + time.Now().Format("2006-01-02")
	}
	areaID, _ := strconv.ParseInt(r.PostFormValue("area_id"), 10, 64)
	if areaID == 0 {
		if areas := w.s.visibleAreas(r.Context()); len(areas) == 1 {
			areaID = areas[0].ID
		}
	}
	if _, err := w.s.store.AreaByID(r.Context(), areaID); err != nil || !accessFrom(r.Context()).sees(areaID) {
		redirectError(rw, r, "/settings/install", "Please choose an area for the token.")
		return
	}
	if _, err := w.s.store.CreateToken(r.Context(), randomToken(24), truncate(name, 100), areaID); err != nil {
		redirectError(rw, r, "/settings/install", err.Error())
		return
	}
	w.s.auditArea(r, areaID, "token.created", name)
	redirectFlash(rw, r, "/settings/install", "Enrollment token created.")
}

func (w *webUI) handleTokenRevoke(rw http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	tok, err := w.s.store.TokenByID(r.Context(), id)
	if err != nil || !accessFrom(r.Context()).sees(tok.AreaID) {
		http.NotFound(rw, r)
		return
	}
	_ = w.s.store.RevokeToken(r.Context(), id)
	w.s.auditArea(r, tok.AreaID, "token.revoked", tok.Name)
	redirectFlash(rw, r, "/settings/install", "Token revoked. Installers containing it no longer enroll new devices; enrolled devices keep working.")
}

func (w *webUI) handleWindowsDownload(rw http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("token"), 10, 64)
	tok, err := w.s.store.TokenByID(r.Context(), id)
	if err != nil || !tok.Active() || !accessFrom(r.Context()).sees(tok.AreaID) {
		http.Error(rw, "token not found or revoked", http.StatusNotFound)
		return
	}
	arch := r.PathValue("arch")
	if arch != "amd64" && arch != "arm64" {
		http.NotFound(rw, r)
		return
	}
	w.s.writeWindowsInstaller(rw, r, tok, arch)
}

// ---------------------------------------------------------------------------
// settings: agent updates
// ---------------------------------------------------------------------------

func (w *webUI) handleUpdatesPage(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	devices, _ := w.s.store.ListDevices(ctx)
	byVersion := map[string]int{}
	byRing := map[string]int{}
	for _, d := range devices {
		byVersion[d.AgentVersion]++
		byRing[d.Ring]++
	}
	w.render(rw, r, "settings_updates", page{Title: "Agent updates", Nav: "settings", Data: map[string]any{
		"Policy": w.s.updatePolicy(ctx), "Versions": w.s.agents.Versions(), "ByVersion": byVersion, "ByRing": byRing, "Latest": w.s.agents.LatestAny(),
	}})
}

func (w *webUI) handleUpdatesSave(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := w.s.updatePolicy(ctx)
	p.Paused = r.PostFormValue("paused") == "1"
	for _, ring := range Rings {
		v := r.PostFormValue("ring_" + ring)
		if v != "" {
			if len(w.s.agents.Versions()) > 0 && !w.versionExists(v) {
				redirectError(rw, r, "/settings/updates", "Unknown version "+v)
				return
			}
		}
		p.RingVersions[ring] = v
	}
	if err := w.s.store.PutSetting(ctx, setUpdates, p); err != nil {
		redirectError(rw, r, "/settings/updates", err.Error())
		return
	}
	w.s.store.Audit(ctx, actor(r), "updates.policy", fmt.Sprintf("paused=%v rings=%v", p.Paused, p.RingVersions))
	redirectFlash(rw, r, "/settings/updates", "Update policy saved.")
}

// handleUpdatesPromote sets a ring to a concrete version (e.g. "promote latest to early").
func (w *webUI) handleUpdatesPromote(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ring, v := r.PostFormValue("ring"), r.PostFormValue("version")
	if !slices.Contains(Rings, ring) || (v != "" && !w.versionExists(v)) {
		redirectError(rw, r, "/settings/updates", "Invalid ring or version.")
		return
	}
	p := w.s.updatePolicy(ctx)
	p.RingVersions[ring] = v
	_ = w.s.store.PutSetting(ctx, setUpdates, p)
	w.s.store.Audit(ctx, actor(r), "updates.promote", ring+" -> "+v)
	label := v
	if label == "" {
		label = "latest"
	}
	redirectFlash(rw, r, "/settings/updates", "Ring "+ring+" now follows "+label+".")
}

func (w *webUI) versionExists(v string) bool {
	for _, m := range w.s.agents.Versions() {
		if m.Version == v {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// settings: collection
// ---------------------------------------------------------------------------

func (w *webUI) handleCollectionPage(rw http.ResponseWriter, r *http.Request) {
	w.render(rw, r, "settings_collection", page{Title: "Data collection", Nav: "settings", Data: map[string]any{"Config": w.s.collectionConfig(r.Context()), "Defaults": protocol.DefaultConfig()}})
}

func (w *webUI) handleCollectionSave(rw http.ResponseWriter, r *http.Request) {
	c := protocol.AgentConfig{Intervals: map[string]int{}}
	mins, err := strconv.Atoi(r.PostFormValue("checkin_minutes"))
	if err != nil || mins < 1 || mins > 1440 {
		redirectError(rw, r, "/settings/collection", "Check-in interval must be between 1 and 1440 minutes.")
		return
	}
	c.CheckinIntervalSec = mins * 60
	for _, name := range protocol.AllCollectors {
		if r.PostFormValue("enabled_"+name) != "1" {
			c.Intervals[name] = 0
			continue
		}
		h, err := strconv.ParseFloat(r.PostFormValue("hours_"+name), 64)
		if err != nil || h < 0.25 || h > 24*30 {
			redirectError(rw, r, "/settings/collection", "Interval for "+name+" must be between 0.25 and 720 hours.")
			return
		}
		c.Intervals[name] = int(h * 3600)
	}
	_ = w.s.store.PutSetting(r.Context(), setCollection, c)
	w.s.store.Audit(r.Context(), actor(r), "collection.saved", "")
	redirectFlash(rw, r, "/settings/collection", "Saved. Agents pick up the new settings at their next check-in.")
}

// ---------------------------------------------------------------------------
// settings: alerts
// ---------------------------------------------------------------------------

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' || r == '\r' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (w *webUI) handleAlertSettingsPage(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	groups := []string{}
	for _, d := range RuleCatalog {
		if !slices.Contains(groups, d.Group) {
			groups = append(groups, d.Group)
		}
	}
	w.render(rw, r, "settings_alerts", page{Title: "Alert rules", Nav: "settings", Data: map[string]any{
		"Settings": w.s.alertSettings(ctx), "Catalog": RuleCatalog, "Groups": groups, "SMTP": w.s.smtpSettings(ctx).Configured(),
		"Weekdays": weekdays, "Hours": hoursOfDay,
	}})
}

func (w *webUI) handleAlertSettingsSave(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	as := w.s.alertSettings(ctx)
	as.Recipients = splitList(r.PostFormValue("recipients"))
	as.NotifyResolved = r.PostFormValue("notify_resolved") == "1"
	if n, err := strconv.Atoi(r.PostFormValue("renotify_hours")); err == nil && n >= 0 {
		as.RenotifyHours = n
	}
	if m := r.PostFormValue("reminder_mode"); m == RemindAll || m == RemindCritical || m == RemindNone {
		as.ReminderMode = m
	}
	as.WeeklySummary = r.PostFormValue("weekly_summary") == "1"
	if n, err := strconv.Atoi(r.PostFormValue("summary_weekday")); err == nil && n >= 0 && n <= 6 {
		as.SummaryWeekday = n
	}
	if n, err := strconv.Atoi(r.PostFormValue("summary_hour")); err == nil && n >= 0 && n <= 23 {
		as.SummaryHour = n
	}
	for _, def := range RuleCatalog {
		rc := as.Rules[def.ID]
		rc.Enabled = r.PostFormValue("en_"+def.ID) == "1"
		if sev := r.PostFormValue("sev_" + def.ID); sev == SevWarning || sev == SevCritical {
			rc.Severity = sev
		}
		rc.SystemDiskOnly = def.DiskScope && r.PostFormValue("sys_"+def.ID) == "1"
		rc.IncludeExternal = def.ExternalOption && r.PostFormValue("ext_"+def.ID) == "1"
		rc.Recipients = splitList(r.PostFormValue("rcpt_" + def.ID))
		for _, p := range def.Params {
			v, err := strconv.ParseFloat(strings.ReplaceAll(r.PostFormValue("p_"+def.ID+"_"+p.Key), ",", "."), 64)
			if err != nil || v < 0 {
				redirectError(rw, r, "/settings/alerts", "Invalid value for "+def.Title+" / "+p.Label)
				return
			}
			rc.Params[p.Key] = v
		}
		as.Rules[def.ID] = rc
	}
	if err := w.s.store.PutSetting(ctx, setAlerts, as); err != nil {
		redirectError(rw, r, "/settings/alerts", err.Error())
		return
	}
	w.s.store.Audit(ctx, actor(r), "alerts.saved", "")
	w.s.kickAlerts("")
	redirectFlash(rw, r, "/settings/alerts", "Alert rules saved.")
}

// ---------------------------------------------------------------------------
// settings: SMTP
// ---------------------------------------------------------------------------

func (w *webUI) handleSMTPPage(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.render(rw, r, "settings_smtp", page{Title: "E-mail (SMTP)", Nav: "settings", Data: map[string]any{
		"SMTP": w.s.smtpSettings(ctx), "Recipients": strings.Join(w.s.alertSettings(ctx).Recipients, ", "),
	}})
}

func (w *webUI) smtpFromForm(r *http.Request) (SMTPSettings, error) {
	cur := w.s.smtpSettings(r.Context())
	c := SMTPSettings{
		Host:     strings.TrimSpace(r.PostFormValue("host")),
		Security: r.PostFormValue("security"),
		Username: strings.TrimSpace(r.PostFormValue("username")),
		From:     strings.TrimSpace(r.PostFormValue("from")),
	}
	if c.Security != "tls" && c.Security != "none" {
		c.Security = "starttls"
	}
	port, err := strconv.Atoi(r.PostFormValue("port"))
	if err != nil || port < 1 || port > 65535 {
		return c, errors.New("invalid port")
	}
	c.Port = port
	switch pw := r.PostFormValue("password"); {
	case r.PostFormValue("clear_password") == "1":
		c.PasswordEnc = ""
	case pw != "":
		enc, err := w.s.secrets.Encrypt(pw)
		if err != nil {
			return c, err
		}
		c.PasswordEnc = enc
	default:
		c.PasswordEnc = cur.PasswordEnc
	}
	return c, nil
}

func (w *webUI) handleSMTPSave(rw http.ResponseWriter, r *http.Request) {
	c, err := w.smtpFromForm(r)
	if err != nil {
		redirectError(rw, r, "/settings/smtp", err.Error())
		return
	}
	_ = w.s.store.PutSetting(r.Context(), setSMTP, c)
	w.s.store.Audit(r.Context(), actor(r), "smtp.saved", c.Host)
	redirectFlash(rw, r, "/settings/smtp", "SMTP settings saved.")
}

func (w *webUI) handleSMTPTest(rw http.ResponseWriter, r *http.Request) {
	c := w.s.smtpSettings(r.Context())
	to := splitList(r.PostFormValue("to"))
	if len(to) == 0 {
		redirectError(rw, r, "/settings/smtp", "Please enter a recipient for the test mail.")
		return
	}
	pw, err := w.s.secrets.Decrypt(c.PasswordEnc)
	if err == nil {
		inst := w.s.generalSettings(r.Context()).InstanceName
		err = sendMail(r.Context(), c, pw, to, Mail{Subject: "[" + inst + "] Test mail",
			Text: "This is a test mail from your Inventory server.\n\nIf you can read this, alert mails will be delivered.\n",
			HTML: renderMailHTML(mailData{Instance: inst, Heading: "Test mail", Severity: "resolved",
				Device: "If you can read this, alert mails will be delivered.", URL: w.s.cfg.BaseURL})})
	}
	if err != nil {
		redirectError(rw, r, "/settings/smtp", "Sending failed: "+err.Error())
		return
	}
	redirectFlash(rw, r, "/settings/smtp", "Test mail sent to "+strings.Join(to, ", ")+".")
}

// ---------------------------------------------------------------------------
// settings: general
// ---------------------------------------------------------------------------

func (w *webUI) handleGeneralPage(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.render(rw, r, "settings_general", page{Title: "General", Nav: "settings", Data: map[string]any{
		"General": w.s.generalSettings(ctx), "Config": w.s.cfg, "TZ": time.Local.String(), "BaseURL": w.s.baseURL(r),
	}})
}

func (w *webUI) handleGeneralSave(rw http.ResponseWriter, r *http.Request) {
	g := w.s.generalSettings(r.Context())
	if n := strings.TrimSpace(r.PostFormValue("instance_name")); n != "" {
		g.InstanceName = truncate(n, 60)
	}
	days, err := strconv.Atoi(r.PostFormValue("retention_days"))
	if err != nil || days < 7 || days > 3650 {
		redirectError(rw, r, "/settings/general", "Retention must be between 7 and 3650 days.")
		return
	}
	g.RetentionDays = days
	_ = w.s.store.PutSetting(r.Context(), setGeneral, g)
	w.s.store.Audit(r.Context(), actor(r), "general.saved", "")
	redirectFlash(rw, r, "/settings/general", "Saved.")
}

// handleManifest serves the web app manifest that makes the UI installable
// (home screen / app window). Public: browsers fetch it without cookies; it
// only holds the instance name. No service worker – the UI needs live data
// and is not meant to work offline.
func (w *webUI) handleManifest(rw http.ResponseWriter, r *http.Request) {
	name := w.s.generalSettings(r.Context()).InstanceName
	type icon struct {
		Src     string `json:"src"`
		Sizes   string `json:"sizes"`
		Type    string `json:"type"`
		Purpose string `json:"purpose,omitempty"`
	}
	m := struct {
		ID              string `json:"id"`
		Name            string `json:"name"`
		ShortName       string `json:"short_name"`
		Description     string `json:"description"`
		StartURL        string `json:"start_url"`
		Scope           string `json:"scope"`
		Display         string `json:"display"`
		BackgroundColor string `json:"background_color"`
		ThemeColor      string `json:"theme_color"`
		Icons           []icon `json:"icons"`
	}{
		ID: "/", Name: name, ShortName: name, Description: "Inventory and health of your devices",
		StartURL: "/", Scope: "/", Display: "standalone", BackgroundColor: "#f5f6f8", ThemeColor: "#ffffff",
		Icons: []icon{
			{Src: "/static/icon-192.png", Sizes: "192x192", Type: "image/png", Purpose: "any"},
			{Src: "/static/icon-512.png", Sizes: "512x512", Type: "image/png", Purpose: "any"},
			{Src: "/static/icon-maskable-512.png", Sizes: "512x512", Type: "image/png", Purpose: "maskable"},
		},
	}
	rw.Header().Set("Content-Type", "application/manifest+json")
	rw.Header().Set("Cache-Control", "no-cache")
	_ = json.NewEncoder(rw).Encode(m)
}
