package server

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// ---------------------------------------------------------------------------
// settings: policies
// ---------------------------------------------------------------------------

// policyCell is a scope (global or area) of a setting on the policies page,
// with how many of the devices it applies to keep the target value.
type policyCell struct {
	AreaID    int64
	Mode      string // "" = inherit (areas only)
	Editable  bool
	OK, Total int             // devices that keep / should keep the target (Total includes pending ones)
	Pending   []policyPending // managed, but the state is not known (yet)
	Deviating []store.Device
	Overrides []policyOverride // devices of the area with their own policy (not counted)
}

// policyPending is a device whose state for a managed setting is not known
// (yet), with the reason.
type policyPending struct {
	Device store.Device
	Reason string
}

// policyOverride is a device with its own policy for a setting.
type policyOverride struct {
	Device store.Device
	Mode   string
	Status string // compliance: yes, no, unknown, n/a ("" when not managed)
}

type policyRow struct {
	policySetting
	Global policyCell
	Areas  []policyCell
}

type policyGroup struct {
	Label string
	Rows  []policyRow
}

var osLabels = map[string]string{protocol.OSWindows: "Windows", protocol.OSLinux: "Linux", protocol.OSDarwin: "macOS"}

func (w *webUI) handlePoliciesPage(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	acc := accessFrom(ctx)
	areas := w.s.visibleAreas(ctx)
	all, _ := w.s.store.ListPolicies(ctx)
	devices, _ := w.s.visibleDevices(ctx)
	diags, _ := w.s.store.AllAgentDiagnostics(ctx)

	mode := func(areaID int64, setting string) string {
		for _, p := range all {
			if p.AreaID == areaID && p.DeviceID == "" && p.Setting == setting {
				return p.Mode
			}
		}
		if areaID == 0 {
			return store.PolicyOff
		}
		return ""
	}
	var groups []policyGroup
	for _, os := range []string{protocol.OSWindows, protocol.OSLinux, protocol.OSDarwin} {
		var rows []policyRow
		for _, ps := range policyCatalog {
			if ps.OS != os {
				continue
			}
			row := policyRow{policySetting: ps, Global: policyCell{Mode: mode(0, ps.Name), Editable: acc.Super}}
			idx := map[int64]int{}
			for _, a := range areas {
				idx[a.ID] = len(row.Areas)
				row.Areas = append(row.Areas, policyCell{AreaID: a.ID, Mode: mode(a.ID, ps.Name), Editable: acc.sees(a.ID)})
			}
			for _, d := range devices {
				if d.OS != os || !d.RevokedAt.IsZero() {
					continue
				}
				eff := effectivePolicies(all, d.AreaID, d.ID)[ps.Name]
				// A cell counts the devices its mode applies to: Global the
				// devices whose area inherits, an area its devices that
				// follow it; devices with their own policy are only noted.
				var cells []*policyCell
				i, inArea := idx[d.AreaID]
				switch {
				case eff.Source == "device":
					if inArea {
						o := policyOverride{Device: d, Mode: eff.Mode}
						if eff.Managed() {
							o.Status = compliance(settingState(diags[d.ID], ps.Name), eff)
						}
						row.Areas[i].Overrides = append(row.Areas[i].Overrides, o)
					}
					continue
				case eff.Source == "global":
					cells = append(cells, &row.Global)
				}
				if inArea {
					cells = append(cells, &row.Areas[i])
				}
				if !eff.Managed() {
					continue
				}
				st := settingState(diags[d.ID], ps.Name)
				c := compliance(st, eff)
				for _, cell := range cells {
					switch c {
					case compliantYes:
						cell.OK++
						cell.Total++
					case compliantNo:
						cell.Total++
						cell.Deviating = append(cell.Deviating, d)
					case compliantUnknown:
						cell.Total++
						cell.Pending = append(cell.Pending, policyPending{Device: d, Reason: pendingReason(st, eff)})
					}
				}
			}
			rows = append(rows, row)
		}
		if len(rows) > 0 {
			groups = append(groups, policyGroup{Label: osLabels[os], Rows: rows})
		}
	}
	w.render(rw, r, "settings_policies", page{Title: "Policies", Nav: "settings", Data: map[string]any{
		"Groups": groups, "Areas": areas, "Modes": policyModes,
	}})
}

// handlePoliciesSave saves the global column (superadmins) and the columns
// of the areas the user may manage.
func (w *webUI) handlePoliciesSave(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	acc := accessFrom(ctx)
	_ = r.ParseForm()
	all, err := w.s.store.ListPolicies(ctx)
	if err != nil {
		redirectError(rw, r, "/settings/policies", err.Error())
		return
	}
	current := map[string]string{}
	for _, p := range all {
		if p.DeviceID == "" {
			current[fmt.Sprintf("%d_%s", p.AreaID, p.Setting)] = p.Mode
		}
	}
	changed, released := 0, 0
	set := func(areaID int64, areaName string, ps policySetting, v string) error {
		key := fmt.Sprintf("%d_%s", areaID, ps.Name)
		if areaID == 0 && v == store.PolicyOff {
			v = "" // global "not managed" is the absence of a policy
		}
		if v == current[key] {
			return nil
		}
		if err := w.s.store.SetPolicy(ctx, areaID, "", ps.Name, v); err != nil {
			return err
		}
		changed++
		// Released: enforced before, not enforced now (an area that
		// inherits gets the global mode).
		before, now := current[key], v
		if areaID != 0 && before == "" {
			before = current["0_"+ps.Name]
		}
		if areaID != 0 && now == "" {
			now = current["0_"+ps.Name]
		}
		if before == store.PolicyEnforce && now != store.PolicyEnforce {
			released++
		}
		from, to := policyModeLabel(current[key]), policyModeLabel(v)
		if areaID == 0 {
			if from == "inherit" {
				from = "not managed"
			}
			if to == "inherit" {
				to = "not managed"
			}
			w.s.store.Audit(ctx, actor(r), "policy.changed", fmt.Sprintf("Global: %s (%s): %s → %s", ps.Label, ps.SetWord, from, to))
		} else {
			w.s.auditArea(r, areaID, "policy.changed", fmt.Sprintf("%s: %s (%s): %s → %s", areaName, ps.Label, ps.SetWord, from, to))
		}
		return nil
	}
	for _, ps := range policyCatalog {
		if v, ok := r.PostForm["p_0_"+ps.Name]; ok && acc.Super && validPolicyMode(v[0], false) {
			if err := set(0, "", ps, v[0]); err != nil {
				redirectError(rw, r, "/settings/policies", err.Error())
				return
			}
		}
		for _, a := range w.s.visibleAreas(ctx) {
			v, ok := r.PostForm["p_"+strconv.FormatInt(a.ID, 10)+"_"+ps.Name]
			if !ok || !acc.sees(a.ID) || !validPolicyMode(v[0], true) {
				continue
			}
			if err := set(a.ID, a.Name, ps, v[0]); err != nil {
				redirectError(rw, r, "/settings/policies", err.Error())
				return
			}
		}
	}
	redirectFlash(rw, r, "/settings/policies", fmt.Sprintf("Policies saved (%d changed). Agents pick them up at their next check-in.", changed)+releasedNote(released))
}

// handleDevicePolicies saves the device's own policy modes (overrides).
func (w *webUI) handleDevicePolicies(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	ctx := r.Context()
	all, err := w.s.store.ListPolicies(ctx)
	back := "/devices/" + d.ID + "?tab=policies"
	if err != nil {
		redirectError(rw, r, back, err.Error())
		return
	}
	_ = r.ParseForm()
	released := 0
	for _, ps := range policyCatalog {
		v, ok := r.PostForm["p_"+ps.Name]
		if ps.OS != d.OS || !ok || !validPolicyMode(v[0], true) {
			continue
		}
		cur := ""
		for _, p := range all {
			if p.DeviceID == d.ID && p.Setting == ps.Name {
				cur = p.Mode
			}
		}
		if v[0] == cur {
			continue
		}
		// Released: enforced before (own or inherited), not enforced now.
		inherited := effectivePolicies(all, d.AreaID, "")[ps.Name].Mode
		before, after := cur, v[0]
		if before == "" {
			before = inherited
		}
		if after == "" {
			after = inherited
		}
		if before == store.PolicyEnforce && after != store.PolicyEnforce {
			released++
		}
		if err := w.s.store.SetPolicy(ctx, 0, d.ID, ps.Name, v[0]); err != nil {
			redirectError(rw, r, back, err.Error())
			return
		}
		w.s.auditArea(r, d.AreaID, "device.policy", fmt.Sprintf("%s: %s (%s): %s → %s", d.Name(), ps.Label, ps.SetWord, policyModeLabel(cur), policyModeLabel(v[0])))
	}
	w.s.kickAlerts(d.ID)
	redirectFlash(rw, r, back, "Policies of this device saved. The agent picks them up at its next check-in."+releasedNote(released))
}

// releasedNote explains, after saving, that settings no longer enforced
// keep their current value on the devices.
func releasedNote(n int) string {
	if n == 0 {
		return ""
	}
	return " No longer enforced settings stay as they are on the devices – nothing is undone."
}
