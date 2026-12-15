package store

import (
	"context"
	"encoding/json"
	"time"
)

// Policy modes; no policy row means "inherit".
const (
	PolicyOff     = "off"     // not managed: the state is only shown
	PolicyMonitor = "monitor" // target value, deviations are reported
	PolicyEnforce = "enforce" // the agent keeps the target value
)

// Policy is the mode of a setting globally (AreaID 0, DeviceID ""), for an
// area or for a device.
type Policy struct {
	AreaID    int64
	DeviceID  string
	Setting   string
	Mode      string
	UpdatedAt time.Time
}

// ListPolicies returns all policies.
func (s *Store) ListPolicies(ctx context.Context) ([]Policy, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT IFNULL(area_id, 0), IFNULL(device_id, ''), setting, mode, updated_at FROM policies`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Policy
	for rows.Next() {
		var p Policy
		var at int64
		if err := rows.Scan(&p.AreaID, &p.DeviceID, &p.Setting, &p.Mode, &at); err != nil {
			return nil, err
		}
		p.UpdatedAt = time.Unix(at, 0)
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetPolicy sets the mode of a setting globally (areaID 0, deviceID ""), for
// an area or for a device; an empty mode removes it (inherit).
func (s *Store) SetPolicy(ctx context.Context, areaID int64, deviceID, setting, mode string) error {
	var area, dev any
	if areaID != 0 {
		area = areaID
	}
	if deviceID != "" {
		dev = deviceID
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM policies WHERE IFNULL(area_id, 0)=? AND IFNULL(device_id, '')=? AND setting=?`, areaID, deviceID, setting); err != nil {
		return err
	}
	if mode != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO policies(area_id, device_id, setting, mode, updated_at) VALUES(?,?,?,?,?)`, area, dev, setting, mode, time.Now().Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AllAgentDiagnostics returns the diagnostics of all devices by device ID.
func (s *Store) AllAgentDiagnostics(ctx context.Context) (map[string]*AgentDiagnostics, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT device_id, received_at, data FROM agent_diagnostics`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*AgentDiagnostics{}
	for rows.Next() {
		var id, data string
		var at int64
		if err := rows.Scan(&id, &at, &data); err != nil {
			return nil, err
		}
		d := &AgentDiagnostics{ReceivedAt: time.Unix(at, 0)}
		if json.Unmarshal([]byte(data), &d.Data) == nil {
			out[id] = d
		}
	}
	return out, rows.Err()
}
