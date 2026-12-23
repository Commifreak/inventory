package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// ---------------------------------------------------------------------------
// snapshots: latest output per collector
// ---------------------------------------------------------------------------

type Snapshot struct {
	DeviceID    string
	Collector   string
	CollectedAt time.Time
	ReceivedAt  time.Time
	DurationMs  int64
	Error       string
	Warnings    []string
	Data        json.RawMessage
}

func (s *Store) PutSnapshot(ctx context.Context, tx *sql.Tx, sn Snapshot) error {
	w, _ := json.Marshal(sn.Warnings)
	var data any
	if len(sn.Data) > 0 {
		data = string(sn.Data)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO snapshots(device_id, collector, collected_at, received_at, duration_ms, error, warnings, data) VALUES(?,?,?,?,?,?,?,?)
ON CONFLICT(device_id, collector) DO UPDATE SET collected_at=excluded.collected_at, received_at=excluded.received_at, duration_ms=excluded.duration_ms,
 error=excluded.error, warnings=excluded.warnings, data=COALESCE(excluded.data, snapshots.data)`,
		sn.DeviceID, sn.Collector, sn.CollectedAt.Unix(), sn.ReceivedAt.Unix(), sn.DurationMs, nullStr(sn.Error), string(w), data)
	return err
}

func scanSnapshot(row interface{ Scan(...any) error }) (*Snapshot, error) {
	var sn Snapshot
	var c, r int64
	var dur sql.NullInt64
	var e, w, d sql.NullString
	if err := row.Scan(&sn.DeviceID, &sn.Collector, &c, &r, &dur, &e, &w, &d); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	sn.CollectedAt, sn.ReceivedAt, sn.DurationMs, sn.Error = time.Unix(c, 0), time.Unix(r, 0), dur.Int64, e.String
	if w.Valid {
		_ = json.Unmarshal([]byte(w.String), &sn.Warnings)
	}
	if d.Valid {
		sn.Data = json.RawMessage(d.String)
	}
	return &sn, nil
}

const snapCols = `device_id, collector, collected_at, received_at, duration_ms, error, warnings, data`

func (s *Store) GetSnapshot(ctx context.Context, deviceID, collector string) (*Snapshot, error) {
	return scanSnapshot(s.DB.QueryRowContext(ctx, `SELECT `+snapCols+` FROM snapshots WHERE device_id=? AND collector=?`, deviceID, collector))
}

// Snapshots returns all snapshots of a device keyed by collector.
func (s *Store) Snapshots(ctx context.Context, deviceID string) (map[string]*Snapshot, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+snapCols+` FROM snapshots WHERE device_id=?`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Snapshot{}
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out[sn.Collector] = sn
	}
	return out, rows.Err()
}

// AllSnapshots returns snapshots of the given collectors for all devices: device -> collector -> snapshot.
func (s *Store) AllSnapshots(ctx context.Context, collectors ...string) (map[string]map[string]*Snapshot, error) {
	q := `SELECT ` + snapCols + ` FROM snapshots`
	var args []any
	if len(collectors) > 0 {
		q += ` WHERE collector IN (?` + repeat(",?", len(collectors)-1) + `)`
		for _, c := range collectors {
			args = append(args, c)
		}
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]*Snapshot{}
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		if out[sn.DeviceID] == nil {
			out[sn.DeviceID] = map[string]*Snapshot{}
		}
		out[sn.DeviceID][sn.Collector] = sn
	}
	return out, rows.Err()
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

// ---------------------------------------------------------------------------
// SMART history (one row per disk and day)
// ---------------------------------------------------------------------------

type SmartPoint struct {
	Serial         string
	Model          string // stored, not read back by SmartHistory
	External       bool
	SizeBytes      uint64
	Day            string
	Time           time.Time
	HealthPassed   *bool
	Temperature    *int64
	PowerOnHours   *int64
	Reallocated    *int64
	Pending        *int64
	Uncorrectable  *int64
	CRCErrors      *int64
	PercentUsed    *int64
	AvailableSpare *int64
	MediaErrors    *int64
	// Counters for "increasing" rules.
	UnsafeShutdowns   *int64
	ReportedUncorrect *int64
	CommandTimeout    *int64
	SpinRetry         *int64
	PowerCycles       *int64
}

func (s *Store) PutSmartPoint(ctx context.Context, tx *sql.Tx, deviceID string, p SmartPoint) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO smart_history(device_id, serial, day, ts, health_passed, temperature, power_on_hours, reallocated, pending, uncorrectable, crc_errors, percent_used, available_spare, media_errors,
 unsafe_shutdowns, reported_uncorrect, command_timeout, spin_retry, power_cycles, model, external, size_bytes)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(device_id, serial, day) DO UPDATE SET ts=excluded.ts, model=excluded.model, external=excluded.external, size_bytes=excluded.size_bytes, health_passed=excluded.health_passed, temperature=excluded.temperature,
 power_on_hours=excluded.power_on_hours, reallocated=excluded.reallocated, pending=excluded.pending, uncorrectable=excluded.uncorrectable, crc_errors=excluded.crc_errors,
 percent_used=excluded.percent_used, available_spare=excluded.available_spare, media_errors=excluded.media_errors, unsafe_shutdowns=excluded.unsafe_shutdowns,
 reported_uncorrect=excluded.reported_uncorrect, command_timeout=excluded.command_timeout, spin_retry=excluded.spin_retry, power_cycles=excluded.power_cycles`,
		deviceID, p.Serial, p.Day, p.Time.Unix(), p.HealthPassed, p.Temperature, p.PowerOnHours, p.Reallocated, p.Pending, p.Uncorrectable, p.CRCErrors, p.PercentUsed, p.AvailableSpare, p.MediaErrors,
		p.UnsafeShutdowns, p.ReportedUncorrect, p.CommandTimeout, p.SpinRetry, p.PowerCycles, nullStr(p.Model), p.External, nullSize(p.SizeBytes))
	return err
}

// nullSize stores 0 (unknown) as NULL.
func nullSize(v uint64) any {
	if v == 0 || v > 1<<62 {
		return nil
	}
	return int64(v)
}

// DiskSighting is a disk of a device's SMART history: when it was reported
// first and last (within the history's retention).
type DiskSighting struct {
	Serial              string
	Model               string // empty: only seen before model was stored
	External            *bool
	SizeBytes           uint64
	FirstSeen, LastSeen time.Time
}

// DiskSightings lists every disk in the device's SMART history, most
// recently seen first; model and connection come from its latest row that
// has them.
func (s *Store) DiskSightings(ctx context.Context, deviceID string) ([]DiskSighting, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT h.serial, MIN(h.ts), MAX(h.ts),
 (SELECT model FROM smart_history m WHERE m.device_id=h.device_id AND m.serial=h.serial AND m.model IS NOT NULL ORDER BY m.ts DESC LIMIT 1),
 (SELECT external FROM smart_history m WHERE m.device_id=h.device_id AND m.serial=h.serial AND m.external IS NOT NULL ORDER BY m.ts DESC LIMIT 1),
 (SELECT size_bytes FROM smart_history m WHERE m.device_id=h.device_id AND m.serial=h.serial AND m.size_bytes IS NOT NULL ORDER BY m.ts DESC LIMIT 1)
FROM smart_history h WHERE h.device_id=? GROUP BY h.serial ORDER BY MAX(h.ts) DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DiskSighting
	for rows.Next() {
		var d DiskSighting
		var first, last int64
		var model sql.NullString
		var ext sql.NullBool
		var size sql.NullInt64
		if err := rows.Scan(&d.Serial, &first, &last, &model, &ext, &size); err != nil {
			return nil, err
		}
		d.FirstSeen, d.LastSeen, d.Model, d.SizeBytes = time.Unix(first, 0), time.Unix(last, 0), model.String, uint64(max(size.Int64, 0))
		if ext.Valid {
			d.External = &ext.Bool
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) SmartHistory(ctx context.Context, deviceID, serial string, since time.Time) ([]SmartPoint, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT serial, day, ts, health_passed, temperature, power_on_hours, reallocated, pending, uncorrectable, crc_errors, percent_used, available_spare, media_errors,
 unsafe_shutdowns, reported_uncorrect, command_timeout, spin_retry, power_cycles
FROM smart_history WHERE device_id=? AND serial=? AND ts>=? ORDER BY day`, deviceID, serial, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SmartPoint
	for rows.Next() {
		var p SmartPoint
		var ts int64
		var hp sql.NullBool
		var vals [14]sql.NullInt64
		if err := rows.Scan(&p.Serial, &p.Day, &ts, &hp, &vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5], &vals[6], &vals[7], &vals[8],
			&vals[9], &vals[10], &vals[11], &vals[12], &vals[13]); err != nil {
			return nil, err
		}
		p.Time = time.Unix(ts, 0)
		if hp.Valid {
			b := hp.Bool
			p.HealthPassed = &b
		}
		ptr := func(n sql.NullInt64) *int64 {
			if !n.Valid {
				return nil
			}
			v := n.Int64
			return &v
		}
		p.Temperature, p.PowerOnHours, p.Reallocated, p.Pending, p.Uncorrectable = ptr(vals[0]), ptr(vals[1]), ptr(vals[2]), ptr(vals[3]), ptr(vals[4])
		p.CRCErrors, p.PercentUsed, p.AvailableSpare, p.MediaErrors = ptr(vals[5]), ptr(vals[6]), ptr(vals[7]), ptr(vals[8])
		p.UnsafeShutdowns, p.ReportedUncorrect, p.CommandTimeout, p.SpinRetry = ptr(vals[9]), ptr(vals[10]), ptr(vals[11]), ptr(vals[12])
		p.PowerCycles = ptr(vals[13])
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// software change log
// ---------------------------------------------------------------------------

type SoftwareChange struct {
	ID         int64
	DeviceID   string
	Time       time.Time
	Change     string // installed, removed, updated
	Name       string
	Source     string
	Scope      string
	VersionOld string
	VersionNew string
}

func (s *Store) AddSoftwareChange(ctx context.Context, tx *sql.Tx, c SoftwareChange) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO software_changes(device_id, ts, change, name, source, scope, version_old, version_new) VALUES(?,?,?,?,?,?,?,?)`,
		c.DeviceID, c.Time.Unix(), c.Change, c.Name, nullStr(c.Source), nullStr(c.Scope), nullStr(c.VersionOld), nullStr(c.VersionNew))
	return err
}

func (s *Store) SoftwareChanges(ctx context.Context, deviceID string, limit int) ([]SoftwareChange, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, device_id, ts, change, name, COALESCE(source,''), COALESCE(scope,''), COALESCE(version_old,''), COALESCE(version_new,'')
FROM software_changes WHERE device_id=? ORDER BY ts DESC, id DESC LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SoftwareChange
	for rows.Next() {
		var c SoftwareChange
		var ts int64
		if err := rows.Scan(&c.ID, &c.DeviceID, &ts, &c.Change, &c.Name, &c.Source, &c.Scope, &c.VersionOld, &c.VersionNew); err != nil {
			return nil, err
		}
		c.Time = time.Unix(ts, 0)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// critical events
// ---------------------------------------------------------------------------

type Event struct {
	DeviceID   string
	Key        string
	Kind       string
	Time       time.Time
	Source     string
	EventID    int
	Disk       string
	External   bool
	Message    string
	ReceivedAt time.Time
	Info       *EventInfo `json:",omitempty"` // the message's parts (events the server creates)
}

// EventInfo holds the parts of an event's message, for lists.
type EventInfo struct {
	Name    string   `json:"name"`
	Details []string `json:"details,omitempty"`
	User    string   `json:"user,omitempty"` // account it belongs to
	Code    string   `json:"code,omitempty"` // command or path
}

// AddEvent inserts an event; returns true if it was new.
func (s *Store) AddEvent(ctx context.Context, tx *sql.Tx, e Event) (bool, error) {
	var info any
	if e.Info != nil {
		b, err := json.Marshal(e.Info)
		if err != nil {
			return false, err
		}
		info = string(b)
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO events(device_id, key, kind, ts, source, event_id, disk, external, message, received_at, info) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		e.DeviceID, e.Key, e.Kind, e.Time.Unix(), nullStr(e.Source), e.EventID, nullStr(e.Disk), e.External, e.Message, e.ReceivedAt.Unix(), info)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

const eventSelect = `SELECT device_id, key, kind, ts, COALESCE(source,''), COALESCE(event_id,0), COALESCE(disk,''), external, COALESCE(message,''), received_at, COALESCE(info,'')
FROM events`

func scanEvents(rows *sql.Rows, err error) ([]Event, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ts, rec int64
		var info string
		if err := rows.Scan(&e.DeviceID, &e.Key, &e.Kind, &ts, &e.Source, &e.EventID, &e.Disk, &e.External, &e.Message, &rec, &info); err != nil {
			return nil, err
		}
		e.Time, e.ReceivedAt = time.Unix(ts, 0), time.Unix(rec, 0)
		if info != "" {
			_ = json.Unmarshal([]byte(info), &e.Info)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) Events(ctx context.Context, deviceID string, since time.Time, limit int) ([]Event, error) {
	rows, err := s.DB.QueryContext(ctx, eventSelect+` WHERE device_id=? AND ts>=? ORDER BY ts DESC LIMIT ?`, deviceID, since.Unix(), limit)
	return scanEvents(rows, err)
}

// CountEvents counts events of a kind since t, per device. Events on
// external disks are only counted when includeExternal is set.
func (s *Store) CountEvents(ctx context.Context, deviceID, kind string, since time.Time, includeExternal bool) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE device_id=? AND kind=? AND ts>=? AND (external=0 OR ?)`, deviceID, kind, since.Unix(), includeExternal).Scan(&n)
	return n, err
}

// EventsReceivedAfter returns the events of a kind since t (event time) that
// the server received after the given time, newest first. Events on external
// disks are only included when includeExternal is set.
func (s *Store) EventsReceivedAfter(ctx context.Context, deviceID, kind string, since, after time.Time, includeExternal bool) ([]Event, error) {
	rows, err := s.DB.QueryContext(ctx, eventSelect+` WHERE device_id=? AND kind=? AND ts>=? AND received_at>? AND (external=0 OR ?) ORDER BY ts DESC LIMIT 500`, deviceID, kind, since.Unix(), after.Unix(), includeExternal)
	return scanEvents(rows, err)
}

// ---------------------------------------------------------------------------
// retention
// ---------------------------------------------------------------------------

// Prune deletes history older than the cutoff.
func (s *Store) Prune(ctx context.Context, cutoff time.Time) error {
	c := cutoff.Unix()
	for _, q := range []string{
		`DELETE FROM smart_history WHERE ts<?`,
		`DELETE FROM software_changes WHERE ts<?`,
		`DELETE FROM events WHERE ts<?`,
		`DELETE FROM alerts WHERE state='resolved' AND resolved_at<?`,
		`DELETE FROM agent_update_log WHERE ts<?`,
		`DELETE FROM audit_log WHERE ts<?`,
	} {
		if _, err := s.DB.ExecContext(ctx, q, c); err != nil {
			return err
		}
	}
	return nil
}

// LastReports returns per device the time the latest report was received.
func (s *Store) LastReports(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT device_id, MAX(received_at) FROM snapshots GROUP BY device_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var ts int64
		if err := rows.Scan(&id, &ts); err != nil {
			return nil, err
		}
		out[id] = time.Unix(ts, 0)
	}
	return out, rows.Err()
}

// CollectionProblem is the error and the warnings of a device's latest
// run of one collector.
type CollectionProblem struct {
	Collector string
	Error     string
	Warnings  []string
}

// CollectionProblems returns, per device, the collectors whose latest run
// reported an error or warnings (without the collected data).
func (s *Store) CollectionProblems(ctx context.Context) (map[string][]CollectionProblem, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT device_id, collector, COALESCE(error, ''), COALESCE(warnings, '') FROM snapshots
WHERE COALESCE(error, '') != '' OR COALESCE(warnings, '') NOT IN ('', 'null', '[]') ORDER BY device_id, collector`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]CollectionProblem{}
	for rows.Next() {
		var id, w string
		var p CollectionProblem
		if err := rows.Scan(&id, &p.Collector, &p.Error, &w); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(w), &p.Warnings)
		if p.Error != "" || len(p.Warnings) > 0 {
			out[id] = append(out[id], p)
		}
	}
	return out, rows.Err()
}
