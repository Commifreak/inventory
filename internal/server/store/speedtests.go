package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

const (
	speedTestsKept = 10
	// SpeedTestExpiry: a request the agent did not pick up is dropped, so a
	// device that was off for long does not run a forgotten test.
	SpeedTestExpiry = 7 * 24 * time.Hour
	// SpeedTestTimeout: no result after this time (device switched off).
	SpeedTestTimeout = 10 * time.Minute
)

// SpeedTest is a requested internet speed test and its result.
type SpeedTest struct {
	ID                                 int64
	RequestedAt, StartedAt, FinishedAt time.Time
	protocol.SpeedTestResult
}

// Waiting: the agent has not picked up the request yet.
func (t SpeedTest) Waiting(now time.Time) bool {
	return t.StartedAt.IsZero() && now.Sub(t.RequestedAt) < SpeedTestExpiry
}

// Running: the agent got the request and may still deliver the result.
func (t SpeedTest) Running(now time.Time) bool {
	return !t.StartedAt.IsZero() && t.FinishedAt.IsZero() && now.Sub(t.StartedAt) < SpeedTestTimeout
}

// SpeedTests lists the tests of a device, newest first.
func (s *Store) SpeedTests(ctx context.Context, deviceID string) ([]SpeedTest, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, requested_at, started_at, finished_at, down_mbps, up_mbps, ping_ms, adapter, wireless, link_mbps, error
 FROM speed_tests WHERE device_id=? ORDER BY id DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SpeedTest
	for rows.Next() {
		var t SpeedTest
		var requested int64
		var started, finished sql.NullInt64
		if err := rows.Scan(&t.ID, &requested, &started, &finished, &t.DownMbps, &t.UpMbps, &t.PingMs, &t.Adapter, &t.Wireless, &t.LinkMbps, &t.Error); err != nil {
			return nil, err
		}
		t.RequestedAt, t.StartedAt, t.FinishedAt = time.Unix(requested, 0), tu(started), tu(finished)
		out = append(out, t)
	}
	return out, rows.Err()
}

// RequestSpeedTest stores a request and drops the oldest tests.
func (s *Store) RequestSpeedTest(ctx context.Context, deviceID string, now time.Time) error {
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO speed_tests(device_id, requested_at) VALUES(?,?)`, deviceID, now.Unix()); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, `DELETE FROM speed_tests WHERE device_id=? AND id NOT IN (SELECT id FROM speed_tests WHERE device_id=? ORDER BY id DESC LIMIT ?)`,
		deviceID, deviceID, speedTestsKept)
	return err
}

// StartSpeedTest hands a waiting request to the agent; false if there is none.
func (s *Store) StartSpeedTest(ctx context.Context, deviceID string, now time.Time) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE speed_tests SET started_at=? WHERE device_id=? AND started_at IS NULL AND requested_at>?`,
		now.Unix(), deviceID, now.Add(-SpeedTestExpiry).Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// FinishSpeedTest stores the result of a started test; ErrNotFound if none
// was asked for, so agents cannot add results on their own.
func (s *Store) FinishSpeedTest(ctx context.Context, deviceID string, r protocol.SpeedTestResult, now time.Time) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE speed_tests SET finished_at=?, down_mbps=?, up_mbps=?, ping_ms=?, adapter=?, wireless=?, link_mbps=?, error=?
 WHERE id=(SELECT id FROM speed_tests WHERE device_id=? AND started_at IS NOT NULL AND finished_at IS NULL ORDER BY id DESC LIMIT 1)`,
		now.Unix(), r.DownMbps, r.UpMbps, r.PingMs, r.Adapter, r.Wireless, r.LinkMbps, r.Error, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
