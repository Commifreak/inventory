package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Channel kinds.
const (
	ChannelWebhook  = "webhook"
	ChannelTelegram = "telegram"
)

// ChannelConfig holds the settings of a channel; *Enc fields are encrypted
// with the server's key.
type ChannelConfig struct {
	URL       string `json:"url,omitempty"`        // webhook
	SecretEnc string `json:"secret_enc,omitempty"` // webhook signing secret
	TokenEnc  string `json:"token_enc,omitempty"`  // Telegram bot token
	ChatID    string `json:"chat_id,omitempty"`    // Telegram chat
}

// Channel is a notification channel besides e-mail.
type Channel struct {
	ID          int64
	AreaID      int64 // 0 = global
	Name        string
	Kind        string
	Config      ChannelConfig
	MinSeverity string // warning or critical
	Enabled     bool
	Weekly      bool // also gets the weekly summary
	LastOKAt    time.Time
	LastError   string
	LastErrorAt time.Time
	CreatedAt   time.Time
}

const channelCols = `id, IFNULL(area_id, 0), name, kind, config, min_severity, enabled, weekly, last_ok_at, last_error, last_error_at, created_at`

func scanChannel(row interface{ Scan(...any) error }) (*Channel, error) {
	var c Channel
	var cfg string
	var ok, errAt, created int64
	if err := row.Scan(&c.ID, &c.AreaID, &c.Name, &c.Kind, &cfg, &c.MinSeverity, &c.Enabled, &c.Weekly, &ok, &c.LastError, &errAt, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(cfg), &c.Config)
	if ok > 0 {
		c.LastOKAt = time.Unix(ok, 0)
	}
	if errAt > 0 {
		c.LastErrorAt = time.Unix(errAt, 0)
	}
	c.CreatedAt = time.Unix(created, 0)
	return &c, nil
}

// ListChannels returns all channels, global ones first.
func (s *Store) ListChannels(ctx context.Context) ([]Channel, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+channelCols+` FROM channels ORDER BY IFNULL(area_id, 0), name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// ChannelByID returns a channel.
func (s *Store) ChannelByID(ctx context.Context, id int64) (*Channel, error) {
	return scanChannel(s.DB.QueryRowContext(ctx, `SELECT `+channelCols+` FROM channels WHERE id=?`, id))
}

// CreateChannel stores a new channel and sets its ID.
func (s *Store) CreateChannel(ctx context.Context, c *Channel) error {
	cfg, _ := json.Marshal(c.Config)
	var area any
	if c.AreaID != 0 {
		area = c.AreaID
	}
	c.CreatedAt = time.Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO channels(area_id, name, kind, config, min_severity, enabled, weekly, created_at) VALUES(?,?,?,?,?,?,?,?)`,
		area, c.Name, c.Kind, string(cfg), c.MinSeverity, c.Enabled, c.Weekly, c.CreatedAt.Unix())
	if err != nil {
		return err
	}
	c.ID, err = res.LastInsertId()
	return err
}

// SetChannelEnabled turns a channel on or off.
func (s *Store) SetChannelEnabled(ctx context.Context, id int64, on bool) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE channels SET enabled=? WHERE id=?`, on, id)
	return err
}

// SetChannelWeekly turns the weekly summary of a channel on or off.
func (s *Store) SetChannelWeekly(ctx context.Context, id int64, on bool) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE channels SET weekly=? WHERE id=?`, on, id)
	return err
}

// DeleteChannel removes a channel.
func (s *Store) DeleteChannel(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM channels WHERE id=?`, id)
	return err
}

// SetChannelResult records the outcome of the latest delivery.
func (s *Store) SetChannelResult(ctx context.Context, id int64, sendErr error, at time.Time) error {
	if sendErr == nil {
		_, err := s.DB.ExecContext(ctx, `UPDATE channels SET last_ok_at=? WHERE id=?`, at.Unix(), id)
		return err
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE channels SET last_error=?, last_error_at=? WHERE id=?`, sendErr.Error(), at.Unix(), id)
	return err
}
