package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/server/store"
)

// Notification channels besides e-mail (webhooks, Telegram). Global
// channels get the alerts of all devices, area channels those of their area.

// channelMessage is the JSON body of webhook deliveries.
type channelMessage struct {
	Event    string         `json:"event"` // "alerts" or "test"
	Instance string         `json:"instance"`
	SentAt   time.Time      `json:"sent_at"`
	Device   *channelDevice `json:"device,omitempty"`
	Alerts   []channelAlert `json:"alerts,omitempty"`
	Text     string         `json:"text,omitempty"` // test messages
}

type channelDevice struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Area     string `json:"area,omitempty"`
	URL      string `json:"url,omitempty"`
}

type channelAlert struct {
	ID       int64      `json:"id"`
	State    string     `json:"state"` // opened, reminder, new_events, increased, resolved
	Rule     string     `json:"rule"`
	Title    string     `json:"title"`
	Severity string     `json:"severity"`
	Message  string     `json:"message"`
	OpenedAt time.Time  `json:"opened_at"`
	Resolved time.Time  `json:"resolved_at,omitzero"`
	list     *alertList // Telegram only; webhooks get the message
}

var channelClient = &http.Client{Timeout: 15 * time.Second}

// telegramAPI is the Telegram Bot API base (replaced in tests).
var telegramAPI = "https://api.telegram.org"

// notifyChannels sends a device's alert changes to the enabled channels
// that cover its area and returns the IDs of the alerts delivered.
func (s *Server) notifyChannels(ctx context.Context, d *store.Device, as AlertSettings, ch alertChanges, now time.Time) map[int64]bool {
	delivered := map[int64]bool{}
	channels, err := s.store.ListChannels(ctx)
	if err != nil || len(channels) == 0 {
		return delivered
	}
	type item struct {
		a     store.Alert
		state string
	}
	var items []item
	for _, it := range []struct {
		list  []store.Alert
		state string
	}{{ch.opened, "opened"}, {ch.increased, "increased"}, {ch.updated, "new_events"}, {ch.renotify, "reminder"}, {ch.resolved, "resolved"}} {
		if it.state == "resolved" && !as.NotifyResolved {
			continue
		}
		for _, a := range it.list {
			items = append(items, item{a, it.state})
		}
	}
	if len(items) == 0 {
		return delivered
	}
	areaName := ""
	if a, err := s.store.AreaByID(ctx, d.AreaID); err == nil {
		areaName = a.Name
	}
	for _, c := range channels {
		if !c.Enabled || (c.AreaID != 0 && c.AreaID != d.AreaID) {
			continue
		}
		msg := channelMessage{Event: "alerts", Instance: s.generalSettings(ctx).InstanceName, SentAt: now.UTC(),
			Device: &channelDevice{ID: d.ID, Name: d.Name(), Hostname: d.Hostname, Area: areaName, URL: s.deviceURL(d.ID)}}
		var ids []int64
		for _, it := range items {
			if c.MinSeverity == SevCritical && it.a.Severity != SevCritical {
				continue
			}
			title := it.a.Rule
			if def := ruleDef(it.a.Rule); def != nil {
				title = def.Title
			}
			msg.Alerts = append(msg.Alerts, channelAlert{ID: it.a.ID, State: it.state, Rule: it.a.Rule, Title: title, Severity: it.a.Severity,
				Message: it.a.Message, OpenedAt: it.a.OpenedAt, Resolved: it.a.ResolvedAt, list: ch.lists[it.a.ID]})
			ids = append(ids, it.a.ID)
		}
		if len(msg.Alerts) == 0 {
			continue
		}
		err := s.sendChannel(ctx, c, msg)
		_ = s.store.SetChannelResult(ctx, c.ID, err, now)
		if err != nil {
			s.log.Warn("channel delivery failed", "channel", c.Name, "device", d.ID, "err", err)
			continue
		}
		for _, id := range ids {
			delivered[id] = true
		}
	}
	return delivered
}

func (s *Server) deviceURL(id string) string {
	if s.cfg.BaseURL == "" {
		return ""
	}
	return s.cfg.BaseURL + "/devices/" + id
}

// sendChannel delivers a message to one channel.
func (s *Server) sendChannel(ctx context.Context, c store.Channel, msg channelMessage) error {
	switch c.Kind {
	case store.ChannelWebhook:
		secret, err := s.secrets.Decrypt(c.Config.SecretEnc)
		if err != nil {
			return fmt.Errorf("decrypting the secret: %w", err)
		}
		return postWebhook(ctx, c.Config.URL, secret, msg.Event, msg, s.cfg.Version)
	case store.ChannelTelegram:
		token, err := s.secrets.Decrypt(c.Config.TokenEnc)
		if err != nil {
			return fmt.Errorf("decrypting the bot token: %w", err)
		}
		return sendTelegram(ctx, token, c.Config.ChatID, telegramText(msg))
	}
	return fmt.Errorf("unknown channel type %q", c.Kind)
}

// postWebhook posts the message as JSON. With a secret, the body is signed:
// X-Inventory-Signature: sha256=<hex HMAC-SHA256 of the body>.
func postWebhook(ctx context.Context, target, secret, event string, msg any, version string) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Inventory/"+version)
	req.Header.Set("X-Inventory-Event", event)
	if secret != "" {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(body)
		req.Header.Set("X-Inventory-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	resp, err := channelClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// sendTelegram sends an HTML formatted message to a chat.
func sendTelegram(ctx context.Context, token, chatID, text string) error {
	form := url.Values{"chat_id": {chatID}, "text": {text}, "parse_mode": {"HTML"}, "disable_web_page_preview": {"true"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, telegramAPI+"/bot"+token+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := channelClient.Do(req)
	if err != nil {
		// The error text contains the URL with the token: never show it.
		return errors.New("cannot reach the Telegram API")
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out)
	if !out.OK {
		return fmt.Errorf("Telegram: %s", cmpOr(out.Description, resp.Status))
	}
	return nil
}

var stateLabels = map[string]string{"opened": "New", "increased": "Increased", "new_events": "New events", "reminder": "Still open", "resolved": "Resolved"}

// telegramText formats a message for Telegram (HTML, max. 4096 characters).
func telegramText(msg channelMessage) string {
	var b strings.Builder
	esc := html.EscapeString
	if msg.Device == nil {
		fmt.Fprintf(&b, "<b>%s</b>\n%s", esc(msg.Instance), esc(msg.Text))
		return b.String()
	}
	sev := SevWarning
	for _, a := range msg.Alerts {
		if a.Severity == SevCritical && a.State != "resolved" {
			sev = SevCritical
		}
	}
	icon := "⚠️"
	if sev == SevCritical {
		icon = "🔴"
	}
	if allResolved(msg.Alerts) {
		icon = "✅"
	}
	fmt.Fprintf(&b, "%s <b>%s</b> · %s", icon, esc(msg.Device.Name), esc(msg.Instance))
	if msg.Device.Area != "" {
		fmt.Fprintf(&b, " · %s", esc(msg.Device.Area))
	}
	b.WriteString("\n")
	for i, a := range msg.Alerts {
		// Telegram allows 4096 characters; cutting HTML would break it.
		if b.Len() > 3300 {
			fmt.Fprintf(&b, "\n… and %d more", len(msg.Alerts)-i)
			break
		}
		fmt.Fprintf(&b, "\n<b>%s: %s</b> (%s)\n%s\n", esc(stateLabels[a.State]), esc(a.Title), esc(a.Severity), telegramAlert(a))
	}
	if msg.Device.URL != "" {
		fmt.Fprintf(&b, "\n<a href=\"%s\">Open device</a>", esc(msg.Device.URL))
	}
	return b.String()
}

// telegramAlert is the message of an alert as HTML, its entries as a list,
// about 600 characters at most.
func telegramAlert(a channelAlert) string {
	esc := html.EscapeString
	clip := func(s string, n int) string {
		if len(s) > n {
			return truncate(s, n) + "…"
		}
		return s
	}
	l := a.list
	if l == nil {
		return esc(clip(a.Message, 600))
	}
	out := esc(clip(l.Lead, 600))
	size := len(out)
	for i, it := range l.Items {
		name, info, code := clip(it.Name, 120), clip(it.Info, 120), clip(it.Code, 160)
		size += len(name) + len(info) + len(code)
		if i > 0 && size > 600 {
			out += fmt.Sprintf("\n… and %d more", len(l.Items)-i)
			break
		}
		out += "\n• <b>" + esc(name) + "</b>"
		if info != "" {
			out += " – " + esc(info)
		}
		if code != "" {
			out += "\n<code>" + esc(code) + "</code>"
		}
	}
	if l.Total != "" {
		out += "\n" + esc(l.Total)
	}
	if a.State == "resolved" {
		out += "\n" + esc(openPeriod(a.OpenedAt, a.Resolved))
	}
	return out
}

func allResolved(alerts []channelAlert) bool {
	for _, a := range alerts {
		if a.State != "resolved" {
			return false
		}
	}
	return len(alerts) > 0
}
