package server

import (
	"context"
	"fmt"
	"html"
	"slices"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/server/store"
)

// Weekly summary: once a week (configurable weekday and hour, server time
// zone) the open problems are mailed and sent to the channels with
// "weekly summary" on. Global recipients and channels get all devices, an
// area's recipients and channels only its devices. Nothing to report – no
// message.

const setSummarySent = "summary_sent"

// summaryDue returns the scheduled time of the current week if it has
// passed (at most a day ago) and no summary was sent for it yet.
func summaryDue(as AlertSettings, last, now time.Time) (time.Time, bool) {
	if !as.WeeklySummary {
		return time.Time{}, false
	}
	now = now.In(time.Local)
	day := time.Date(now.Year(), now.Month(), now.Day(), as.SummaryHour, 0, 0, 0, time.Local)
	diff := (int(now.Weekday()) - as.SummaryWeekday + 7) % 7
	at := day.AddDate(0, 0, -diff)
	if at.After(now) {
		at = at.AddDate(0, 0, -7)
	}
	if now.Sub(at) > 24*time.Hour || !last.Before(at) {
		return at, false
	}
	return at, true
}

// maybeSendSummary sends the weekly summary when it is due.
func (s *Server) maybeSendSummary(ctx context.Context, now time.Time) {
	as := s.alertSettings(ctx)
	var last time.Time
	_, _ = s.store.GetSetting(ctx, setSummarySent, &last)
	at, due := summaryDue(as, last, now)
	if !due {
		return
	}
	_ = s.store.PutSetting(ctx, setSummarySent, at) // once per week, also if sending fails
	s.sendSummaries(ctx, as, now)
}

// summaryDevice is a device with its open alerts.
type summaryDevice struct {
	Device store.Device
	Area   string
	Alerts []store.Alert
}

// summary is the content for one audience (all devices or one area).
type summary struct {
	Devices  []summaryDevice // with open alerts, most severe first
	Outdated []string        // "name: 1.1.0 → 1.2.0"
	New      []string        // devices enrolled within the week
	Problems []string        // data collection problems: "name – smart: …"
}

func (sm summary) empty() bool {
	return len(sm.Devices) == 0 && len(sm.Outdated) == 0 && len(sm.New) == 0 && len(sm.Problems) == 0
}

func (sm summary) alertCount() int {
	n := 0
	for _, d := range sm.Devices {
		n += len(d.Alerts)
	}
	return n
}

// buildSummary collects the open problems of the devices of an area (0 = all).
func (s *Server) buildSummary(ctx context.Context, area int64, now time.Time) summary {
	var sm summary
	devices, _ := s.store.ListDevices(ctx)
	alerts, _ := s.store.OpenAlerts(ctx)
	problems, _ := s.store.CollectionProblems(ctx)
	areas, _ := s.store.ListAreas(ctx)
	areaNames := map[int64]string{}
	for _, a := range areas {
		areaNames[a.ID] = a.Name
	}
	byDevice := map[string][]store.Alert{}
	for _, a := range alerts {
		byDevice[a.DeviceID] = append(byDevice[a.DeviceID], a)
	}
	for _, d := range devices {
		if !d.RevokedAt.IsZero() || (area != 0 && d.AreaID != area) {
			continue
		}
		if d.AlertsMuted {
			delete(byDevice, d.ID)
		}
		if al := byDevice[d.ID]; len(al) > 0 {
			slices.SortFunc(al, func(a, b store.Alert) int {
				if a.Severity != b.Severity {
					if a.Severity == SevCritical {
						return -1
					}
					return 1
				}
				return a.OpenedAt.Compare(b.OpenedAt)
			})
			sm.Devices = append(sm.Devices, summaryDevice{Device: d, Area: areaNames[d.AreaID], Alerts: al})
		}
		if latest := s.agents.Latest(d.OS, d.Arch, true); d.Managed == "" && latest != "" && CompareVersions(latest, d.AgentVersion) > 0 {
			sm.Outdated = append(sm.Outdated, fmt.Sprintf("%s: %s → %s", d.Name(), d.AgentVersion, latest))
		}
		if ps := problems[d.ID]; len(ps) > 0 && !d.AlertsMuted {
			sm.Problems = append(sm.Problems, d.Name()+" – "+problemSummary(ps))
		}
		if now.Sub(d.EnrolledAt) <= 7*24*time.Hour {
			sm.New = append(sm.New, fmt.Sprintf("%s (%s)", d.Name(), fmtDate(d.EnrolledAt)))
		}
	}
	critical := func(sd summaryDevice) bool { return sd.Alerts[0].Severity == SevCritical }
	slices.SortStableFunc(sm.Devices, func(a, b summaryDevice) int {
		if critical(a) != critical(b) {
			if critical(a) {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Device.Name()), strings.ToLower(b.Device.Name()))
	})
	return sm
}

// sendSummaries sends the summary to the global audience and to each area.
func (s *Server) sendSummaries(ctx context.Context, as AlertSettings, now time.Time) {
	channels, _ := s.store.ListChannels(ctx)
	areas, _ := s.store.ListAreas(ctx)
	smtpOK := s.smtpSettings(ctx).Configured()
	global := mergeRecipients(as.Recipients)
	type audience struct {
		area int64
		name string
		to   []string
	}
	auds := []audience{{0, "", global}}
	for _, a := range areas {
		var to []string
		for _, r := range mergeRecipients(a.Recipients) {
			if !slices.ContainsFunc(global, func(g string) bool { return strings.EqualFold(g, r) }) {
				to = append(to, r) // global recipients already get all devices
			}
		}
		auds = append(auds, audience{a.ID, a.Name, to})
	}
	for _, au := range auds {
		var chans []store.Channel
		for _, c := range channels {
			if c.Enabled && c.Weekly && c.AreaID == au.area {
				chans = append(chans, c)
			}
		}
		if (len(au.to) == 0 || !smtpOK) && len(chans) == 0 {
			continue
		}
		sm := s.buildSummary(ctx, au.area, now)
		if sm.empty() {
			continue // nothing to report: no message
		}
		if len(au.to) > 0 && smtpOK {
			if err := s.mailer.Send(ctx, au.to, s.summaryMail(ctx, sm, au.name, as)); err != nil {
				s.log.Warn("sending the weekly summary failed", "area", au.name, "err", err)
			}
		}
		for _, c := range chans {
			err := s.sendSummaryChannel(ctx, c, sm, au.name, now)
			_ = s.store.SetChannelResult(ctx, c.ID, err, now)
			if err != nil {
				s.log.Warn("channel weekly summary failed", "channel", c.Name, "err", err)
			}
		}
	}
}

var weekdays = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

var hoursOfDay = func() []int {
	h := make([]int, 24)
	for i := range h {
		h[i] = i
	}
	return h
}()

func (s *Server) summaryMail(ctx context.Context, sm summary, areaName string, as AlertSettings) Mail {
	inst := s.generalSettings(ctx).InstanceName
	heading := "Weekly summary"
	if areaName != "" {
		heading += " – area " + areaName
	}
	headline := fmt.Sprintf("%d open alert(s) on %d device(s)", sm.alertCount(), len(sm.Devices))
	md := mailData{Instance: inst, Heading: heading, Device: headline, Severity: SevWarning, ButtonText: "Open Inventory"}
	for _, d := range sm.Devices {
		if d.Alerts[0].Severity == SevCritical {
			md.Severity = SevCritical
		}
	}
	if len(sm.Devices) == 0 {
		md.Severity = "resolved"
	}
	if base := s.cfg.BaseURL; base != "" {
		md.URL = base + "/alerts"
	}
	if len(sm.Outdated) > 0 {
		md.Rows = append(md.Rows, [2]string{"Agents", "not up to date: " + strings.Join(sm.Outdated, ", ")})
	}
	if len(sm.New) > 0 {
		md.Rows = append(md.Rows, [2]string{"New", "enrolled this week: " + strings.Join(sm.New, ", ")})
	}
	for _, p := range sm.Problems {
		md.Rows = append(md.Rows, [2]string{"Data collection", p})
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s – %s\n%s\n\n", heading, inst, headline)
	for _, d := range sm.Devices {
		sec := mailSection{Title: d.Device.Name()}
		if areaName == "" && d.Area != "" {
			sec.Title += " · " + d.Area
		}
		fmt.Fprintf(&b, "%s\n", sec.Title)
		for _, a := range d.Alerts {
			title := a.Rule
			if def := ruleDef(a.Rule); def != nil {
				title = def.Title
			}
			since := "open since " + fmtTime(a.OpenedAt)
			sec.Alerts = append(sec.Alerts, mailAlert{Title: title, Message: shortMessage(a.Rule, a.Message), Severity: a.Severity, Since: since})
			fmt.Fprintf(&b, "  [%s] %s – %s (%s)\n", strings.ToUpper(a.Severity), title, shortMessage(a.Rule, a.Message), since)
		}
		md.Sections = append(md.Sections, sec)
		b.WriteString("\n")
	}
	for _, r := range md.Rows {
		fmt.Fprintf(&b, "%s: %s\n", r[0], r[1])
	}
	md.Footer = fmt.Sprintf("You get this summary every %s at %02d:00 when something is open. Turn it off under Settings → Alert rules", weekdays[as.SummaryWeekday], as.SummaryHour)
	if base := s.cfg.BaseURL; base != "" {
		md.Footer += ": " + base + "/settings/alerts"
	}
	md.Footer += "."
	fmt.Fprintf(&b, "\n%s\n", md.Footer)
	subj := fmt.Sprintf("[%s] Weekly summary: %s", inst, headline)
	if areaName != "" {
		subj = fmt.Sprintf("[%s] Weekly summary (%s): %s", inst, areaName, headline)
	}
	return Mail{Subject: subj, Text: b.String(), HTML: renderMailHTML(md)}
}

// summaryChannelMessage is the webhook body of a weekly summary.
type summaryChannelMessage struct {
	Event    string                 `json:"event"` // "weekly_summary"
	Instance string                 `json:"instance"`
	Area     string                 `json:"area,omitempty"`
	SentAt   time.Time              `json:"sent_at"`
	Devices  []summaryChannelDevice `json:"devices"`
	Outdated []string               `json:"outdated_agents,omitempty"`
	New      []string               `json:"new_devices,omitempty"`
	Problems []string               `json:"collection_problems,omitempty"`
	URL      string                 `json:"url,omitempty"`
}

type summaryChannelDevice struct {
	channelDevice
	Alerts []channelAlert `json:"alerts"`
}

func (s *Server) sendSummaryChannel(ctx context.Context, c store.Channel, sm summary, areaName string, now time.Time) error {
	inst := s.generalSettings(ctx).InstanceName
	msg := summaryChannelMessage{Event: "weekly_summary", Instance: inst, Area: areaName, SentAt: now.UTC(), Outdated: sm.Outdated, New: sm.New, Problems: sm.Problems, Devices: []summaryChannelDevice{}}
	if s.cfg.BaseURL != "" {
		msg.URL = s.cfg.BaseURL + "/alerts"
	}
	for _, d := range sm.Devices {
		sd := summaryChannelDevice{channelDevice: channelDevice{ID: d.Device.ID, Name: d.Device.Name(), Hostname: d.Device.Hostname, Area: d.Area, URL: s.deviceURL(d.Device.ID)}}
		for _, a := range d.Alerts {
			title := a.Rule
			if def := ruleDef(a.Rule); def != nil {
				title = def.Title
			}
			sd.Alerts = append(sd.Alerts, channelAlert{ID: a.ID, State: "open", Rule: a.Rule, Title: title, Severity: a.Severity, Message: a.Message, OpenedAt: a.OpenedAt})
		}
		msg.Devices = append(msg.Devices, sd)
	}
	switch c.Kind {
	case store.ChannelWebhook:
		secret, err := s.secrets.Decrypt(c.Config.SecretEnc)
		if err != nil {
			return err
		}
		return postWebhook(ctx, c.Config.URL, secret, msg.Event, msg, s.cfg.Version)
	case store.ChannelTelegram:
		token, err := s.secrets.Decrypt(c.Config.TokenEnc)
		if err != nil {
			return err
		}
		return sendTelegram(ctx, token, c.Config.ChatID, summaryTelegramText(msg, sm.alertCount()))
	}
	return fmt.Errorf("unknown channel type %q", c.Kind)
}

// summaryTelegramText: one line per device with its alert titles.
func summaryTelegramText(msg summaryChannelMessage, alerts int) string {
	esc := html.EscapeString
	var b strings.Builder
	fmt.Fprintf(&b, "📋 <b>Weekly summary</b> · %s", esc(msg.Instance))
	if msg.Area != "" {
		fmt.Fprintf(&b, " · %s", esc(msg.Area))
	}
	fmt.Fprintf(&b, "\n%d open alert(s) on %d device(s)\n", alerts, len(msg.Devices))
	for i, d := range msg.Devices {
		if b.Len() > 3300 {
			fmt.Fprintf(&b, "\n… and %d more device(s)", len(msg.Devices)-i)
			break
		}
		var titles []string
		icon := "⚠️"
		for _, a := range d.Alerts {
			titles = append(titles, a.Title)
			if a.Severity == SevCritical {
				icon = "🔴"
			}
		}
		fmt.Fprintf(&b, "\n%s <b>%s</b>: %s", icon, esc(d.Name), esc(strings.Join(titles, ", ")))
	}
	if len(msg.Outdated) > 0 && b.Len() < 3600 {
		fmt.Fprintf(&b, "\n\nAgents not up to date: %s", esc(truncate(strings.Join(msg.Outdated, ", "), 300)))
	}
	if len(msg.New) > 0 && b.Len() < 3800 {
		fmt.Fprintf(&b, "\nNew devices: %s", esc(truncate(strings.Join(msg.New, ", "), 200)))
	}
	if len(msg.Problems) > 0 && b.Len() < 3700 {
		fmt.Fprintf(&b, "\nData collection problems: %s", esc(truncate(strings.Join(msg.Problems, "; "), 300)))
	}
	if msg.URL != "" {
		fmt.Fprintf(&b, "\n\n<a href=\"%s\">Open Inventory</a>", esc(msg.URL))
	}
	return b.String()
}
