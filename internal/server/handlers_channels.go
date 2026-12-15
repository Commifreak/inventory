package server

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/server/store"
)

// ---------------------------------------------------------------------------
// settings: notification channels
// ---------------------------------------------------------------------------

const channelsPage = "/settings/channels"

// channelView is a channel as listed on the page.
type channelView struct {
	store.Channel
	AreaName string
	Target   string // URL host or chat ID, without secrets
}

func (w *webUI) handleChannelsPage(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	acc := accessFrom(ctx)
	all, _ := w.s.store.ListChannels(ctx)
	names := map[int64]string{}
	for _, a := range w.s.visibleAreas(ctx) {
		names[a.ID] = a.Name
	}
	var list []channelView
	for _, c := range all {
		if c.AreaID == 0 && !acc.Super || c.AreaID != 0 && !acc.sees(c.AreaID) {
			continue
		}
		v := channelView{Channel: c, AreaName: names[c.AreaID]}
		switch c.Kind {
		case store.ChannelWebhook:
			if u, err := url.Parse(c.Config.URL); err == nil {
				v.Target = u.Scheme + "://" + u.Host
			}
		case store.ChannelTelegram:
			v.Target = "chat " + c.Config.ChatID
		}
		list = append(list, v)
	}
	w.render(rw, r, "settings_channels", page{Title: "Channels", Nav: "settings", Data: map[string]any{
		"Channels": list, "SMTP": w.s.smtpSettings(ctx).Configured(),
	}})
}

var chatIDRe = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$`)

// handleChannelCreate adds a webhook or Telegram channel. Superadmins may
// add global channels, everybody channels of their areas.
func (w *webUI) handleChannelCreate(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	acc := accessFrom(ctx)
	_ = r.ParseForm()
	c := store.Channel{Name: strings.TrimSpace(r.PostFormValue("name")), Kind: r.PostFormValue("kind"), Enabled: true, MinSeverity: SevWarning,
		Weekly: r.PostFormValue("weekly") == "1"}
	if r.PostFormValue("min_severity") == SevCritical {
		c.MinSeverity = SevCritical
	}
	c.AreaID, _ = strconv.ParseInt(r.PostFormValue("area"), 10, 64)
	if c.AreaID == 0 && !acc.Super || c.AreaID != 0 && !acc.sees(c.AreaID) {
		redirectError(rw, r, channelsPage, "You cannot add channels for this scope.")
		return
	}
	if c.Name == "" || len(c.Name) > 60 {
		redirectError(rw, r, channelsPage, "Please enter a name (up to 60 characters).")
		return
	}
	switch c.Kind {
	case store.ChannelWebhook:
		u, err := url.Parse(strings.TrimSpace(r.PostFormValue("url")))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			redirectError(rw, r, channelsPage, "Please enter an http(s) URL for the webhook.")
			return
		}
		c.Config.URL = u.String()
		if secret := r.PostFormValue("secret"); secret != "" {
			if c.Config.SecretEnc, err = w.s.secrets.Encrypt(secret); err != nil {
				redirectError(rw, r, channelsPage, err.Error())
				return
			}
		}
	case store.ChannelTelegram:
		token, chat := strings.TrimSpace(r.PostFormValue("token")), strings.TrimSpace(r.PostFormValue("chat_id"))
		if !strings.Contains(token, ":") || !chatIDRe.MatchString(chat) {
			redirectError(rw, r, channelsPage, "Please enter the bot token (from @BotFather) and the chat ID (a number, or @channelname).")
			return
		}
		var err error
		if c.Config.TokenEnc, err = w.s.secrets.Encrypt(token); err != nil {
			redirectError(rw, r, channelsPage, err.Error())
			return
		}
		c.Config.ChatID = chat
	default:
		redirectError(rw, r, channelsPage, "Unknown channel type.")
		return
	}
	if err := w.s.store.CreateChannel(ctx, &c); err != nil {
		redirectError(rw, r, channelsPage, err.Error())
		return
	}
	w.auditChannel(r, c, "channel.created")
	redirectFlash(rw, r, channelsPage, "Channel "+c.Name+" added. Use Test to check it.")
}

// handleChannelAction enables, disables, tests or deletes a channel.
func (w *webUI) handleChannelAction(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	acc := accessFrom(ctx)
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	c, err := w.s.store.ChannelByID(ctx, id)
	if err != nil || c.AreaID == 0 && !acc.Super || c.AreaID != 0 && !acc.sees(c.AreaID) {
		http.NotFound(rw, r)
		return
	}
	switch r.PathValue("action") {
	case "enable", "disable":
		on := r.PathValue("action") == "enable"
		_ = w.s.store.SetChannelEnabled(ctx, c.ID, on)
		w.auditChannel(r, *c, "channel."+r.PathValue("action")+"d")
		redirectFlash(rw, r, channelsPage, fmt.Sprintf("Channel %s %sd.", c.Name, r.PathValue("action")))
	case "weekly-on", "weekly-off":
		on := r.PathValue("action") == "weekly-on"
		_ = w.s.store.SetChannelWeekly(ctx, c.ID, on)
		w.auditChannel(r, *c, "channel."+r.PathValue("action"))
		redirectFlash(rw, r, channelsPage, fmt.Sprintf("Weekly summary for %s turned %s.", c.Name, strings.TrimPrefix(r.PathValue("action"), "weekly-")))
	case "delete":
		_ = w.s.store.DeleteChannel(ctx, c.ID)
		w.auditChannel(r, *c, "channel.deleted")
		redirectFlash(rw, r, channelsPage, "Channel "+c.Name+" deleted.")
	case "test":
		now := time.Now()
		msg := channelMessage{Event: "test", Instance: w.s.generalSettings(ctx).InstanceName, SentAt: now.UTC(),
			Text: "Test message from your Inventory server. If you can read this, alerts will be delivered to this channel."}
		err := w.s.sendChannel(ctx, *c, msg)
		_ = w.s.store.SetChannelResult(ctx, c.ID, err, now)
		if err != nil {
			redirectError(rw, r, channelsPage, "Test of "+c.Name+" failed: "+err.Error())
			return
		}
		redirectFlash(rw, r, channelsPage, "Test message sent to "+c.Name+".")
	default:
		http.NotFound(rw, r)
	}
}

func (w *webUI) auditChannel(r *http.Request, c store.Channel, action string) {
	details := fmt.Sprintf("%s (%s)", c.Name, c.Kind)
	if c.AreaID == 0 {
		w.s.store.Audit(r.Context(), actor(r), action, "global: "+details)
		return
	}
	w.s.auditArea(r, c.AreaID, action, details)
}
