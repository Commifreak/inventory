package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// TestChannels: alerts go to enabled webhooks and Telegram chats of the
// device's scope, filtered by severity; delivery marks them notified even
// without SMTP.
func TestChannels(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	var mu sync.Mutex
	type hit struct {
		path string
		sig  string
		body []byte
	}
	var hits []hit
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits = append(hits, hit{r.URL.Path, r.Header.Get("X-Inventory-Signature"), b})
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/bot") {
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer recv.Close()
	telegramAPI = recv.URL
	defer func() { telegramAPI = "https://api.telegram.org" }()

	other, _ := s.store.CreateArea(ctx, "Other", "")
	secret, _ := s.secrets.Encrypt("s3cret")
	token, _ := s.secrets.Encrypt("123:ABC")
	for _, c := range []store.Channel{
		{Name: "hook", Kind: store.ChannelWebhook, Config: store.ChannelConfig{URL: recv.URL + "/hook", SecretEnc: secret}, MinSeverity: SevWarning, Enabled: true},
		{Name: "crit", Kind: store.ChannelWebhook, Config: store.ChannelConfig{URL: recv.URL + "/crit"}, MinSeverity: SevCritical, Enabled: true},
		{Name: "tg", Kind: store.ChannelTelegram, Config: store.ChannelConfig{TokenEnc: token, ChatID: "-100"}, MinSeverity: SevWarning, Enabled: true},
		{Name: "other area", AreaID: other.ID, Kind: store.ChannelWebhook, Config: store.ChannelConfig{URL: recv.URL + "/other"}, MinSeverity: SevWarning, Enabled: true},
		{Name: "off", Kind: store.ChannelWebhook, Config: store.ChannelConfig{URL: recv.URL + "/off"}, MinSeverity: SevWarning},
	} {
		if err := s.store.CreateChannel(ctx, &c); err != nil {
			t.Fatal(err)
		}
	}
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-ANNA", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, sampleReport(time.Now()), nil)
	s.runAlerts(ctx, nil)

	byPath := map[string]hit{}
	for _, h := range hits {
		byPath[h.path] = h
	}
	hook, ok := byPath["/hook"]
	if !ok {
		t.Fatalf("webhook not called: %v", hits)
	}
	var msg channelMessage
	if err := json.Unmarshal(hook.body, &msg); err != nil || msg.Event != "alerts" || msg.Device == nil || msg.Device.Name != "PC-ANNA" || len(msg.Alerts) == 0 {
		t.Fatalf("webhook body: %s", hook.body)
	}
	m := hmac.New(sha256.New, []byte("s3cret"))
	m.Write(hook.body)
	if hook.sig != "sha256="+hex.EncodeToString(m.Sum(nil)) {
		t.Error("webhook signature wrong")
	}
	if crit, ok := byPath["/crit"]; ok {
		var cm channelMessage
		_ = json.Unmarshal(crit.body, &cm)
		for _, a := range cm.Alerts {
			if a.Severity != SevCritical {
				t.Errorf("critical-only channel got %s", a.Severity)
			}
		}
	}
	if _, ok := byPath["/other"]; ok {
		t.Error("channel of another area notified")
	}
	if _, ok := byPath["/off"]; ok {
		t.Error("disabled channel notified")
	}
	if _, ok := byPath["/bot123:ABC/sendMessage"]; !ok {
		t.Errorf("Telegram not called: %v", hits)
	} else if form, _ := url.ParseQuery(string(byPath["/bot123:ABC/sendMessage"].body)); form.Get("chat_id") != "-100" || !strings.Contains(form.Get("text"), "PC-ANNA") {
		t.Errorf("Telegram message: %v", form)
	}
	open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID)
	for _, a := range open {
		if a.LastNotifiedAt.IsZero() {
			t.Errorf("alert %s not marked notified", a.Rule)
		}
	}
	// No duplicate deliveries on the next run.
	n := len(hits)
	s.runAlerts(ctx, nil)
	if len(hits) != n {
		t.Errorf("channels notified again: %d → %d", n, len(hits))
	}
}

func TestTelegramText(t *testing.T) {
	msg := channelMessage{Instance: "Inv <1>", Device: &channelDevice{Name: "PC & co", URL: "https://x/devices/d1"},
		Alerts: []channelAlert{{State: "opened", Title: "Disk", Severity: SevCritical, Message: strings.Repeat("x", 2000)}}}
	for range 20 {
		msg.Alerts = append(msg.Alerts, msg.Alerts[0])
	}
	txt := telegramText(msg)
	if len(txt) > 4096 || !strings.Contains(txt, "PC &amp; co") || !strings.Contains(txt, "Inv &lt;1&gt;") || !strings.Contains(txt, "more") || !strings.Contains(txt, `<a href="https://x/devices/d1">`) {
		t.Errorf("telegram text (%d): %.300s", len(txt), txt)
	}
}
