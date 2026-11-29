package server

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

func TestAlertMail(t *testing.T) {
	s, _, _ := newTestServer(t)
	s.cfg.BaseURL = "https://inventory.example.com"
	ctx := t.Context()
	d := &store.Device{ID: "dev1", Hostname: "PC-01", OSName: "Windows 11 Pro", LastSeenAt: time.Now()}
	opened := []store.Alert{{Rule: "firewall_off", Severity: SevWarning, Message: "Firewall is off: <Public>.", OpenedAt: time.Now()}}
	resolved := []store.Alert{{Rule: "disk_space", Severity: SevCritical, Message: "Volume C: only 2% free.", OpenedAt: time.Now().Add(-time.Hour)}}
	m := s.alertMail(ctx, d, alertChanges{opened: opened, resolved: resolved})
	if !strings.Contains(m.Subject, "WARNING: PC-01: Firewall disabled") {
		t.Errorf("subject: %s", m.Subject)
	}
	if !strings.Contains(m.HTML, "Firewall is off: &lt;Public&gt;.") || !strings.Contains(m.HTML, "https://inventory.example.com/devices/dev1") ||
		!strings.Contains(m.HTML, "New alert, 1 resolved") || !strings.Contains(m.Text, "Volume C: only 2% free.") {
		t.Errorf("mail content incomplete:\n%s", m.Text)
	}
	if out := os.Getenv("MAIL_HTML"); out != "" {
		_ = os.WriteFile(out, []byte(m.HTML), 0o644)
	}

	// MIME structure: multipart/alternative with text and HTML.
	raw := buildMessage(&mail.Address{Address: "inv@example.com"}, []string{"a@example.com"}, m)
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("content type %q %v", mt, err)
	}
	r := multipart.NewReader(msg.Body, params["boundary"])
	var types []string
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(p) // quoted-printable is decoded by the reader
		types = append(types, p.Header.Get("Content-Type"))
		if strings.HasPrefix(p.Header.Get("Content-Type"), "text/html") && !strings.Contains(string(body), "Open device in Inventory") {
			t.Error("HTML part not decoded correctly")
		}
	}
	if len(types) != 2 || !strings.HasPrefix(types[0], "text/plain") || !strings.HasPrefix(types[1], "text/html") {
		t.Errorf("parts: %v", types)
	}
	// Without HTML: a single text part.
	raw = buildMessage(&mail.Address{Address: "inv@example.com"}, []string{"a@example.com"}, Mail{Subject: "x", Text: "hello"})
	if msg, _ := mail.ReadMessage(bytes.NewReader(raw)); !strings.HasPrefix(msg.Header.Get("Content-Type"), "text/plain") {
		t.Errorf("plain mail: %s", msg.Header.Get("Content-Type"))
	}
}

func TestSplitIPs(t *testing.T) {
	addrs := func(es []ipEntry) string {
		var out []string
		for _, e := range es {
			out = append(out, e.Addr+strings.Join(append([]string{""}, e.Labels...), " "))
		}
		return strings.Join(out, ",")
	}
	// Older agents without AddrInfo: /64 first.
	l := splitIPs(protocol.NetAdapter{IPs: []string{"fe80::1/64", "2003:f1::d9c0/128", "2003:f1::a/128", "192.168.5.2/24", "fdbc::1/64", "2003:f1::5dcb/64", "2003:f1:1::9c07/64", "2003:f1::b/128"}})
	if addrs(l.Main) != "192.168.5.2/24,2003:f1::5dcb/64,2003:f1:1::9c07/64" || len(l.More) != 5 || l.More[len(l.More)-1].Addr != "fe80::1/64" || l.More[3].Labels[0] != "ULA" {
		t.Errorf("main %v more %v", addrs(l.Main), addrs(l.More))
	}
	if l := splitIPs(protocol.NetAdapter{IPs: []string{"10.0.0.2/24", "2001:db8::1/64", "2001:db8::2/64", "fe80::1/64"}}); len(l.More) != 0 || len(l.Main) != 4 {
		t.Errorf("single extra address collapsed: %+v", l)
	}
	// With AddrInfo (Windows: the temporary address is a /128).
	l = splitIPs(protocol.NetAdapter{IPs: []string{"192.168.178.172/24", "fe80::ba74:6402:4f1d:8cb6/64", "2003:cf:f71f:8b00:7c6a:f6e9:d72b:5089/128", "2003:cf:f71f:8b00:914a:9b4c:89e:35f4/64"},
		AddrInfo: map[string]protocol.AddrInfo{"2003:cf:f71f:8b00:7c6a:f6e9:d72b:5089": {Origin: "temporary"}, "2003:cf:f71f:8b00:914a:9b4c:89e:35f4": {Origin: "stable"}}})
	if got := addrs(l.Main) + "|" + addrs(l.More); got != "192.168.178.172/24,2003:cf:f71f:8b00:914a:9b4c:89e:35f4/64 stable,2003:cf:f71f:8b00:7c6a:f6e9:d72b:5089/128 temporary,fe80::ba74:6402:4f1d:8cb6/64 link-local|" {
		t.Errorf("labels: %s", got)
	}
}
