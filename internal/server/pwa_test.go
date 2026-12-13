package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestManifest: the web app manifest is public (browsers fetch it without
// cookies), names the instance and points to icons that exist; every page
// links it.
func TestManifest(t *testing.T) {
	_, ts, _ := newTestServer(t)
	resp, err := http.Get(ts.URL + "/manifest.webmanifest")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/manifest+json") {
		t.Fatalf("manifest: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var m struct {
		Name, StartURL, Display string
		Icons                   []struct{ Src, Purpose string }
	}
	b, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(b, &m); err != nil || m.Name == "" || m.Display != "standalone" || len(m.Icons) != 3 {
		t.Fatalf("manifest: %s (%v)", b, err)
	}
	for _, ic := range append(m.Icons, struct{ Src, Purpose string }{Src: "/static/apple-touch-icon.png"}) {
		r, err := http.Get(ts.URL + ic.Src)
		if err != nil || r.StatusCode != 200 || r.Header.Get("Content-Type") != "image/png" {
			t.Errorf("icon %s: %v %v", ic.Src, r, err)
		}
		if r != nil {
			r.Body.Close()
		}
	}
	r, _ := http.Get(ts.URL + "/login")
	page, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(page), `<link rel="manifest" href="/manifest.webmanifest">`) || !strings.Contains(string(page), `apple-touch-icon`) {
		t.Error("login page does not link the manifest")
	}
	if strings.Contains(string(page), `id="installhint"`) {
		t.Error("install hint on the login page")
	}
}
