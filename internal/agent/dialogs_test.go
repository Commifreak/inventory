package agent

import (
	"strings"
	"testing"
)

func TestDialogTexts(t *testing.T) {
	en := dialogTexts["en"]
	for lang, texts := range dialogTexts {
		if len(texts) != len(en) {
			t.Errorf("%s has %d texts, English has %d", lang, len(texts), len(en))
		}
		for k, s := range en {
			tr, ok := texts[k]
			if !ok {
				t.Errorf("%s: text %d missing", lang, k)
				continue
			}
			if strings.Count(tr, "%s") != strings.Count(s, "%s") {
				t.Errorf("%s: text %d has other placeholders than English", lang, k)
			}
		}
	}
	got := dialogMsg("de", dlgInstalled, "1.2.3", "https://inventory.example")
	if !strings.Contains(got, "1.2.3") || !strings.Contains(got, "https://inventory.example") || !strings.Contains(got, "erfolgreich") {
		t.Errorf("unexpected text: %q", got)
	}
	if dialogMsg("fr", dlgRemoved) != en[dlgRemoved] {
		t.Error("unknown language must fall back to English")
	}
}

func TestDialogLanguage(t *testing.T) {
	for id, want := range map[uint16]string{0x0407: "de", 0x0c07: "de", 0x0807: "de", 0x0409: "en", 0x040c: "en", 0: "en"} {
		if got := dialogLanguage(id); got != want {
			t.Errorf("dialogLanguage(%#x) = %s, want %s", id, got, want)
		}
	}
}
