package server

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
)

// Mail is a notification with a plain text and an HTML body.
type Mail struct {
	Subject string
	Text    string
	HTML    string // optional
}

// mailAlert is one alert line of a notification mail.
type mailAlert struct {
	Title    string
	Message  string
	Severity string // warning, critical, resolved
	Since    string
	Items    []alertItem
	More     int    // entries left out
	MoreURL  string // where to see them
}

// setList replaces the message by the list form of the alert.
func (m *mailAlert) setList(l *alertList, deviceURL string) {
	m.Message, m.Items = l.Lead, l.Items
	if len(m.Items) > mailListItems {
		m.Items, m.More = m.Items[:mailListItems], len(m.Items)-mailListItems
		if deviceURL != "" && l.Tab != "" {
			m.MoreURL = deviceURL + "?tab=" + l.Tab
		}
	}
	switch {
	case len(m.Items) > 0:
		m.Message += ":"
	case !strings.HasSuffix(m.Message, "."):
		m.Message += "."
	}
	if l.Total != "" {
		m.Since = l.Total + " · alert open " + m.Since
	}
}

// text is the alert in the plain text part.
func (m mailAlert) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "* [%s] %s\n  %s\n", strings.ToUpper(m.Severity), m.Title, m.Message)
	for _, it := range m.Items {
		fmt.Fprintf(&b, "  - %s\n", it.Name)
		for _, l := range []string{it.Info, it.Code} {
			if l != "" {
				fmt.Fprintf(&b, "    %s\n", l)
			}
		}
	}
	if m.More > 0 {
		fmt.Fprintf(&b, "  +%d more\n", m.More)
	}
	fmt.Fprintf(&b, "  %s\n", m.Since)
	return b.String()
}

type mailSection struct {
	Title  string
	Alerts []mailAlert
}

// mailList is a plain list below the alerts, one line per entry.
type mailList struct {
	Title   string
	Lead    string // optional
	Items   []mailListItem
	More    int    // entries left out
	MoreURL string // where to see them
}

type mailListItem struct {
	Name string
	Info string // short, on the right
	Text string // longer, below the name
}

// InfoParts are the parts of the info that must not wrap.
func (it mailListItem) InfoParts() []string {
	return strings.Split(strings.ReplaceAll(it.Info, " · ", " ·\n"), "\n")
}

// text is the list in the plain text part.
func (l mailList) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", l.Title)
	if l.Lead != "" {
		fmt.Fprintf(&b, "%s\n", l.Lead)
	}
	for _, it := range l.Items {
		fmt.Fprintf(&b, "  - %s: %s%s\n", it.Name, it.Info, it.Text)
	}
	if l.More > 0 {
		fmt.Fprintf(&b, "  +%d more\n", l.More)
	}
	return b.String()
}

type mailData struct {
	Instance string
	Heading  string
	Severity string // critical, warning, resolved: colour of the heading
	Device   string
	Rows     [][2]string // label, value
	Sections []mailSection
	Lists    []mailList // below the alerts
	URL      string
	// ButtonText labels the link to URL (default "Open device in Inventory").
	ButtonText string
	// Footer replaces the default footer line.
	Footer string
}

// Mail clients ignore most CSS: layout tables and inline styles only. The
// dark colours apply in clients that support prefers-color-scheme.
var alertMailTmpl = template.Must(template.New("mail").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="supported-color-schemes" content="light dark">
<title>{{.Heading}}</title>
<style>
@media (prefers-color-scheme: dark) {
  .bg { background: #0f141b !important; }
  .card { background: #171d26 !important; border-color: #2a3441 !important; }
  .text { color: #e5e9f0 !important; }
  .muted { color: #96a0b0 !important; }
  .box { background: #1e2631 !important; }
  .row { border-top-color: #2a3441 !important; border-right-color: #2a3441 !important; border-bottom-color: #2a3441 !important; }
  .item { border-top-color: #2a3441 !important; }
  .link { color: #7aa2ff !important; }
}
</style>
</head>
<body class="bg" style="margin:0;padding:0;background:#f5f6f8;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" class="bg" style="background:#f5f6f8;">
<tr><td align="center" style="padding:24px 12px;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:600px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <tr><td class="muted" style="padding:0 4px 10px;font-size:13px;color:#677284;font-weight:600;">{{.Instance}}</td></tr>
  <tr><td class="card" style="background:#ffffff;border:1px solid #dfe3ea;border-radius:10px;overflow:hidden;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
      <tr><td style="height:5px;line-height:5px;font-size:0;background:{{if eq .Severity "critical"}}#b91c1c{{else if eq .Severity "warning"}}#d97706{{else}}#15803d{{end}};">&nbsp;</td></tr>
      <tr><td style="padding:22px 24px 6px;">
        <div class="text" style="font-size:20px;line-height:1.3;font-weight:700;color:#1c2330;">{{.Heading}}</div>
        <div class="text" style="font-size:16px;line-height:1.4;color:#1c2330;margin-top:4px;">{{.Device}}</div>
      </td></tr>
      {{if .Rows}}<tr><td style="padding:12px 24px 4px;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" class="box" style="background:#f0f2f5;border-radius:8px;">
          {{range .Rows}}<tr><td class="muted" style="padding:6px 12px;font-size:13px;color:#677284;width:90px;vertical-align:top;">{{index . 0}}</td><td class="text" style="padding:6px 12px;font-size:13px;color:#1c2330;">{{index . 1}}</td></tr>{{end}}
        </table>
      </td></tr>{{end}}
      {{range .Sections}}
      <tr><td style="padding:18px 24px 2px;">
        <div class="muted" style="font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:#677284;">{{.Title}}</div>
      </td></tr>
      {{range .Alerts}}
      <tr><td style="padding:8px 24px 0;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" class="row" style="border:1px solid #dfe3ea;border-left:4px solid {{if eq .Severity "critical"}}#b91c1c{{else if eq .Severity "warning"}}#d97706{{else}}#15803d{{end}};border-radius:6px;">
          <tr><td style="padding:10px 12px;">
            <span style="display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;{{if eq .Severity "critical"}}background:#fee2e2;color:#b91c1c;{{else if eq .Severity "warning"}}background:#fef3c7;color:#a16207;{{else}}background:#dcfce7;color:#15803d;{{end}}">{{.Severity}}</span>
            <span class="text" style="font-size:15px;font-weight:600;color:#1c2330;padding-left:6px;">{{.Title}}</span>
            <div class="text" style="font-size:14px;line-height:1.45;color:#1c2330;margin-top:6px;word-break:break-word;">{{.Message}}</div>
            {{if .Items}}<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-top:6px;">
              {{range .Items}}<tr><td class="item" style="padding:8px 0;border-top:1px solid #dfe3ea;">
                <div class="text" style="font-size:14px;line-height:1.4;font-weight:600;color:#1c2330;word-break:break-word;">{{.Name}}</div>
                {{if .Info}}<div class="muted" style="font-size:12px;line-height:1.45;color:#677284;margin-top:1px;word-break:break-word;">{{.Info}}</div>{{end}}
                {{if .Code}}<div class="muted" style="font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px;line-height:1.45;color:#677284;margin-top:3px;word-break:break-all;">{{.Code}}</div>{{end}}
              </td></tr>{{end}}
            </table>{{end}}
            {{if .More}}<div class="text" style="font-size:13px;color:#1c2330;margin:2px 0 6px;">{{if .MoreURL}}<a class="link" href="{{.MoreURL}}" style="color:#2563eb;">+{{.More}} more</a>{{else}}+{{.More}} more{{end}}</div>{{end}}
            <div class="muted" style="font-size:12px;color:#677284;margin-top:4px;">{{.Since}}</div>
          </td></tr>
        </table>
      </td></tr>
      {{end}}{{end}}
      {{range .Lists}}
      <tr><td style="padding:22px 24px 0;">
        <div class="muted" style="font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:#677284;">{{.Title}}</div>
        {{if .Lead}}<div class="text" style="font-size:14px;line-height:1.45;color:#1c2330;margin-top:4px;">{{.Lead}}</div>{{end}}
        <div style="height:6px;line-height:6px;font-size:0;">&nbsp;</div>
        {{/* One table per entry: a long name must not squeeze the others. */}}
        {{range .Items}}<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr><td class="text item" style="padding:6px 8px 6px 0;border-top:1px solid #dfe3ea;font-size:14px;line-height:1.4;font-weight:600;color:#1c2330;overflow-wrap:break-word;">{{.Name}}{{if .Text}}<div class="muted" style="font-size:12px;line-height:1.45;font-weight:400;color:#677284;margin-top:1px;word-break:break-word;">{{.Text}}</div>{{end}}</td>{{if .Info}}<td class="muted item" align="right" style="padding:6px 0;border-top:1px solid #dfe3ea;font-size:12px;line-height:1.4;color:#677284;">{{range $i, $p := .InfoParts}}{{if $i}} {{end}}<span style="white-space:nowrap;">{{$p}}</span>{{end}}</td>{{end}}</tr></table>
        {{end}}
        {{if .More}}<div class="text" style="font-size:13px;color:#1c2330;margin-top:2px;">{{if .MoreURL}}<a class="link" href="{{.MoreURL}}" style="color:#2563eb;">+{{.More}} more</a>{{else}}+{{.More}} more{{end}}</div>{{end}}
      </td></tr>
      {{end}}
      {{if .URL}}
      <tr><td style="padding:22px 24px 4px;">
        <a href="{{.URL}}" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:10px 18px;border-radius:6px;">{{or .ButtonText "Open device in Inventory"}}</a>
      </td></tr>
      {{end}}
      <tr><td style="padding:18px 24px 22px;"></td></tr>
    </table>
  </td></tr>
  <tr><td class="muted" style="padding:12px 4px;font-size:12px;color:#677284;text-align:center;">{{or .Footer "Sent by Inventory – read-only monitoring. Notification settings are managed in the Inventory web UI."}}</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
`))

func renderMailHTML(d mailData) string {
	var buf bytes.Buffer
	if err := alertMailTmpl.Execute(&buf, d); err != nil {
		return ""
	}
	return buf.String()
}
