package agent

import (
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/commifreak/inventory/internal/protocol"
)

type evtXML struct {
	Events []struct {
		System struct {
			Provider struct {
				Name string `xml:"Name,attr"`
			} `xml:"Provider"`
			EventID     int `xml:"EventID"`
			TimeCreated struct {
				SystemTime string `xml:"SystemTime,attr"`
			} `xml:"TimeCreated"`
			EventRecordID int64 `xml:"EventRecordID"`
			Security      struct {
				UserID string `xml:"UserID,attr"`
			} `xml:"Security"`
		} `xml:"System"`
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
		Message string `xml:"RenderingInfo>Message"`
	} `xml:"Event"`
}

// ParseWindowsEvents converts wevtutil RenderedXml output.
func ParseWindowsEvents(out string) ([]protocol.CriticalEvent, error) {
	var x evtXML
	if err := decodeEvtXML(out, &x); err != nil {
		return nil, err
	}
	var evs []protocol.CriticalEvent
	for _, e := range x.Events {
		t, _ := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
		kind := protocol.EventDiskError
		prov := e.System.Provider.Name
		key := "evt|" + strconv.FormatInt(e.System.EventRecordID, 10)
		switch {
		case e.System.EventID == 1001 && (prov == "BugCheck" || strings.Contains(prov, "SystemErrorReporting")):
			kind = protocol.EventBluescreen
		case prov == "Display" && e.System.EventID == 4101:
			// "Display driver … stopped responding and has successfully recovered" (TDR).
			kind = protocol.EventGPUError
		case prov == "Windows Error Reporting" && e.System.EventID == 1001:
			// Application log: only graphics LiveKernelEvents.
			code := liveKernelCode(e.Data)
			if !gpuLiveKernelCodes[code] {
				continue
			}
			drv := ""
			if len(e.Data) > 0 {
				drv = e.Data[0].Value // bucket, e.g. "LKD_0x141_Tdr:6_IMAGE_amdkmdag.sys_…"
			}
			evs = append(evs, protocol.CriticalEvent{Kind: protocol.EventGPUError, Time: t, Source: prov, EventID: 1001,
				Message: truncateStr(fmt.Sprintf("Graphics driver hang (LiveKernelEvent %s: %s)%s", code, gpuLiveKernelNames[code], imageName(drv)), 1000),
				Key:     "app|" + strconv.FormatInt(e.System.EventRecordID, 10)})
			continue
		}
		msg := strings.TrimSpace(e.Message)
		if msg == "" {
			var parts []string
			for _, d := range e.Data {
				if d.Value != "" {
					parts = append(parts, d.Value)
				}
			}
			msg = strings.Join(parts, " | ")
		}
		dev := ""
		if kind == protocol.EventDiskError {
			for _, d := range e.Data {
				if strings.HasPrefix(d.Value, `\Device\Harddisk`) {
					dev = d.Value
				}
			}
		}
		if kind == protocol.EventGPUError && len(e.Data) > 0 {
			dev = e.Data[0].Value // driver, e.g. amdkmdag, nvlddmkm
		}
		evs = append(evs, protocol.CriticalEvent{Kind: kind, Time: t, Source: prov, EventID: e.System.EventID, Device: dev,
			Message: truncateStr(msg, 1000), Key: key})
	}
	return groupGPUEvents(evs), nil
}

// recordNo is the event record number of a key ("app|66" → 66).
func recordNo(key string) int64 {
	_, n, _ := strings.Cut(key, "|")
	v, _ := strconv.ParseInt(n, 10, 64)
	return v
}

// groupGPUEvents merges graphics events of the same driver/report type
// within a minute into one ("(+N similar)"): WER processes queued
// LiveKernelEvent reports in a burst, often at the next start, and a
// hanging GPU can be reset several times in a row.
func groupGPUEvents(evs []protocol.CriticalEvent) []protocol.CriticalEvent {
	type grp struct {
		idx, count int
	}
	groups := map[string]*grp{}
	var out []protocol.CriticalEvent
	for _, e := range evs {
		if e.Kind != protocol.EventGPUError {
			out = append(out, e)
			continue
		}
		k := fmt.Sprintf("%s|%d|%s|%d", e.Source, e.EventID, e.Device, e.Time.Unix()/60)
		if e.Source == "Windows Error Reporting" {
			k = fmt.Sprintf("%s|%s|%d", e.Source, e.Message, e.Time.Unix()/60)
		}
		if g, ok := groups[k]; ok {
			g.count++
			cur := out[g.idx]
			if e.Time.Before(cur.Time) || (e.Time.Equal(cur.Time) && recordNo(e.Key) < recordNo(cur.Key)) { // keep the earliest record
				out[g.idx].Time, out[g.idx].Key = e.Time, e.Key
			}
			continue
		}
		groups[k] = &grp{idx: len(out), count: 1}
		out = append(out, e)
	}
	for _, g := range groups {
		if g.count > 1 {
			out[g.idx].Message += fmt.Sprintf(" (+%d similar)", g.count-1)
		}
	}
	return out
}

// Graphics LiveKernelEvents (WER, Application log): the GPU stopped
// responding and Windows reset it.
var (
	gpuLiveKernelCodes = map[string]bool{"117": true, "141": true}
	gpuLiveKernelNames = map[string]string{"117": "video TDR timeout", "141": "video engine timeout"}
	lkdImageRe         = regexp.MustCompile(`(?i)IMAGE_([\w.-]+\.sys)`)
)

// liveKernelCode returns P1 of a WER "LiveKernelEvent" report ("141"), or
// "" for other reports. The unnamed data fields are bucket, bucket type,
// event name, response, CAB ID, then P1.
func liveKernelCode(data []struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}) string {
	for i, d := range data {
		if strings.TrimSpace(d.Value) == "LiveKernelEvent" && i+3 < len(data) {
			return strings.ToLower(strings.TrimSpace(data[i+3].Value))
		}
	}
	return ""
}

func imageName(bucket string) string {
	if m := lkdImageRe.FindStringSubmatch(bucket); m != nil {
		return " in " + m[1]
	}
	return ""
}

// decodeEvtXML parses the concatenated <Event> elements of wevtutil.
func decodeEvtXML(out string, x *evtXML) error {
	dec := xml.NewDecoder(strings.NewReader("<Events>" + out + "</Events>"))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(x); err != nil {
		return fmt.Errorf("parse events: %w", err)
	}
	return nil
}

// decodeUTF16 decodes little endian UTF-16 (with or without BOM). Input that
// is not UTF-16 is returned unchanged.
func decodeUTF16(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
	} else if len(b) < 2 || b[1] != 0 {
		return string(b)
	}
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}
