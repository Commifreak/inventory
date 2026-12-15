package server

import (
	"fmt"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// secCell is one cell of the security view: a status (ok, warning,
// critical, unknown; "" = does not apply) and a short text.
type secCell struct {
	Status string
	Text   string
}

// SecurityRow is a device's line in the security view of the device list.
type SecurityRow struct {
	SecureBoot, Encryption, Firewall, Antivirus, TPM, Support, Updates secCell
}

// securityRow summarises the security state of a device from its system
// and updates snapshots.
func (s *Server) securityRow(d store.Device, snaps map[string]*store.Snapshot, now time.Time) *SecurityRow {
	row := &SecurityRow{}
	unknown := secCell{Status: stUnknown, Text: "?"}
	row.SecureBoot, row.Encryption, row.Firewall, row.Antivirus, row.TPM, row.Support, row.Updates = unknown, unknown, unknown, unknown, unknown, unknown, unknown
	if up, ok := decodeSnap[protocol.UpdatesData](snaps, protocol.CollectUpdates); ok && up.SearchError == "" {
		row.Updates = secCell{Status: stOK, Text: "none"}
		if up.SecurityCount > 0 {
			row.Updates = secCell{Status: stWarning, Text: fmt.Sprintf("%d pending", up.SecurityCount)}
		}
	}
	sys, ok := decodeSnap[protocol.SystemInfo](snaps, protocol.CollectSystem)
	if !ok {
		return row
	}
	windows := d.OS == protocol.OSWindows
	sec := sys.Security

	switch sb := sec.SecureBoot; {
	case sb == nil:
	case !sb.Supported:
		row.SecureBoot = secCell{Text: "not available"}
	case !sb.Enabled:
		row.SecureBoot = secCell{Status: stWarning, Text: "off"}
	case sb.NoKeys:
		row.SecureBoot = secCell{Status: stWarning, Text: "no keys"}
	case windows && sb.DBHasWindowsUEFICA2023 != nil && !*sb.DBHasWindowsUEFICA2023:
		row.SecureBoot = secCell{Status: stWarning, Text: "2023 certificate missing"}
	case windows && sb.BootManager2023 != nil && !*sb.BootManager2023:
		row.SecureBoot = secCell{Status: stWarning, Text: "2011 boot manager"}
	default:
		row.SecureBoot = secCell{Status: stOK, Text: "on"}
	}

	for _, v := range sys.Volumes {
		if !v.System {
			continue
		}
		switch {
		case v.Encrypted == nil:
		case *v.Encrypted:
			row.Encryption = secCell{Status: stOK, Text: encryptionName(v.Encryption)}
		default:
			row.Encryption = secCell{Status: stWarning, Text: "off"}
		}
		break
	}

	if fw := sec.Firewall; len(fw) > 0 {
		off, activeOff := 0, false
		for _, p := range fw {
			if !p.Enabled {
				off++
				activeOff = activeOff || p.Active
			}
		}
		switch {
		case off == len(fw) || activeOff:
			row.Firewall = secCell{Status: stCritical, Text: "off"}
		case off > 0:
			row.Firewall = secCell{Status: stWarning, Text: fmt.Sprintf("%d of %d profiles off", off, len(fw))}
		default:
			row.Firewall = secCell{Status: stOK, Text: "on"}
		}
	} else if !windows {
		row.Firewall = secCell{Text: "not collected"}
	}

	switch df := sec.Defender; {
	case df != nil && df.Present && df.AntivirusEnabled && df.RealTimeProtection && !strings.Contains(strings.ToLower(df.RunningMode), "passive"):
		row.Antivirus = secCell{Status: stOK, Text: "Defender"}
		if df.SignatureAgeDays > 7 {
			row.Antivirus = secCell{Status: stWarning, Text: fmt.Sprintf("Defender, signatures %d days old", df.SignatureAgeDays)}
		}
	case len(sec.Antivirus) > 0:
		row.Antivirus = secCell{Status: stCritical, Text: "off"}
		for _, av := range sec.Antivirus {
			if av.Enabled && !av.Defender {
				row.Antivirus = secCell{Status: stOK, Text: av.Name}
				if !av.UpToDate {
					row.Antivirus.Status = stWarning
					row.Antivirus.Text += ", not up to date"
				}
				break
			}
		}
	case df != nil && df.Present:
		row.Antivirus = secCell{Status: stCritical, Text: "off"}
	case !windows:
		row.Antivirus = secCell{Text: "not collected"}
	}

	if tpm := sec.TPM; tpm == nil && !windows {
		row.TPM = secCell{Text: "not collected"}
	} else if tpm != nil {
		switch {
		case tpm.Present:
			row.TPM = secCell{Status: stOK, Text: cmpOr(tpm.Version, "present")}
		case windows:
			row.TPM = secCell{Status: stWarning, Text: "none"}
		default:
			row.TPM = secCell{Text: "none"}
		}
	}

	if info, known := s.eol.Lookup(sys.OS); known {
		switch {
		case info.IsEOL:
			row.Support = secCell{Status: stCritical, Text: "ended"}
		case info.EOL.IsZero():
			row.Support = secCell{Status: stOK, Text: "supported"}
		case info.EOL.Before(now.AddDate(0, 3, 0)):
			row.Support = secCell{Status: stWarning, Text: "until " + fmtDate(info.EOL)}
		default:
			row.Support = secCell{Status: stOK, Text: "until " + fmtDate(info.EOL)}
		}
	}
	return row
}

// encryptionName shortens "BitLocker (on)" to "BitLocker".
func encryptionName(s string) string {
	if i := strings.Index(s, " ("); i > 0 {
		s = s[:i]
	}
	return cmpOr(s, "on")
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
