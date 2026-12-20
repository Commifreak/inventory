package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// Security change detection: items ever seen per device are remembered
// (seen_items); items that show up later become events, which the event
// based alert rules (admin_added, autostart_added, defender_exclusion_added,
// software_installed)
// pick up. The first report only records the baseline.

func (s *Server) addChangeEvents(ctx context.Context, tx *sql.Tx, deviceID, seenKind, eventKind string, items []string, describe func(string) string, at, now time.Time) error {
	added, err := s.store.MarkSeen(ctx, tx, deviceID, seenKind, items, now)
	if err != nil {
		return err
	}
	for _, it := range added {
		sum := sha256.Sum256([]byte(it))
		if _, err := s.store.AddEvent(ctx, tx, store.Event{DeviceID: deviceID, Key: eventKind + "|" + hex.EncodeToString(sum[:16]), Kind: eventKind,
			Time: at, Source: "inventory", Message: truncate(describe(it), 4000), ReceivedAt: now}); err != nil {
			return err
		}
	}
	return nil
}

// systemChanges handles local administrators, Defender exclusions and
// Defender detections of a system report.
func (s *Server) systemChanges(ctx context.Context, tx *sql.Tx, deviceID string, v protocol.SystemInfo, at, now time.Time) error {
	// An empty list means the query failed - never a baseline.
	if len(v.Users.Admins) > 0 {
		if err := s.addChangeEvents(ctx, tx, deviceID, "admin", protocol.EventAdminAdded, v.Users.Admins,
			func(a string) string { return "New local administrator: " + a }, at, now); err != nil {
			return err
		}
	}
	df := v.Security.Defender
	if df == nil {
		return nil
	}
	if df.Exclusions != nil { // nil: not readable / old agent
		if err := s.addChangeEvents(ctx, tx, deviceID, "defender_exclusion", protocol.EventDefenderExclusion, df.Exclusions,
			func(e string) string { return "New Microsoft Defender exclusion: " + e }, at, now); err != nil {
			return err
		}
	}
	_, err := s.malwareEvents(ctx, tx, deviceID, df.Detections, at, now)
	return err
}

// malwareEvents stores Defender detections as events (once per detection
// ID); added reports whether one was new.
func (s *Server) malwareEvents(ctx context.Context, tx *sql.Tx, deviceID string, dets []protocol.ThreatDetection, at, now time.Time) (added bool, err error) {
	for _, det := range dets {
		t := det.Time
		if t.IsZero() {
			t = at
		}
		msg := fmt.Sprintf("Microsoft Defender detected %s", det.Threat)
		if det.Severity != "" {
			msg += " (" + det.Severity + ")"
		}
		msg += " – " + det.Status
		if len(det.Resources) > 0 {
			msg += ": " + strings.Join(det.Resources, ", ")
		}
		ok, err := s.store.AddEvent(ctx, tx, store.Event{DeviceID: deviceID, Key: truncate("malware|"+det.ID, 200), Kind: protocol.EventMalware,
			Time: t, Source: "Microsoft Defender", Message: truncate(msg, 4000), ReceivedAt: now})
		if err != nil {
			return added, err
		}
		added = added || ok
	}
	return added, nil
}

// autostartChanges reports new autostart entries that are not part of
// Windows/the OS. RunOnce entries are transient (installers, updates) and
// ignored.
func (s *Server) autostartChanges(ctx context.Context, tx *sql.Tx, deviceID string, v protocol.AutostartData, at, now time.Time) error {
	var keys []string
	byKey := map[string]protocol.AutostartItem{}
	for _, it := range v.Items {
		if it.Vendor || strings.Contains(strings.ToLower(it.Location), "runonce") {
			continue
		}
		k := it.Location + "|" + it.Scope + "|" + it.Name
		keys = append(keys, k)
		byKey[k] = it
	}
	return s.addChangeEvents(ctx, tx, deviceID, "autostart", protocol.EventAutostartAdded, keys, func(k string) string {
		it := byKey[k]
		msg := fmt.Sprintf("New autostart entry: %s (%s", it.Name, it.Location)
		if it.Scope != "" && it.Scope != "machine" {
			msg += ", " + it.Scope
		}
		msg += ")"
		if it.Command != "" {
			msg += " – " + it.Command
		}
		return msg
	}, at, now)
}

var (
	// Version numbers in program names ("7-Zip 23.01 (x64)", "Python 3.12.1",
	// "Java 8 Update 401"): an update must not look like new software.
	softwareVersionRe = regexp.MustCompile(`(?i)\bv?\d+(\.\d+)+\b|\bupdate \d+\b`)
	// Components that installers and Windows Update pull in without the
	// user installing a program: runtimes, redistributables, updates.
	softwareIgnoreRe = regexp.MustCompile(`(?i)redistributable|\bruntime\b|^microsoft \.net|^microsoft asp\.net core|^update for |\(kb\d+\)|^microsoft update health tools`)
	softwareSpaceRe  = regexp.MustCompile(`\s+`)
)

// softwareIdentity is the name a program is recognised by across versions,
// users and architectures; "" for components that never alert.
func softwareIdentity(it protocol.SoftwareItem) string {
	if softwareIgnoreRe.MatchString(it.Name) {
		return ""
	}
	n := it.Name
	if it.Version != "" {
		n = strings.ReplaceAll(n, it.Version, "")
	}
	n = softwareVersionRe.ReplaceAllString(n, "")
	n = strings.NewReplacer("()", "", "( )", "").Replace(n)
	n = strings.Trim(softwareSpaceRe.ReplaceAllString(n, " "), " -–")
	if n == "" {
		return ""
	}
	return it.Source + "|" + strings.ToLower(n)
}

// softwareInstalled reports programs never seen on a Windows or macOS
// device before (registry uninstall entries, macOS apps). Store apps are not
// collected; Homebrew and Linux packages pull in many dependencies and are
// left out.
func (s *Server) softwareInstalled(ctx context.Context, tx *sql.Tx, d *store.Device, v protocol.SoftwareData, at, now time.Time) error {
	if d.OS != "windows" && d.OS != "darwin" {
		return nil
	}
	var keys []string
	byKey := map[string]protocol.SoftwareItem{}
	for _, it := range v.Items {
		if it.Source != "registry" && it.Source != "app" {
			continue
		}
		k := softwareIdentity(it)
		if k == "" {
			continue
		}
		if _, ok := byKey[k]; !ok {
			keys = append(keys, k)
			byKey[k] = it
		}
	}
	if len(keys) == 0 { // an empty inventory is never a baseline
		return nil
	}
	return s.addChangeEvents(ctx, tx, d.ID, "software", protocol.EventSoftwareInstalled, keys, func(k string) string {
		it := byKey[k]
		msg := "New software: " + it.Name
		if it.Version != "" && !strings.Contains(it.Name, it.Version) {
			msg += " " + it.Version
		}
		if it.Publisher != "" && it.Source == "registry" {
			msg += " (" + it.Publisher + ")"
		}
		if it.Scope != "" && it.Scope != "machine" {
			msg += ", " + it.Scope
		}
		return msg
	}, at, now)
}
