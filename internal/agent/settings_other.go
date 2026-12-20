//go:build !windows

package agent

import "github.com/commifreak/inventory/internal/protocol"

// platformSettings: only the Windows agent has enforceable settings.
func platformSettings(map[string]bool) ([]protocol.SettingState, []string) { return nil, nil }

// checkinDetections: only the Windows agent reads Defender detections.
func checkinDetections() *[]protocol.ThreatDetection { return nil }
