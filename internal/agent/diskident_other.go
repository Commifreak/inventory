//go:build !linux && !windows

package agent

import "context"

// readDisks: the events of this system name no disks.
func readDisks(context.Context) (*DiskSighting, bool) { return nil, false }

func mergeSighting(old, _ DiskSighting) (DiskSighting, bool) { return old, false }
