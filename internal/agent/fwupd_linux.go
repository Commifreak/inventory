package agent

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// fwupdmgr runs a read-only fwupdmgr command with JSON output. The extra
// flags keep it from asking about metadata or unreported updates; older
// versions without them are retried with --json only.
func fwupdmgr(ctx context.Context, command string) (string, error) {
	out, err := runCmd(ctx, "fwupdmgr", command, "--json", "--no-metadata-check", "--no-unreported-check")
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "unknown option") {
		out, err = runCmd(ctx, "fwupdmgr", command, "--json")
	}
	return out, err
}

// linuxFirmware collects devices, available updates, metadata age and
// history from fwupd; nil without fwupd. The agent never refreshes the
// metadata (fwupd-refresh.timer does) and never installs anything.
func linuxFirmware(ctx context.Context) (*protocol.FirmwareInfo, []string) {
	if !hasCmd("fwupdmgr") {
		return nil, nil
	}
	var warns []string
	fi := &protocol.FirmwareInfo{}
	devOut, err := fwupdmgr(ctx, "get-devices")
	if err != nil && !strings.Contains(devOut, "{") {
		fi.Error = err.Error()
		return fi, nil
	}
	// get-updates exits with 2 when there is nothing to do.
	updOut, _ := fwupdmgr(ctx, "get-updates")
	if fi.Devices, err = fwupdDevices(devOut, updOut); err != nil {
		fi.Error = err.Error()
		return fi, nil
	}
	if out, err := fwupdmgr(ctx, "get-remotes"); err == nil || strings.Contains(out, "{") {
		t, enabled := fwupdRemotes(out, fileModTime)
		fi.MetadataUpdated, fi.NoRemote = t, !enabled
	} else {
		warns = append(warns, "fwupd remotes: "+err.Error())
	}
	if out, err := fwupdmgr(ctx, "get-history"); err == nil || strings.Contains(out, "{") {
		fi.History = fwupdHistory(out)
	}
	return fi, warns
}

// linuxHSI reads fwupd's Host Security ID; nil without fwupd or where it is
// not supported (virtual machines, some architectures).
func linuxHSI(ctx context.Context) *protocol.HSIInfo {
	if !hasCmd("fwupdmgr") {
		return nil
	}
	out, err := fwupdmgr(ctx, "security")
	if err != nil && !strings.Contains(out, "{") {
		return nil
	}
	return fwupdSecurity(out)
}

// fileModTime returns the modification time of a file (zero if missing).
func fileModTime(path string) time.Time {
	if st, err := os.Stat(path); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}
