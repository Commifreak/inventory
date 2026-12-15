package agent

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/commifreak/inventory/internal/protocol"
)

// updateHelperWait is how long the helper waits for the new version to
// write its startup marker before it restores the previous binary.
const updateHelperWait = 3 * time.Minute

// startUpdateHelper starts "inventory-agent restart-service" from the new
// binary as a detached process. It outlives the exiting service process,
// starts the service again – independent of the service recovery actions –
// and restores the previous binary if the new version does not come up.
func startUpdateHelper(version string) error {
	cmd := exec.Command(BinaryPath(), "restart-service", strconv.Itoa(os.Getpid()), version)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// runUpdateHelper is "restart-service <pid> <version>".
func runUpdateHelper(args []string) int {
	f, err := os.Create(filepath.Join(DataDir(), "update-helper.log"))
	var w io.Writer = io.Discard
	if err == nil {
		defer f.Close()
		w = f
	}
	log := slog.New(slog.NewTextHandler(w, nil))
	if len(args) != 2 {
		log.Error("usage: restart-service <pid> <version>")
		return 2
	}
	pid, _ := strconv.Atoi(args[0])
	version := args[1]
	start := time.Now()
	log.Info("update helper started", "pid", pid, "version", version)
	waitForExit(uint32(pid), time.Minute)
	if err := startService(); err != nil {
		log.Warn("starting the service", "err", err)
	}
	for time.Since(start) < updateHelperWait {
		if startedSince(version, start) {
			log.Info("new version is running", "version", version)
			return 0
		}
		time.Sleep(5 * time.Second)
	}
	log.Error("new version did not start, restoring the previous binary", "version", version)
	if err := stopAgentService(time.Minute); err != nil {
		log.Warn("stopping the service", "err", err)
	}
	if err := restoreOldBinary(BinaryPath()); err != nil {
		log.Error("restoring the previous binary failed", "err", err)
	} else {
		st := LoadState()
		from := Version
		if st.PendingUpdate != nil {
			from = st.PendingUpdate.From
		}
		st.PendingUpdate = nil
		st.UpdateResult = &protocol.UpdateResult{FromVersion: from, ToVersion: version, Success: false,
			Error: fmt.Sprintf("new version did not start within %s, previous version restored", updateHelperWait), Time: time.Now()}
		if err := SaveState(st); err != nil {
			log.Warn("saving state", "err", err)
		}
	}
	if err := startService(); err != nil {
		log.Error("starting the service", "err", err)
		return 1
	}
	return 1
}

// waitForExit waits until the process exits (or the timeout passes).
func waitForExit(pid uint32, timeout time.Duration) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return // already gone
	}
	defer windows.CloseHandle(h)
	_, _ = windows.WaitForSingleObject(h, uint32(timeout.Milliseconds()))
}

// startService starts the agent service unless it is already running.
func startService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

// stopAgentService stops the agent service and waits until it is stopped.
func stopAgentService(timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
		if st.State == svc.Running {
			_, _ = s.Control(svc.Stop)
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("service did not stop")
}
