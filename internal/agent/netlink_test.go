package agent

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestLinkSpeed(t *testing.T) {
	for bps, want := range map[uint64]int{1_000_000_000: 1000, 866_700_000: 867, 100_000_000: 100, 0: 0, math.MaxUint64: 0} {
		if got := bpsToMbps(bps); got != want {
			t.Errorf("bpsToMbps(%d) = %d, want %d", bps, got, want)
		}
	}
	for _, c := range []struct{ rx, tx, wantLink, wantTx int }{{1000, 1000, 1000, 0}, {867, 780, 867, 780}, {0, 390, 390, 0}, {0, 0, 0, 0}} {
		var a protocol.NetAdapter
		if setLinkSpeed(&a, c.rx, c.tx); a.LinkMbps != c.wantLink || a.LinkTxMbps != c.wantTx {
			t.Errorf("setLinkSpeed(%d, %d): %d/%d", c.rx, c.tx, a.LinkMbps, a.LinkTxMbps)
		}
	}
}

func TestSysfsLinkSpeed(t *testing.T) {
	sys := t.TempDir()
	for name, content := range map[string]string{"eth0": "1000\n", "eth1": "-1\n", "eth2": "4294967295\n"} {
		dir := filepath.Join(sys, "class/net", name)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "speed"), []byte(content), 0o644)
	}
	for name, want := range map[string]int{"eth0": 1000, "eth1": 0, "eth2": 0, "wg0": 0} {
		if got := sysfsLinkSpeed(sys, name); got != want {
			t.Errorf("%s: %d, want %d", name, got, want)
		}
	}
}

func TestParseIwLink(t *testing.T) {
	rx, tx := parseIwLink("Connected to 00:00:5e:00:53:01 (on wlan0)\n\tSSID: example\n\tfreq: 5180\n\tsignal: -52 dBm\n" +
		"\trx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n\ttx bitrate: 780.0 MBit/s VHT-MCS 8 80MHz\n")
	if rx != 867 || tx != 780 {
		t.Errorf("rates: %d/%d", rx, tx)
	}
	if rx, tx := parseIwLink("Not connected.\n"); rx != 0 || tx != 0 {
		t.Errorf("not connected: %d/%d", rx, tx)
	}
}

func TestParseIfconfigSpeeds(t *testing.T) {
	got := parseIfconfigSpeeds("en0: flags=8863<UP,BROADCAST> mtu 1500\n\tether 00:00:5e:00:53:01\n\tmedia: autoselect\n\tstatus: active\n" +
		"en5: flags=8863<UP> mtu 1500\n\tmedia: autoselect (1000baseT <full-duplex,flow-control>)\n\tstatus: active\n" +
		"en6: flags=8863<UP> mtu 1500\n\tmedia: autoselect (10Gbase-T <full-duplex>)\n" +
		"en7: flags=8863<UP> mtu 1500\n\tmedia: autoselect (2500Base-T <full-duplex>)\n")
	if len(got) != 3 || got["en5"] != 1000 || got["en6"] != 10000 || got["en7"] != 2500 {
		t.Errorf("speeds: %v", got)
	}
}
