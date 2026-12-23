package agent

import (
	"strings"
	"testing"
)

func TestSATASSDWear(t *testing.T) {
	attrs := `"ata_smart_attributes":{"table":[{"id":173,"name":"Wear_Leveling_Count","value":92,"worst":92,"thresh":5,"raw":{"value":67,"string":"67"}},
{"id":233,"name":"Media_Wearout_Indicator","value":91,"worst":91,"thresh":0,"raw":{"value":15372123,"string":"15372123"}},
{"id":9,"name":"Power_On_Hours","value":94,"worst":94,"thresh":0,"raw":{"value":29600,"string":"29600"}}]}`
	head := `{"smartctl":{"version":[7,5]},"device":{"name":"/dev/sda","protocol":"ATA"},"model_name":"SAMSUNG MZNTY128HDHP","rotation_rate":0,`
	// Vendor attributes: the worst one counts (233: 91 % left = 9 % used).
	d, err := ParseSmartctl([]byte(head + attrs + `}`))
	if err != nil || d.PercentUsed == nil || *d.PercentUsed != 9 {
		t.Fatalf("vendor attributes: %+v %v", d.PercentUsed, err)
	}
	// The standardised device statistic wins.
	d, _ = ParseSmartctl([]byte(head + attrs + `,"ata_device_statistics":{"pages":[{"number":7,"table":[{"name":"Percentage Used Endurance Indicator","value":4}]}]}}`))
	if d.PercentUsed == nil || *d.PercentUsed != 4 {
		t.Fatalf("device statistics: %+v", d.PercentUsed)
	}
	// Reserve blocks: Samsung 180, vendor threshold.
	d, _ = ParseSmartctl([]byte(head + `"ata_smart_attributes":{"table":[{"id":180,"name":"Unused_Rsvd_Blk_Cnt_Tot","value":97,"worst":97,"thresh":10,"raw":{"value":917,"string":"917"}}]}}`))
	if d.AvailableSpare == nil || *d.AvailableSpare != 97 || d.SpareThreshold == nil || *d.SpareThreshold != 10 {
		t.Fatalf("spare: %+v %+v", d.AvailableSpare, d.SpareThreshold)
	}
	// Hard disks have no wear.
	d, _ = ParseSmartctl([]byte(`{"device":{"name":"/dev/sdb","protocol":"ATA"},"rotation_rate":5400,` + attrs + `}`))
	if d.PercentUsed != nil {
		t.Fatalf("HDD wear: %d", *d.PercentUsed)
	}
}

func TestATACounters(t *testing.T) {
	d, err := ParseSmartctl([]byte(`{"device":{"name":"/dev/sda","protocol":"ATA"},"rotation_rate":7200,"ata_smart_attributes":{"table":[
{"id":10,"name":"Spin_Retry_Count","value":100,"worst":100,"thresh":97,"raw":{"value":2,"string":"2"}},
{"id":187,"name":"Reported_Uncorrect","value":100,"worst":100,"thresh":0,"raw":{"value":5,"string":"5"}},
{"id":188,"name":"Command_Timeout","value":100,"worst":100,"thresh":0,"raw":{"value":1,"string":"0 0 1"}},
{"id":192,"name":"Power-Off_Retract_Count","value":100,"worst":100,"thresh":0,"raw":{"value":40,"string":"40"}},
{"id":174,"name":"Unexpect_Power_Loss_Ct","value":100,"worst":100,"thresh":0,"raw":{"value":12,"string":"12"}}]}}`))
	if err != nil || *d.SpinRetry != 2 || *d.ReportedUncorrect != 5 || *d.CommandTimeout != 1 || *d.UnsafeShutdowns != 12 {
		t.Fatalf("counters: %+v %v", d, err)
	}
}

func TestSeagateCommandTimeout(t *testing.T) {
	// 30065229864 = 0x0007_0007_0028: counters 7, 7 and 40 (total).
	d, err := ParseSmartctl([]byte(`{"device":{"name":"/dev/sdc","protocol":"ATA"},"rotation_rate":5400,"ata_smart_attributes":{"table":[{"id":188,"name":"Command_Timeout","value":100,"worst":97,"thresh":0,"raw":{"value":30065229864,"string":"30065229864"}}]}}`))
	if err != nil || d.CommandTimeout == nil || *d.CommandTimeout != 40 {
		t.Fatalf("command timeout: %v %v", d.CommandTimeout, err)
	}
}

func TestNVMeCounterBeyond64Bits(t *testing.T) {
	// SK hynix BC711 on Windows: media_errors = 0xDEAD << 64, the real count (lower 64 bits) is 0.
	out := `{"device":{"name":"/dev/sda","protocol":"NVMe"},"model_name":"SK hynix BC711 HFM256GD3JX013N","serial_number":"X1","smart_status":{"passed":true},
	"nvme_smart_health_information_log":{"critical_warning":0,"temperature":38,"available_spare":100,"available_spare_threshold":5,"percentage_used":4,
	"data_units_written":30000000,"power_cycles":1500,"power_on_hours":4200,"unsafe_shutdowns":80,"media_errors":1051556645921812989870080}}`
	d, err := ParseSmartctl([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if d.Model != "SK hynix BC711 HFM256GD3JX013N" || d.MediaErrors == nil || *d.MediaErrors != 0 || d.Temperature == nil || *d.Temperature != 38 ||
		d.PowerOnHours == nil || *d.PowerOnHours != 4200 || d.PercentUsed == nil || *d.PercentUsed != 4 || d.DataWrittenTB == nil || *d.DataWrittenTB != 15.36 {
		t.Errorf("disk: %+v", d)
	}
	if len(d.Messages) != 1 || !strings.Contains(d.Messages[0], "invalid media error count") {
		t.Errorf("messages: %v", d.Messages)
	}

	// A value of the wrong type loses only that field.
	d, problems, err := parseSmartctl([]byte(`{"device":{"name":"/dev/sdb","protocol":"NVMe"},"model_name":"X","nvme_smart_health_information_log":{"temperature":"hot","percentage_used":7}}`))
	if err != nil || d.Model != "X" || d.PercentUsed == nil || *d.PercentUsed != 7 || len(d.Messages) != 1 || !strings.Contains(d.Messages[0], "unreadable value") {
		t.Errorf("type error: %+v %v", d, err)
	}
	// ... and becomes a collector warning (shown in the device list).
	if len(problems) != 1 || !strings.Contains(problems[0], "nvme_smart_health_information_log.temperature") {
		t.Errorf("type error problems: %v", problems)
	}
}

// smartctl messages: "error" is a collector warning as well as a disk
// message, "warning" (e.g. health from an attribute check behind a USB
// adapter) only a disk message.
func TestSmartctlMessageProblems(t *testing.T) {
	d, problems, err := parseSmartctl([]byte(`{"device":{"name":"/dev/sdc","protocol":"ATA"},"model_name":"Y","smartctl":{"messages":[
		{"string":"Warning: This result is based on an Attribute check.","severity":"warning"},
		{"string":"Read SMART Error Log failed: scsi error badly formed scsi parameters","severity":"error"},
		{"string":"Some informational line","severity":"information"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Messages) != 2 {
		t.Errorf("messages: %v", d.Messages)
	}
	if len(problems) != 1 || problems[0] != "smartctl: Read SMART Error Log failed: scsi error badly formed scsi parameters" {
		t.Errorf("problems: %v", problems)
	}
}

// A disk without rotation rate (old WD Green) is an HDD when it reports a
// spin-up time; a reported rate always decides.
func TestSmartctlSpinUpHDD(t *testing.T) {
	disk := func(rate, spinUp string) string {
		d, err := ParseSmartctl([]byte(`{"device":{"name":"/dev/sdb","protocol":"ATA"},"model_name":"WDC WD10EARS-22Y5B1",` + rate + `"ata_smart_attributes":{"table":[
			{"id":3,"name":"Spin_Up_Time","value":135,"worst":133,"thresh":21,"raw":{"value":` + spinUp + `,"string":"` + spinUp + `"}},
			{"id":192,"name":"Power-Off_Retract_Count","value":199,"worst":199,"thresh":0,"raw":{"value":1413,"string":"1413"}}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		return d.MediaType
	}
	for _, c := range []struct{ rate, spinUp, want string }{
		{"", "6250", "HDD"}, {"", "0", ""}, {`"rotation_rate":0,`, "6250", "SSD"}, {`"rotation_rate":7200,`, "0", "HDD"},
	} {
		if got := disk(c.rate, c.spinUp); got != c.want {
			t.Errorf("%q, spin-up %s: %q, want %q", c.rate, c.spinUp, got, c.want)
		}
	}
}
