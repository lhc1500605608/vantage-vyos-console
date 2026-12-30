package hostfacts

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func fixtureStatFS(t *testing.T) StatFSFunc {
	t.Helper()
	return func(path string) (StatFSInfo, error) {
		switch path {
		case "/":
			return StatFSInfo{Blocks: 1000000, Bfree: 600000, Bavail: 550000, Files: 100000, Ffree: 50000, BlockSize: 4096}, nil
		case "/config":
			return StatFSInfo{Blocks: 500000, Bfree: 400000, Bavail: 350000, Files: 50000, Ffree: 45000, BlockSize: 4096}, nil
		}
		return StatFSInfo{}, fmt.Errorf("unexpected statfs path %q", path)
	}
}

func wantFloat(t *testing.T, label string, got *float64, want float64) {
	t.Helper()
	if got == nil || math.Abs(*got-want) > 1e-9 {
		t.Errorf("%s = %v, want %v", label, got, want)
	}
}

func wantFloatNear(t *testing.T, label string, got *float64, want float64) {
	t.Helper()
	if got == nil || math.Abs(*got-want) > 1e-6 {
		t.Errorf("%s = %v, want ~%v", label, got, want)
	}
}

func TestHealthFromFixture(t *testing.T) {
	runner := missingRunner()
	c := New(Options{FS: fixtureFS(t), Runner: runner, StatFS: fixtureStatFS(t)})
	health := c.Health(context.Background())

	if health.CPUCores != runtime.NumCPU() || health.CPUCores < 1 {
		t.Errorf("CPUCores = %d, want %d", health.CPUCores, runtime.NumCPU())
	}
	if len(health.Errors) != 0 {
		t.Fatalf("unexpected health errors: %v", health.Errors)
	}

	if health.CPU != nil {
		t.Fatalf("CPU on first sample = %v, want nil (no delta yet)", *health.CPU)
	}

	if health.Load == nil {
		t.Fatal("load average missing")
	}
	wantFloat(t, "load1", health.Load.Load1, 0.42)
	wantFloat(t, "load5", health.Load.Load5, 0.31)
	wantFloat(t, "load15", health.Load.Load15, 0.25)

	wantFloat(t, "uptime", health.UptimeSeconds, 86412.75)

	mem := health.Memory
	if mem == nil {
		t.Fatal("memory missing")
	}
	wantUint(t, "MemTotal", mem.TotalBytes, 8126464*1024)
	wantUint(t, "MemFree", mem.FreeBytes, 512000*1024)
	wantUint(t, "MemAvailable", mem.AvailableBytes, 5242880*1024)
	wantUint(t, "MemUsed", mem.UsedBytes, (8126464-5242880)*1024)
	wantUint(t, "SwapTotal", mem.SwapTotalBytes, 2097148*1024)
	wantUint(t, "SwapFree", mem.SwapFreeBytes, 1992294*1024)
	wantUint(t, "SwapUsed", mem.SwapUsedBytes, (2097148-1992294)*1024)

	root := health.Disks.Root
	if root == nil || root.Path != "/" {
		t.Fatalf("root disk usage missing: %+v", root)
	}
	wantUint(t, "root total", root.TotalBytes, 1000000*4096)
	wantUint(t, "root used", root.UsedBytes, 400000*4096)
	wantUint(t, "root avail", root.AvailableBytes, 550000*4096)
	wantFloatNear(t, "root used%", root.UsedPercent, 40.0)

	config := health.Disks.Config
	if config == nil || config.Path != "/config" {
		t.Fatalf("/config disk usage missing: %+v", config)
	}
	wantUint(t, "config total", config.TotalBytes, 500000*4096)
	wantUint(t, "config used", config.UsedBytes, 100000*4096)
	wantUint(t, "config avail", config.AvailableBytes, 350000*4096)
	wantFloatNear(t, "config used%", config.UsedPercent, 20.0)

	// thermal_zone2 (non-numeric) and thermal_zone3 (999 C, implausible) are
	// skipped; hwmon temp2_input (bad) and temp3_max (not an input) are not
	// readings.
	if health.Temperatures == nil {
		t.Fatal("Temperatures must be an empty slice, never nil")
	}
	wantSources := []string{
		"hwmon/hwmon0/temp1_input",
		"hwmon/hwmon1/temp1_input",
		"thermal/thermal_zone0",
		"thermal/thermal_zone1",
	}
	if len(health.Temperatures) != len(wantSources) {
		t.Fatalf("got %d temperature readings %+v, want %d", len(health.Temperatures), health.Temperatures, len(wantSources))
	}
	for i, want := range wantSources {
		if health.Temperatures[i].Source != want {
			t.Fatalf("temperatures[%d].Source = %q, want %q", i, health.Temperatures[i].Source, want)
		}
	}
	bySource := map[string]TemperatureReading{}
	for _, reading := range health.Temperatures {
		bySource[reading.Source] = reading
	}
	if r := bySource["hwmon/hwmon0/temp1_input"]; r.Kind != "hwmon" || r.Chip != "nvme" || r.Label != "Composite" || r.Celsius != 41.85 {
		t.Errorf("hwmon0 reading unexpected: %+v", r)
	}
	if r := bySource["hwmon/hwmon1/temp1_input"]; r.Chip != "coretemp" || r.Label != "coretemp temp1" || r.Celsius != 52 {
		t.Errorf("hwmon1 reading unexpected: %+v", r)
	}
	if r := bySource["thermal/thermal_zone0"]; r.Kind != "thermal" || r.Label != "x86_pkg_temp" || r.Celsius != 45 || r.Chip != "" {
		t.Errorf("thermal_zone0 reading unexpected: %+v", r)
	}
	if r := bySource["thermal/thermal_zone1"]; r.Label != "acpitz" || r.Celsius != 38.5 {
		t.Errorf("thermal_zone1 reading unexpected: %+v", r)
	}
	wantFloat(t, "max temperature", health.MaxTemperatureCelsius, 52.0)

	edac := health.EDAC
	if edac == nil || len(edac.Controllers) != 2 {
		t.Fatalf("EDAC unexpected: %+v", edac)
	}
	if edac.Controllers[0].Name != "mc0" {
		t.Fatalf("EDAC controllers not sorted/parsed: %+v", edac.Controllers)
	}
	wantUint(t, "mc0 ce", edac.Controllers[0].CorrectableErrors, 3)
	wantUint(t, "mc0 ue", edac.Controllers[0].UncorrectableErrors, 0)
	wantUint(t, "mc1 ce", edac.Controllers[1].CorrectableErrors, 2)
	wantUint(t, "mc1 ue", edac.Controllers[1].UncorrectableErrors, 1)
	wantUint(t, "EDAC ce total", edac.CorrectableErrors, 5)
	wantUint(t, "EDAC ue total", edac.UncorrectableErrors, 1)

	if health.Services.Available {
		t.Fatalf("services should be unavailable when systemctl is missing: %+v", health.Services)
	}
	if len(health.Services.Errors) != 1 || health.Services.Errors[0] != "systemctl: executable not found" {
		t.Fatalf("services errors = %v", health.Services.Errors)
	}
	if health.Services.Items == nil || len(health.Services.Items) != 0 {
		t.Fatalf("services items = %#v, want empty non-nil", health.Services.Items)
	}
}

func TestHealthAllUnknown(t *testing.T) {
	statfs := func(string) (StatFSInfo, error) { return StatFSInfo{}, errors.New("statfs unavailable") }
	c := New(Options{FS: fstest.MapFS{}, Runner: missingRunner(), StatFS: statfs})
	health := c.Health(context.Background())

	if health.CPU != nil {
		t.Errorf("CPU = %v, want nil", health.CPU)
	}
	if health.Load != nil {
		t.Errorf("Load = %+v, want nil", health.Load)
	}
	if health.Memory != nil {
		t.Errorf("Memory = %+v, want nil", health.Memory)
	}
	if health.UptimeSeconds != nil {
		t.Errorf("Uptime = %v, want nil", health.UptimeSeconds)
	}
	if health.Disks.Root != nil || health.Disks.Config != nil {
		t.Errorf("Disks = %+v, want nil entries", health.Disks)
	}
	if health.Temperatures == nil || len(health.Temperatures) != 0 {
		t.Errorf("Temperatures = %#v, want empty non-nil slice", health.Temperatures)
	}
	if health.MaxTemperatureCelsius != nil {
		t.Errorf("MaxTemperature = %v, want nil", *health.MaxTemperatureCelsius)
	}
	if health.EDAC != nil {
		t.Errorf("EDAC = %+v, want nil (no controllers)", health.EDAC)
	}
	if health.CPUCores < 1 {
		t.Errorf("CPUCores = %d, want >= 1", health.CPUCores)
	}
	wantErrPrefixes := []string{"proc/stat: ", "proc/loadavg: ", "proc/meminfo: ", "proc/uptime: ", "statfs /: ", "statfs /config: "}
	for _, prefix := range wantErrPrefixes {
		found := false
		for _, msg := range health.Errors {
			if strings.HasPrefix(msg, prefix) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing diagnostic %q in %v", prefix, health.Errors)
		}
	}
	if health.Services.Available {
		t.Errorf("services should be unavailable")
	}
	if len(health.Services.Errors) != 1 || health.Services.Errors[0] != "systemctl: executable not found" {
		t.Errorf("services errors = %v", health.Services.Errors)
	}
}

func TestHealthPartialParsing(t *testing.T) {
	fsys := fstest.MapFS{
		"proc/loadavg": {Data: []byte("1.5 oops 0.25 2/3 4\n")},
		"proc/meminfo": {Data: []byte("MemTotal: 1024 kB\nMemFree: 512 kB\nSwapTotal: 0 kB\n")},
		"proc/uptime":  {Data: []byte("abc 123\n")},
	}
	statfs := func(path string) (StatFSInfo, error) {
		if path == "/" {
			return StatFSInfo{Blocks: 0, BlockSize: 4096}, nil
		}
		return StatFSInfo{}, errors.New("not mounted")
	}
	c := New(Options{FS: fsys, Runner: missingRunner(), StatFS: statfs})
	health := c.Health(context.Background())

	if health.Load == nil {
		t.Fatal("partial loadavg should still produce Load")
	}
	wantFloat(t, "load1", health.Load.Load1, 1.5)
	wantNil(t, "load5", health.Load.Load5 == nil)
	wantFloat(t, "load15", health.Load.Load15, 0.25)

	mem := health.Memory
	if mem == nil {
		t.Fatal("memory missing")
	}
	wantUint(t, "MemTotal", mem.TotalBytes, 1024*1024)
	wantUint(t, "MemFree", mem.FreeBytes, 512*1024)
	wantNil(t, "MemAvailable (absent, not estimated)", mem.AvailableBytes == nil)
	wantNil(t, "MemUsed (not derivable)", mem.UsedBytes == nil)
	wantUint(t, "SwapTotal (real kernel zero)", mem.SwapTotalBytes, 0)
	wantNil(t, "SwapFree (absent)", mem.SwapFreeBytes == nil)
	wantNil(t, "SwapUsed (not derivable)", mem.SwapUsedBytes == nil)

	wantNil(t, "Uptime (malformed)", health.UptimeSeconds == nil)

	root := health.Disks.Root
	if root == nil {
		t.Fatal("root DiskUsage should exist")
	}
	wantUint(t, "root total (0 blocks)", root.TotalBytes, 0)
	wantNil(t, "root usedPercent (0 total, undefined)", root.UsedPercent == nil)
	if health.Disks.Config != nil {
		t.Fatalf("/config should be nil when statfs fails, got %+v", health.Disks.Config)
	}

	mustHave := []string{
		"proc/uptime: malformed uptime value",
		"statfs /config: not mounted",
	}
	for _, want := range mustHave {
		if !slices.Contains(health.Errors, want) {
			t.Errorf("missing error %q in %v", want, health.Errors)
		}
	}
}

func TestHealthLoadAndMeminfoMalformed(t *testing.T) {
	t.Run("loadavg all garbage", func(t *testing.T) {
		fsys := fstest.MapFS{"proc/loadavg": {Data: []byte("a b c 1/2 3\n")}}
		h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
		wantNil(t, "Load", h.Load == nil)
		found := false
		for _, msg := range h.Errors {
			if strings.Contains(msg, "proc/loadavg") {
				found = true
			}
		}
		if !found {
			t.Errorf("expected loadavg diagnostic in %v", h.Errors)
		}
	})
	t.Run("meminfo no recognized fields", func(t *testing.T) {
		fsys := fstest.MapFS{"proc/meminfo": {Data: []byte("Bogus: 1\nMemTotal: notanumber kB\n")}}
		h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
		wantNil(t, "Memory", h.Memory == nil)
		found := false
		for _, msg := range h.Errors {
			if strings.Contains(msg, "no recognized fields") {
				found = true
			}
		}
		if !found {
			t.Errorf("expected meminfo diagnostic in %v", h.Errors)
		}
	})
	t.Run("loadavg too few fields", func(t *testing.T) {
		fsys := fstest.MapFS{"proc/loadavg": {Data: []byte("0.1 0.2\n")}}
		h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
		wantNil(t, "Load", h.Load == nil)
	})
}

// procStatContent builds a /proc/stat body with one aggregate line and the
// requested number of per-CPU lines. Per-CPU counters are irrelevant to the
// aggregate calculation; only their count (hotplug detection) matters.
func procStatContent(user, nice, system, idle, iowait, irq, softirq, steal uint64, cpus int) string {
	lines := []string{fmt.Sprintf("cpu  %d %d %d %d %d %d %d %d 0 0", user, nice, system, idle, iowait, irq, softirq, steal)}
	for i := 0; i < cpus; i++ {
		lines = append(lines, fmt.Sprintf("cpu%d 0 0 0 0 0 0 0 0 0 0", i))
	}
	lines = append(lines, "intr 1 0 0 0", "ctxt 1", "btime 1700000000", "processes 1", "procs_running 1", "procs_blocked 0")
	return strings.Join(lines, "\n") + "\n"
}

func TestHealthCPUDelta(t *testing.T) {
	fsys := fstest.MapFS{}
	setStat := func(content string) {
		fsys["proc/stat"] = &fstest.MapFile{Data: []byte(content)}
	}
	// Baseline: busy = 100+100 = 200, total = 200+800 = 1000.
	setStat(procStatContent(100, 0, 100, 800, 0, 0, 0, 0, 2))
	c := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)})

	first := c.Health(context.Background())
	if first.CPU != nil {
		t.Fatalf("first sample CPU = %v, want nil", *first.CPU)
	}

	// busy delta = (150-100) + (150-100) = 100; idle +100 and iowait +100
	// are non-busy, so total delta = 300 and utilisation = 33.333...%.
	setStat(procStatContent(150, 0, 150, 900, 100, 0, 0, 0, 2))
	second := c.Health(context.Background())
	if second.CPU == nil {
		t.Fatal("second sample CPU missing after a valid delta")
	}
	wantFloatNear(t, "second sample cpu", second.CPU, 100.0/3.0)
	if *second.CPU < 0 || *second.CPU > 100 {
		t.Fatalf("cpu%% out of range: %v", *second.CPU)
	}

	// No jiffy progress reuses the last real value instead of flapping to nil.
	third := c.Health(context.Background())
	wantFloatNear(t, "unchanged counters cpu", third.CPU, 100.0/3.0)

	// A fully idle interval is a real 0%, not unknown.
	setStat(procStatContent(150, 0, 150, 1000, 100, 0, 0, 0, 2))
	idle := c.Health(context.Background())
	if idle.CPU == nil || *idle.CPU != 0 {
		t.Fatalf("idle interval CPU = %v, want real 0", idle.CPU)
	}

	// A fully busy interval is reported as 100%.
	setStat(procStatContent(250, 0, 150, 1000, 100, 0, 0, 0, 2))
	full := c.Health(context.Background())
	wantFloatNear(t, "fully busy cpu", full.CPU, 100)
}

func TestHealthCPUReset(t *testing.T) {
	fsys := fstest.MapFS{}
	setStat := func(content string) {
		fsys["proc/stat"] = &fstest.MapFile{Data: []byte(content)}
	}
	setStat(procStatContent(100, 0, 100, 800, 0, 0, 0, 0, 2))
	c := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)})
	if h := c.Health(context.Background()); h.CPU != nil {
		t.Fatalf("baseline CPU = %v, want nil", *h.CPU)
	}
	setStat(procStatContent(150, 0, 150, 900, 100, 0, 0, 0, 2))
	if h := c.Health(context.Background()); h.CPU == nil || math.Abs(*h.CPU-100.0/3.0) > 1e-6 {
		t.Fatalf("pre-reset CPU = %v, want ~33.33", h.CPU)
	}

	// Counters went backwards (reboot / reset): unknown, never a negative or
	// clamped fake percentage.
	setStat(procStatContent(10, 0, 10, 100, 0, 0, 0, 0, 2))
	if h := c.Health(context.Background()); h.CPU != nil {
		t.Fatalf("post-reset CPU = %v, want nil", *h.CPU)
	}
	// The reset sample became the new baseline, so the next coherent delta is
	// measured only over the new interval: busy +50, total +100 => 50%.
	setStat(procStatContent(60, 0, 10, 150, 0, 0, 0, 0, 2))
	wantFloatNear(t, "cpu after reset baseline", c.Health(context.Background()).CPU, 50)
}

func TestHealthCPUHotplug(t *testing.T) {
	fsys := fstest.MapFS{}
	setStat := func(content string) {
		fsys["proc/stat"] = &fstest.MapFile{Data: []byte(content)}
	}
	setStat(procStatContent(100, 0, 100, 800, 0, 0, 0, 0, 2))
	c := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)})
	if h := c.Health(context.Background()); h.CPU != nil {
		t.Fatalf("baseline CPU = %v, want nil", *h.CPU)
	}

	// A third CPU came online: the aggregate total jumps by the new CPU's
	// counters, so the old baseline must be discarded rather than inflated.
	setStat(procStatContent(110, 0, 110, 880, 0, 0, 0, 0, 3))
	if h := c.Health(context.Background()); h.CPU != nil {
		t.Fatalf("CPU right after hotplug = %v, want nil", *h.CPU)
	}
	// Next interval on the new 3-CPU baseline: busy +50, total +100 => 50%.
	setStat(procStatContent(160, 0, 110, 930, 0, 0, 0, 0, 3))
	wantFloatNear(t, "cpu after hotplug baseline", c.Health(context.Background()).CPU, 50)

	// A CPU went offline: the counter sum shrinks and must reset again.
	setStat(procStatContent(10, 0, 10, 90, 0, 0, 0, 0, 2))
	if h := c.Health(context.Background()); h.CPU != nil {
		t.Fatalf("CPU right after offlining a CPU = %v, want nil", *h.CPU)
	}
}

func TestHealthCPUMalformedAndOverflow(t *testing.T) {
	t.Run("missing aggregate line", func(t *testing.T) {
		fsys := fstest.MapFS{"proc/stat": {Data: []byte("cpu0 1 2 3 4 5 6 7 8 0 0\nintr 1\n")}}
		h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
		if h.CPU != nil {
			t.Fatalf("CPU = %v, want nil", *h.CPU)
		}
		if !slices.Contains(h.Errors, "proc/stat: malformed cpu counters") {
			t.Errorf("missing malformed proc/stat diagnostic in %v", h.Errors)
		}
	})
	t.Run("too few aggregate fields", func(t *testing.T) {
		fsys := fstest.MapFS{"proc/stat": {Data: []byte("cpu 1 2 3\n")}}
		h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
		if h.CPU != nil {
			t.Fatalf("CPU = %v, want nil", *h.CPU)
		}
		if !slices.Contains(h.Errors, "proc/stat: malformed cpu counters") {
			t.Errorf("missing malformed proc/stat diagnostic in %v", h.Errors)
		}
	})
	t.Run("busy sum overflow", func(t *testing.T) {
		fsys := fstest.MapFS{"proc/stat": {Data: []byte("cpu 18446744073709551615 1 0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0 0 0\n")}}
		h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
		if h.CPU != nil {
			t.Fatalf("CPU = %v, want nil", *h.CPU)
		}
		if !slices.Contains(h.Errors, "proc/stat: malformed cpu counters") {
			t.Errorf("missing malformed proc/stat diagnostic in %v", h.Errors)
		}
	})
}

func TestHealthLoadAverageNonZeroAndIdle(t *testing.T) {
	t.Run("nonzero values preserved", func(t *testing.T) {
		fsys := fstest.MapFS{"proc/loadavg": {Data: []byte("1.75 0.90 0.35 3/812 4455\n")}}
		h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
		if h.Load == nil {
			t.Fatal("Load missing")
		}
		wantFloat(t, "load1", h.Load.Load1, 1.75)
		wantFloat(t, "load5", h.Load.Load5, 0.90)
		wantFloat(t, "load15", h.Load.Load15, 0.35)
	})
	t.Run("idle zeros are real zeros", func(t *testing.T) {
		fsys := fstest.MapFS{"proc/loadavg": {Data: []byte("0.00 0.00 0.00 1/250 991\n")}}
		h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
		if h.Load == nil || h.Load.Load1 == nil || h.Load.Load5 == nil || h.Load.Load15 == nil {
			t.Fatalf("idle load average must be parsed, got %+v", h.Load)
		}
		if *h.Load.Load1 != 0 || *h.Load.Load5 != 0 || *h.Load.Load15 != 0 {
			t.Fatalf("idle load = %v/%v/%v, want zeros", *h.Load.Load1, *h.Load.Load5, *h.Load.Load15)
		}
	})
}

func TestHealthEDACPartial(t *testing.T) {
	fsys := fstest.MapFS{
		"sys/devices/system/edac/mc/mc0/ce_count": {Data: []byte("4\n")},
		"sys/devices/system/edac/mc/mc1/ce_count": {Data: []byte("1\n")},
		"sys/devices/system/edac/mc/mc1/ue_count": {Data: []byte("2\n")},
		"sys/devices/system/edac/mc/mc2/ce_count": {Data: []byte("notanumber\n")}, // contributes nothing
	}
	h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
	if h.EDAC == nil || len(h.EDAC.Controllers) != 2 {
		t.Fatalf("EDAC unexpected: %+v", h.EDAC)
	}
	wantUint(t, "EDAC ce total (all controllers report CE)", h.EDAC.CorrectableErrors, 5)
	wantNil(t, "EDAC ue total (mc0 lacks ue_count)", h.EDAC.UncorrectableErrors == nil)
	if h.EDAC.Controllers[0].UncorrectableErrors != nil || h.EDAC.Controllers[0].Name != "mc0" {
		t.Fatalf("mc0 unexpected: %+v", h.EDAC.Controllers[0])
	}
	wantUint(t, "mc1 ue", h.EDAC.Controllers[1].UncorrectableErrors, 2)
}

func TestHealthEDACAbsentIsNil(t *testing.T) {
	h := New(Options{FS: fstest.MapFS{"sys/class/thermal/thermal_zone0/temp": {Data: []byte("40000\n")}}, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
	if h.EDAC != nil {
		t.Fatalf("EDAC without controllers must be nil, got %+v", h.EDAC)
	}
	if len(h.Temperatures) != 1 || h.Temperatures[0].Celsius != 40 || h.MaxTemperatureCelsius == nil || *h.MaxTemperatureCelsius != 40 {
		t.Fatalf("temperature without type/label unexpected: %+v max=%v", h.Temperatures, h.MaxTemperatureCelsius)
	}
	if h.Temperatures[0].Label != "thermal_zone0" {
		t.Fatalf("label fallback = %q, want thermal_zone0", h.Temperatures[0].Label)
	}
}

func TestHealthStatFSEdgeCases(t *testing.T) {
	t.Run("invalid block size", func(t *testing.T) {
		statfs := func(path string) (StatFSInfo, error) {
			if path == "/" {
				return StatFSInfo{Blocks: 100, Bfree: 50, Bavail: 40, BlockSize: 0}, nil
			}
			return StatFSInfo{Blocks: 10, Bfree: 5, Bavail: 5, BlockSize: 4096}, nil
		}
		h := New(Options{FS: fstest.MapFS{}, Runner: missingRunner(), StatFS: statfs}).Health(context.Background())
		if h.Disks.Root != nil {
			t.Fatalf("root with zero block size should be nil: %+v", h.Disks.Root)
		}
		if h.Disks.Config == nil {
			t.Fatal("config should parse")
		}
		found := false
		for _, msg := range h.Errors {
			if msg == "statfs /: invalid block size" {
				found = true
			}
		}
		if !found {
			t.Errorf("missing invalid block size diagnostic in %v", h.Errors)
		}
	})
	t.Run("byte multiplication overflow", func(t *testing.T) {
		statfs := func(path string) (StatFSInfo, error) {
			return StatFSInfo{Blocks: math.MaxUint64, Bfree: 0, Bavail: math.MaxUint64, BlockSize: 4096}, nil
		}
		h := New(Options{FS: fstest.MapFS{}, Runner: missingRunner(), StatFS: statfs}).Health(context.Background())
		root := h.Disks.Root
		if root == nil {
			t.Fatal("root DiskUsage should exist")
		}
		wantNil(t, "overflow total", root.TotalBytes == nil)
		wantNil(t, "overflow used", root.UsedBytes == nil)
		wantNil(t, "overflow available", root.AvailableBytes == nil)
		wantNil(t, "overflow percent", root.UsedPercent == nil)
	})
	t.Run("bavail larger than blocks is clamped", func(t *testing.T) {
		statfs := func(path string) (StatFSInfo, error) {
			return StatFSInfo{Blocks: 100, Bfree: 200, Bavail: 500, BlockSize: 1024}, nil
		}
		h := New(Options{FS: fstest.MapFS{}, Runner: missingRunner(), StatFS: statfs}).Health(context.Background())
		root := h.Disks.Root
		if root == nil {
			t.Fatal("root missing")
		}
		// Bfree > Blocks means nothing is used (clamped), available clamps to Blocks.
		wantUint(t, "clamped used", root.UsedBytes, 0)
		wantUint(t, "clamped available", root.AvailableBytes, 100*1024)
		wantUint(t, "total", root.TotalBytes, 100*1024)
	})
}

func TestHealthTemperatureCap(t *testing.T) {
	fsys := fstest.MapFS{}
	for i := 0; i < MaxTemperatureSensors+8; i++ {
		fsys[fmt.Sprintf("sys/class/thermal/thermal_zone%d/temp", i)] = &fstest.MapFile{Data: []byte("40000\n")}
	}
	h := New(Options{FS: fsys, Runner: missingRunner(), StatFS: fixtureStatFS(t)}).Health(context.Background())
	if len(h.Temperatures) != MaxTemperatureSensors {
		t.Fatalf("got %d temperature readings, want cap %d", len(h.Temperatures), MaxTemperatureSensors)
	}
	for i := 1; i < len(h.Temperatures); i++ {
		if h.Temperatures[i-1].Source >= h.Temperatures[i].Source {
			t.Fatalf("temperatures not sorted by source: %q then %q", h.Temperatures[i-1].Source, h.Temperatures[i].Source)
		}
	}
	wantFloat(t, "max temperature", h.MaxTemperatureCelsius, 40)
}

func TestServicesFromFixture(t *testing.T) {
	output := fakeSystemctl(t)
	var got recordedCall
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		got = recordedCall{Executable: executable, Args: append([]string(nil), args...), Timeout: timeout}
		return okOutcome(output)
	})
	c := New(Options{Runner: runner})
	facts := c.Services(context.Background())

	if !facts.Available || facts.Truncated || len(facts.Errors) != 0 {
		t.Fatalf("unexpected status: %+v", facts.SectionStatus)
	}
	if !isDefaultSystemctl(got.Executable) {
		t.Fatalf("systemctl invoked via unexpected executable %q", got.Executable)
	}
	if want := systemctlArgsFor(DefaultServiceUnits); !slices.Equal(got.Args, want) {
		t.Fatalf("systemctl argv = %q, want %q", got.Args, want)
	}
	if got.Timeout != DefaultCommandTimeout {
		t.Fatalf("timeout = %v, want %v", got.Timeout, DefaultCommandTimeout)
	}
	if len(facts.Items) != 4 {
		t.Fatalf("got %d service facts, want 4", len(facts.Items))
	}
	want := []ServiceFact{
		{Unit: "ssh.service", LoadState: "loaded", ActiveState: "active", SubState: "running", Status: ServiceRunning},
		{Unit: "kea-dhcp4-server.service", LoadState: "loaded", ActiveState: "active", SubState: "running", Status: ServiceRunning},
		{Unit: "kea-dhcp6-server.service", LoadState: "loaded", ActiveState: "inactive", SubState: "dead", Status: ServiceStopped},
		{Unit: "pdns-recursor.service", LoadState: "loaded", ActiveState: "failed", SubState: "failed", Status: ServiceFailed},
	}
	for i := range want {
		if facts.Items[i] != want[i] {
			t.Errorf("items[%d] = %+v, want %+v", i, facts.Items[i], want[i])
		}
	}
}

func TestServicesStatesAndFallbacks(t *testing.T) {
	units := []string{"ssh.service", "kea-dhcp4-server.service", "kea-dhcp6-server.service", "pdns-recursor.service"}
	output := "Id=ssh.service\nLoadState=loaded\nActiveState=activating\nSubState=start\n\n" +
		"Id=kea-dhcp4-server.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		if !slices.Equal(args, systemctlArgsFor(units)) {
			t.Errorf("unexpected argv %q", args)
		}
		return okOutcome(output)
	})
	facts := New(Options{Runner: runner, ServiceUnits: units}).Services(context.Background())
	if !facts.Available || len(facts.Items) != 4 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if facts.Items[0].Status != ServiceStarting {
		t.Errorf("ssh status = %q, want starting", facts.Items[0].Status)
	}
	if facts.Items[1].Status != ServiceAbsent || facts.Items[1].LoadState != "not-found" {
		t.Errorf("kea4 = %+v, want absent/not-found", facts.Items[1])
	}
	for _, idx := range []int{2, 3} {
		if facts.Items[idx].Status != ServiceUnknown || facts.Items[idx].LoadState != "" {
			t.Errorf("missing block items[%d] = %+v, want unknown with empty raw states", idx, facts.Items[idx])
		}
	}

	// Output without Id= lines is aligned by request order.
	noID := "LoadState=loaded\nActiveState=active\nSubState=running\n\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n"
	runner = RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		return okOutcome(noID)
	})
	facts = New(Options{Runner: runner, ServiceUnits: []string{"ssh.service", "kea-dhcp4-server.service"}}).Services(context.Background())
	if !facts.Available || len(facts.Items) != 2 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if facts.Items[0].Unit != "ssh.service" || facts.Items[0].Status != ServiceRunning || facts.Items[1].Unit != "kea-dhcp4-server.service" || facts.Items[1].Status != ServiceStopped {
		t.Fatalf("order alignment failed: %+v", facts.Items)
	}
}

func TestServicesFailureAndDisable(t *testing.T) {
	t.Run("systemctl fails", func(t *testing.T) {
		runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
			return CommandOutcome{ExitCode: 1, Stderr: "System has not been booted with systemd as init system (PID 1).\nCan't operate."}, errString("exit status 1")
		})
		facts := New(Options{Runner: runner}).Services(context.Background())
		if facts.Available || len(facts.Items) != 0 || facts.Items == nil {
			t.Fatalf("unexpected facts: %+v", facts)
		}
		if len(facts.Errors) != 1 || facts.Errors[0] != "systemctl: System has not been booted with systemd as init system (PID 1)." {
			t.Fatalf("errors = %v", facts.Errors)
		}
	})
	t.Run("missing systemctl", func(t *testing.T) {
		facts := New(Options{Runner: missingRunner()}).Services(context.Background())
		if facts.Available || len(facts.Errors) != 1 || facts.Errors[0] != "systemctl: executable not found" {
			t.Fatalf("unexpected facts: %+v", facts)
		}
	})
	t.Run("disabled with empty unit list", func(t *testing.T) {
		runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
			t.Error("runner must not be called when service probing is disabled")
			return okOutcome("")
		})
		facts := New(Options{Runner: runner, ServiceUnits: []string{}}).Services(context.Background())
		if facts.Available || len(facts.Errors) != 0 || facts.Items == nil || len(facts.Items) != 0 {
			t.Fatalf("disabled services should be unavailable without errors: %+v", facts)
		}
	})
}

func TestServicesDropUnsafeUnits(t *testing.T) {
	configured := []string{"--help", "ssh.service; reboot", "ssh.service", "kea-dhcp4-server.service", "-x.service", "bad name.service", strings.Repeat("a", 200)}
	wantUnits := []string{"ssh.service", "kea-dhcp4-server.service"}
	var got []string
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		got = append([]string(nil), args...)
		return okOutcome("Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\nId=kea-dhcp4-server.service\nLoadState=loaded\nActiveState=active\nSubState=running\n")
	})
	facts := New(Options{Runner: runner, ServiceUnits: configured}).Services(context.Background())
	if !slices.Equal(got, systemctlArgsFor(wantUnits)) {
		t.Fatalf("systemctl argv = %q, want only validated units %q", got, wantUnits)
	}
	if !facts.Available || len(facts.Items) != 2 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if !slices.Equal(validUnits(configured), wantUnits) {
		t.Fatalf("validUnits = %q, want %q", validUnits(configured), wantUnits)
	}
}
