package hostfacts

import (
	"context"
	"fmt"
	"io/fs"
	"math"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// Health collects host health from procfs, sysfs and statfs. Every source is
// optional: a source that cannot be read leaves its value nil (or empty) and
// records a diagnostic in Health.Errors; it never yields a fabricated zero.
func (c *Collector) Health(ctx context.Context) Health {
	health := Health{
		CPUCores:     runtime.NumCPU(),
		Temperatures: []TemperatureReading{},
		Errors:       []string{},
	}
	health.CPU = c.readCPUUsage(&health.Errors)
	health.Load = c.readLoadAverage(&health.Errors)
	health.Memory = c.readMemoryInfo(&health.Errors)
	health.UptimeSeconds = c.readUptime(&health.Errors)
	health.Disks.Root = c.readDiskUsage("/", &health.Errors)
	health.Disks.Config = c.readDiskUsage("/config", &health.Errors)
	health.Temperatures, health.MaxTemperatureCelsius = c.readTemperatures()
	health.EDAC = c.readEDAC()
	health.Services = c.Services(ctx)
	return health
}

type cpuSample struct {
	busy  uint64
	total uint64
	cpus  int
}

// parseProcStat reads the aggregate "cpu" line of /proc/stat and counts the
// per-CPU lines. Busy time is user+nice+system+irq+softirq+steal; idle and
// iowait count as non-busy. guest/guest_nice are already included in user and
// nice by the kernel, so they are not added again.
func parseProcStat(data string) (cpuSample, bool) {
	var sample cpuSample
	haveAggregate := false
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		if name := fields[0]; name != "cpu" {
			if suffix := strings.TrimPrefix(name, "cpu"); suffix != "" && allDigits(suffix) {
				sample.cpus++
			}
			continue
		}
		if len(fields) < 5 {
			return cpuSample{}, false
		}
		var busy uint64
		for _, index := range [...]int{1, 2, 3, 6, 7, 8} {
			value, ok := procStatField(fields, index)
			if !ok || busy > math.MaxUint64-value {
				return cpuSample{}, false
			}
			busy += value
		}
		idle, ok := procStatField(fields, 4)
		if !ok {
			return cpuSample{}, false
		}
		iowait, ok := procStatField(fields, 5)
		if !ok {
			return cpuSample{}, false
		}
		total := busy
		for _, value := range [...]uint64{idle, iowait} {
			if total > math.MaxUint64-value {
				return cpuSample{}, false
			}
			total += value
		}
		sample.busy = busy
		sample.total = total
		haveAggregate = true
	}
	if !haveAggregate {
		return cpuSample{}, false
	}
	return sample, true
}

func procStatField(fields []string, index int) (uint64, bool) {
	if index >= len(fields) {
		return 0, true
	}
	value, err := strconv.ParseUint(fields[index], 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// readCPUUsage returns overall CPU utilisation from the delta of two
// /proc/stat samples. The first sample establishes a baseline and returns nil;
// counter resets, CPU hotplug and malformed counters also return nil instead of
// a fabricated value. With no jiffy progress the last computed value is reused.
func (c *Collector) readCPUUsage(errs *[]string) *float64 {
	data, _, err := readFileLimited(c.fsys, "proc/stat", MaxProcFileBytes)
	if err != nil {
		*errs = appendError(*errs, "proc/stat: "+fsErrorText(err))
		return nil
	}
	sample, ok := parseProcStat(string(data))
	if !ok {
		*errs = appendError(*errs, "proc/stat: malformed cpu counters")
		return nil
	}

	c.cpuMu.Lock()
	defer c.cpuMu.Unlock()
	prev := c.cpuPrev
	if prev == nil {
		c.cpuPrev = &sample
		c.cpuLast = nil
		return nil
	}
	// A changed online CPU count (hotplug) or a counter moving backwards
	// (reset) makes the delta meaningless until a new baseline exists.
	if sample.cpus != prev.cpus || sample.total < prev.total || sample.busy < prev.busy {
		c.cpuPrev = &sample
		c.cpuLast = nil
		return nil
	}
	deltaTotal := sample.total - prev.total
	deltaBusy := sample.busy - prev.busy
	if deltaBusy > deltaTotal {
		// idle/iowait moved backwards; restart the baseline.
		c.cpuPrev = &sample
		c.cpuLast = nil
		return nil
	}
	c.cpuPrev = &sample
	if deltaTotal == 0 {
		return cloneFloatPtr(c.cpuLast)
	}
	percent := float64(deltaBusy) / float64(deltaTotal) * 100
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}
	c.cpuLast = &percent
	return cloneFloatPtr(c.cpuLast)
}

func cloneFloatPtr(value *float64) *float64 {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func (c *Collector) readLoadAverage(errs *[]string) *LoadAverage {
	data, _, err := readFileLimited(c.fsys, "proc/loadavg", 4096)
	if err != nil {
		*errs = appendError(*errs, "proc/loadavg: "+fsErrorText(err))
		return nil
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		*errs = appendError(*errs, "proc/loadavg: malformed (expected 3 load values)")
		return nil
	}
	values := make([]*float64, 3)
	parsed := 0
	for i := 0; i < 3; i++ {
		value, perr := strconv.ParseFloat(fields[i], 64)
		if perr != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			continue
		}
		v := value
		values[i] = &v
		parsed++
	}
	if parsed == 0 {
		*errs = appendError(*errs, "proc/loadavg: no parseable load values")
		return nil
	}
	return &LoadAverage{Load1: values[0], Load5: values[1], Load15: values[2]}
}

func (c *Collector) readMemoryInfo(errs *[]string) *MemoryInfo {
	data, _, err := readFileLimited(c.fsys, "proc/meminfo", 512<<10)
	if err != nil {
		*errs = appendError(*errs, "proc/meminfo: "+fsErrorText(err))
		return nil
	}
	values := map[string]uint64{}
	for _, line := range strings.Split(string(data), "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		value, perr := strconv.ParseUint(fields[0], 10, 64)
		if perr != nil {
			continue
		}
		unit := ""
		if len(fields) > 1 {
			unit = fields[1]
		}
		switch unit {
		case "":
		case "kB":
			if value > math.MaxUint64/1024 {
				continue
			}
			value *= 1024
		default:
			continue
		}
		values[strings.TrimSpace(key)] = value
	}
	get := func(key string) *uint64 {
		value, ok := values[key]
		if !ok {
			return nil
		}
		v := value
		return &v
	}
	info := &MemoryInfo{
		TotalBytes:     get("MemTotal"),
		FreeBytes:      get("MemFree"),
		AvailableBytes: get("MemAvailable"),
		SwapTotalBytes: get("SwapTotal"),
		SwapFreeBytes:  get("SwapFree"),
	}
	if info.TotalBytes == nil && info.FreeBytes == nil && info.AvailableBytes == nil &&
		info.SwapTotalBytes == nil && info.SwapFreeBytes == nil {
		*errs = appendError(*errs, "proc/meminfo: no recognized fields")
		return nil
	}
	if info.TotalBytes != nil && info.AvailableBytes != nil && *info.TotalBytes >= *info.AvailableBytes {
		used := *info.TotalBytes - *info.AvailableBytes
		info.UsedBytes = &used
	}
	if info.SwapTotalBytes != nil && info.SwapFreeBytes != nil && *info.SwapTotalBytes >= *info.SwapFreeBytes {
		used := *info.SwapTotalBytes - *info.SwapFreeBytes
		info.SwapUsedBytes = &used
	}
	return info
}

func (c *Collector) readUptime(errs *[]string) *float64 {
	data, _, err := readFileLimited(c.fsys, "proc/uptime", 4096)
	if err != nil {
		*errs = appendError(*errs, "proc/uptime: "+fsErrorText(err))
		return nil
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		*errs = appendError(*errs, "proc/uptime: malformed")
		return nil
	}
	value, perr := strconv.ParseFloat(fields[0], 64)
	if perr != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		*errs = appendError(*errs, "proc/uptime: malformed uptime value")
		return nil
	}
	return &value
}

func (c *Collector) readDiskUsage(mount string, errs *[]string) *DiskUsage {
	info, err := c.statFS(mount)
	if err != nil {
		*errs = appendError(*errs, fmt.Sprintf("statfs %s: %s", mount, fsErrorText(err)))
		return nil
	}
	if info.BlockSize == 0 {
		*errs = appendError(*errs, fmt.Sprintf("statfs %s: invalid block size", mount))
		return nil
	}
	usedBlocks := info.Blocks
	if info.Bfree < usedBlocks {
		usedBlocks -= info.Bfree
	} else {
		usedBlocks = 0
	}
	availBlocks := info.Bavail
	if availBlocks > info.Blocks {
		availBlocks = info.Blocks
	}
	usage := &DiskUsage{Path: mount}
	if total, ok := mulBytes(info.Blocks, info.BlockSize); ok {
		usage.TotalBytes = &total
	}
	used, usedOK := mulBytes(usedBlocks, info.BlockSize)
	if usedOK {
		usage.UsedBytes = &used
	}
	if avail, ok := mulBytes(availBlocks, info.BlockSize); ok {
		usage.AvailableBytes = &avail
	}
	if usage.TotalBytes != nil && usage.UsedBytes != nil && *usage.TotalBytes > 0 {
		percent := float64(*usage.UsedBytes) / float64(*usage.TotalBytes) * 100
		usage.UsedPercent = &percent
	}
	return usage
}

func mulBytes(count, size uint64) (uint64, bool) {
	if count == 0 {
		return 0, true
	}
	if size == 0 || count > math.MaxUint64/size {
		return 0, false
	}
	return count * size, true
}

// readTemperatures reads /sys/class/thermal/thermal_zone*/temp and
// /sys/class/hwmon/hwmon*/temp*_input (millidegrees Celsius). Missing or
// bogus readings are skipped; an empty result means temperature is unknown.
func (c *Collector) readTemperatures() ([]TemperatureReading, *float64) {
	readings := []TemperatureReading{}
	if entries, err := fs.ReadDir(c.fsys, "sys/class/thermal"); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, "thermal_zone") || !safeFSName(name) {
				continue
			}
			if len(readings) >= MaxTemperatureSensors {
				break
			}
			base := "sys/class/thermal/" + name
			milli, ok := c.readIntFile(base + "/temp")
			if !ok || !plausibleMillidegrees(milli) {
				continue
			}
			label := sanitizeLine(c.readSmallText(base+"/type", 128), 80)
			if label == "" {
				label = name
			}
			readings = append(readings, TemperatureReading{
				Source: "thermal/" + name, Kind: "thermal", Label: label, Celsius: float64(milli) / 1000,
			})
		}
	}
	if entries, err := fs.ReadDir(c.fsys, "sys/class/hwmon"); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, "hwmon") || !safeFSName(name) {
				continue
			}
			base := "sys/class/hwmon/" + name
			chip := sanitizeLine(c.readSmallText(base+"/name", 128), 64)
			files, rerr := fs.ReadDir(c.fsys, base)
			if rerr != nil {
				continue
			}
			for _, file := range files {
				if len(readings) >= MaxTemperatureSensors {
					break
				}
				filename := file.Name()
				if !isHwmonTempInput(filename) {
					continue
				}
				milli, ok := c.readIntFile(base + "/" + filename)
				if !ok || !plausibleMillidegrees(milli) {
					continue
				}
				stem := strings.TrimSuffix(filename, "_input")
				label := sanitizeLine(c.readSmallText(base+"/"+stem+"_label", 128), 64)
				if label == "" {
					label = stem
					if chip != "" {
						label = chip + " " + stem
					}
				}
				readings = append(readings, TemperatureReading{
					Source: "hwmon/" + name + "/" + filename, Kind: "hwmon", Chip: chip, Label: label, Celsius: float64(milli) / 1000,
				})
			}
		}
	}
	sort.SliceStable(readings, func(i, j int) bool { return readings[i].Source < readings[j].Source })
	var hottest *float64
	for i := range readings {
		value := readings[i].Celsius
		if hottest == nil || value > *hottest {
			v := value
			hottest = &v
		}
	}
	return readings, hottest
}

func plausibleMillidegrees(value int64) bool {
	return value >= -100000 && value <= 300000
}

// isHwmonTempInput matches tempN_input (for example temp1_input).
func isHwmonTempInput(name string) bool {
	if !strings.HasPrefix(name, "temp") || !strings.HasSuffix(name, "_input") {
		return false
	}
	digits := strings.TrimSuffix(strings.TrimPrefix(name, "temp"), "_input")
	if len(digits) == 0 || len(digits) > 2 {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (c *Collector) readSmallText(rel string, limit int64) string {
	data, _, err := readFileLimited(c.fsys, rel, limit)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (c *Collector) readIntFile(rel string) (int64, bool) {
	text := c.readSmallText(rel, 64)
	if text == "" {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

// readEDAC reads machine-check error counters from
// /sys/devices/system/edac/mc/mcN/{ce_count,ue_count}. It returns nil when no
// EDAC controller is exposed (EDAC unavailable or not loaded), never zeros.
func (c *Collector) readEDAC() *EDACInfo {
	entries, err := fs.ReadDir(c.fsys, "sys/devices/system/edac/mc")
	if err != nil {
		return nil
	}
	info := &EDACInfo{Controllers: []EDACController{}}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "mc") || !safeFSName(name) {
			continue
		}
		if len(info.Controllers) >= MaxEDACControllers {
			break
		}
		base := "sys/devices/system/edac/mc/" + name
		controller := EDACController{Name: name}
		haveAny := false
		if ce, ok := c.readUintFile(base + "/ce_count"); ok {
			value := ce
			controller.CorrectableErrors = &value
			haveAny = true
		}
		if ue, ok := c.readUintFile(base + "/ue_count"); ok {
			value := ue
			controller.UncorrectableErrors = &value
			haveAny = true
		}
		if !haveAny {
			continue
		}
		info.Controllers = append(info.Controllers, controller)
	}
	if len(info.Controllers) == 0 {
		return nil
	}
	if sum, ok := sumIfComplete(info.Controllers, func(ctrl EDACController) *uint64 { return ctrl.CorrectableErrors }); ok {
		info.CorrectableErrors = &sum
	}
	if sum, ok := sumIfComplete(info.Controllers, func(ctrl EDACController) *uint64 { return ctrl.UncorrectableErrors }); ok {
		info.UncorrectableErrors = &sum
	}
	return info
}

func (c *Collector) readUintFile(rel string) (uint64, bool) {
	text := c.readSmallText(rel, 64)
	if text == "" {
		return 0, false
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

// sumIfComplete sums a counter across controllers only when every controller
// reported it (and the sum does not overflow).
func sumIfComplete(controllers []EDACController, pick func(EDACController) *uint64) (uint64, bool) {
	var total uint64
	for _, controller := range controllers {
		value := pick(controller)
		if value == nil {
			return 0, false
		}
		if total > math.MaxUint64-*value {
			return 0, false
		}
		total += *value
	}
	return total, true
}

// Services observes the configured systemd units with a single fixed
// `systemctl show` invocation. It only reports what systemd reports: a missing
// systemctl or a failed call leaves the section unavailable rather than
// guessing.
func (c *Collector) Services(ctx context.Context) ServiceFacts {
	facts := ServiceFacts{Items: []ServiceFact{}}
	if len(c.serviceUnits) == 0 {
		return facts
	}
	args := []string{"show", "--no-pager", "-p", "Id", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState"}
	args = append(args, c.serviceUnits...)
	outcome, err := c.runFixed(ctx, "systemctl", c.systemctlPaths, args)
	if msg := commandFailure("systemctl", outcome, err); msg != "" {
		facts.Errors = appendError(facts.Errors, msg)
		return facts
	}
	if len(outcome.Stdout) > MaxCommandOutputBytes {
		facts.Truncated = true
		facts.Errors = appendError(facts.Errors, fmt.Sprintf("systemctl: output exceeded %d bytes", MaxCommandOutputBytes))
		return facts
	}
	facts.Items = parseSystemctlShow(outcome.Stdout, c.serviceUnits)
	facts.Available = true
	return facts
}

// parseSystemctlShow parses `systemctl show -p Id -p LoadState -p ActiveState
// -p SubState unit...` output (one Key=Value block per unit, blocks separated
// by a blank line) and returns one fact per requested unit in request order.
// Requested units without a block are reported as unknown.
func parseSystemctlShow(output string, units []string) []ServiceFact {
	found := map[string]ServiceFact{}
	nextUnit := 0
	for _, block := range splitSystemctlBlocks(output) {
		props := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			props[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
		unit := props["Id"]
		if unit == "" {
			if nextUnit >= len(units) {
				continue
			}
			unit = units[nextUnit]
		}
		nextUnit++
		fact := ServiceFact{
			Unit:        unit,
			LoadState:   props["LoadState"],
			ActiveState: props["ActiveState"],
			SubState:    props["SubState"],
		}
		fact.Status = serviceStatus(fact.LoadState, fact.ActiveState)
		found[unit] = fact
	}
	items := make([]ServiceFact, 0, len(units))
	for _, unit := range units {
		if fact, ok := found[unit]; ok {
			items = append(items, fact)
			continue
		}
		items = append(items, ServiceFact{Unit: unit, Status: ServiceUnknown})
	}
	return items
}

func splitSystemctlBlocks(output string) []string {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	blocks := []string{}
	var current []string
	for _, line := range strings.Split(normalized, "\n") {
		if strings.TrimSpace(line) == "" {
			if len(current) > 0 {
				blocks = append(blocks, strings.Join(current, "\n"))
				current = nil
			}
			continue
		}
		current = append(current, line)
	}
	if len(current) > 0 {
		blocks = append(blocks, strings.Join(current, "\n"))
	}
	return blocks
}

func serviceStatus(loadState, activeState string) string {
	load := strings.ToLower(strings.TrimSpace(loadState))
	active := strings.ToLower(strings.TrimSpace(activeState))
	if load == "not-found" {
		return ServiceAbsent
	}
	switch active {
	case "active", "reloading", "refreshing":
		return ServiceRunning
	case "activating":
		return ServiceStarting
	case "deactivating":
		return ServiceStopping
	case "inactive":
		return ServiceStopped
	case "failed":
		return ServiceFailed
	}
	return ServiceUnknown
}
