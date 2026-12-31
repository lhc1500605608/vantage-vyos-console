package containers

import (
	"context"
	"math"
	"net/http"
	"time"
)

const maxStatsInt64 = float64(1 << 62)

func nonNegativeFloat(value any) *float64 {
	if f, ok := toFloat(value); ok && f >= 0 {
		return &f
	}
	return nil
}

func nonNegativeInt64(value any) *int64 {
	f, ok := toFloat(value)
	if !ok || f < 0 || f > maxStatsInt64 {
		return nil
	}
	n := int64(f)
	return &n
}

func firstNonNegativeFloat(record map[string]any, keys ...string) *float64 {
	for _, key := range keys {
		if value := nonNegativeFloat(record[key]); value != nil {
			return value
		}
	}
	return nil
}

func firstNonNegativeInt64(record map[string]any, keys ...string) *int64 {
	for _, key := range keys {
		if value := nonNegativeInt64(record[key]); value != nil {
			return value
		}
	}
	return nil
}

func dockerCPUPercent(cpuStats, preCPUStats map[string]any) *float64 {
	if cpuStats == nil || preCPUStats == nil {
		return nil
	}
	cpuUsage := asRecord(cpuStats["cpu_usage"])
	preUsage := asRecord(preCPUStats["cpu_usage"])
	if cpuUsage == nil || preUsage == nil {
		return nil
	}
	total := nonNegativeInt64(cpuUsage["total_usage"])
	preTotal := nonNegativeInt64(preUsage["total_usage"])
	system := nonNegativeInt64(cpuStats["system_cpu_usage"])
	preSystem := nonNegativeInt64(preCPUStats["system_cpu_usage"])
	if total == nil || preTotal == nil || system == nil || preSystem == nil || *total < *preTotal || *system <= *preSystem {
		return nil
	}
	cpus := 1.0
	if online := nonNegativeInt64(cpuStats["online_cpus"]); online != nil && *online > 0 {
		cpus = float64(*online)
	} else if perCPU := asArray(cpuUsage["percpu_usage"]); len(perCPU) > 0 {
		cpus = float64(len(perCPU))
	}
	percent := (float64(*total-*preTotal) / float64(*system-*preSystem)) * cpus * 100
	if percent < 0 || math.IsNaN(percent) || math.IsInf(percent, 0) {
		return nil
	}
	return &percent
}

// parseContainerStats accepts both Docker-compatible stats payloads
// (cpu_stats/memory_stats/networks) and Podman's shorter CPU/MemUsage/NetInput
// shape. A missing networks map yields nil network counters, never zero.
func parseContainerStats(raw any) (ContainerUsageStats, error) {
	record := asRecord(raw)
	if record == nil {
		return ContainerUsageStats{}, unavailable(protocolMessage)
	}
	var out ContainerUsageStats

	explicitCPU := firstNonNegativeFloat(record, "cpuPercent", "CPUPercent", "cpu_percent", "CPU", "AvgCPU", "cpu", "avg_cpu")
	if explicitCPU != nil {
		out.CPUPercent = explicitCPU
	} else {
		cpuStats := asRecord(record["cpu_stats"])
		if cpuStats == nil {
			cpuStats = asRecord(record["CPUStats"])
		}
		preCPUStats := asRecord(record["precpu_stats"])
		if preCPUStats == nil {
			preCPUStats = asRecord(record["PreCPUStats"])
		}
		out.CPUPercent = dockerCPUPercent(cpuStats, preCPUStats)
	}

	if cpuStats := asRecord(record["cpu_stats"]); cpuStats != nil {
		if usage := asRecord(cpuStats["cpu_usage"]); usage != nil {
			out.CPUTotalUsage = nonNegativeInt64(usage["total_usage"])
		}
	}
	if memoryStats := asRecord(record["memory_stats"]); memoryStats != nil {
		out.MemoryBytes = nonNegativeInt64(memoryStats["usage"])
	}
	if out.MemoryBytes == nil {
		out.MemoryBytes = firstNonNegativeInt64(record, "memUsage", "memoryBytes", "MemUsage", "mem_usage", "memory_usage")
	}

	var rxTotal, txTotal int64
	rxKnown, txKnown := false, false
	networks := asRecord(record["networks"])
	if networks == nil {
		networks = asRecord(record["Networks"])
	}
	for _, rawNetwork := range networks {
		entry := asRecord(rawNetwork)
		if entry == nil {
			continue
		}
		if rx := nonNegativeInt64(entry["rx_bytes"]); rx != nil {
			rxTotal += *rx
			rxKnown = true
		}
		if tx := nonNegativeInt64(entry["tx_bytes"]); tx != nil {
			txTotal += *tx
			txKnown = true
		}
	}
	if !rxKnown {
		if rx := firstNonNegativeInt64(record, "networkRxBytes", "NetInput", "net_input", "rxBytes", "rx_bytes"); rx != nil {
			rxTotal = *rx
			rxKnown = true
		}
	}
	if !txKnown {
		if tx := firstNonNegativeInt64(record, "networkTxBytes", "NetOutput", "net_output", "txBytes", "tx_bytes"); tx != nil {
			txTotal = *tx
			txKnown = true
		}
	}
	if rxKnown {
		out.NetworkRxBytes = &rxTotal
	}
	if txKnown {
		out.NetworkTxBytes = &txTotal
	}

	if out.CPUPercent == nil && out.CPUTotalUsage == nil && out.MemoryBytes == nil && out.NetworkRxBytes == nil && out.NetworkTxBytes == nil {
		return ContainerUsageStats{}, unavailable(protocolMessage)
	}
	return out, nil
}

// ContainerStats reads one non-streaming stats sample from a running container.
func (b *LiveBackend) ContainerStats(ctx context.Context, reference string) (ContainerUsageStats, error) {
	segment, err := encodeSegment(reference)
	if err != nil {
		return ContainerUsageStats{}, err
	}
	timeout := b.timeout
	if timeout > 2*time.Second {
		timeout = 2 * time.Second
	}
	timeoutMs := int(timeout / time.Millisecond)
	if timeoutMs < 1 {
		timeoutMs = 1
	}
	raw, err := b.api(ctx, http.MethodGet, "/containers/"+segment+"/stats?stream=false", apiContext{
		label:    "读取容器资源统计",
		notFound: "找不到指定的容器。",
	}, apiOptions{timeoutMs: timeoutMs})
	if err != nil {
		return ContainerUsageStats{}, err
	}
	return parseContainerStats(raw)
}
