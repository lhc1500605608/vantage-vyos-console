package containers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestParseContainerStatsDockerFormat(t *testing.T) {
	raw := map[string]any{
		"cpu_stats": map[string]any{
			"cpu_usage":        map[string]any{"total_usage": float64(150_000_000), "percpu_usage": []any{1.0, 2.0}},
			"system_cpu_usage": float64(3_000_000_000),
			"online_cpus":      float64(2),
		},
		"precpu_stats": map[string]any{
			"cpu_usage":        map[string]any{"total_usage": float64(50_000_000)},
			"system_cpu_usage": float64(1_000_000_000),
		},
		"memory_stats": map[string]any{"usage": float64(734_003_200)},
		"networks": map[string]any{
			"eth0": map[string]any{"rx_bytes": float64(1024), "tx_bytes": float64(2048)},
			"eth1": map[string]any{"rx_bytes": float64(512), "tx_bytes": float64(256)},
		},
	}
	stats, err := parseContainerStats(raw)
	if err != nil {
		t.Fatalf("parse docker stats: %v", err)
	}
	if stats.CPUPercent == nil || *stats.CPUPercent < 9.999999 || *stats.CPUPercent > 10.000001 {
		t.Fatalf("cpu = %v, want 10", stats.CPUPercent)
	}
	if stats.MemoryBytes == nil || *stats.MemoryBytes != 734_003_200 {
		t.Fatalf("memory = %v, want 734003200", stats.MemoryBytes)
	}
	if stats.NetworkRxBytes == nil || *stats.NetworkRxBytes != 1536 || stats.NetworkTxBytes == nil || *stats.NetworkTxBytes != 2304 {
		t.Fatalf("network = rx %v tx %v, want 1536 / 2304", stats.NetworkRxBytes, stats.NetworkTxBytes)
	}
}

func TestParseContainerStatsPodmanFormatAndMissingNetworks(t *testing.T) {
	raw := safeJSON([]byte(`{"CPU":23.5,"MemUsage":104857600,"NetInput":4096,"NetOutput":8192}`))
	stats, err := parseContainerStats(raw)
	if err != nil {
		t.Fatalf("parse podman stats: %v", err)
	}
	if stats.CPUPercent == nil || *stats.CPUPercent != 23.5 {
		t.Fatalf("cpu = %v, want 23.5", stats.CPUPercent)
	}
	if stats.MemoryBytes == nil || *stats.MemoryBytes != 104_857_600 {
		t.Fatalf("memory = %v, want 104857600", stats.MemoryBytes)
	}
	if stats.NetworkRxBytes == nil || *stats.NetworkRxBytes != 4096 || stats.NetworkTxBytes == nil || *stats.NetworkTxBytes != 8192 {
		t.Fatalf("network = rx %v tx %v, want 4096 / 8192", stats.NetworkRxBytes, stats.NetworkTxBytes)
	}

	withoutNetwork, err := parseContainerStats(map[string]any{
		"cpuPercent": 1.25,
		"memory_stats": map[string]any{
			"usage": float64(2048),
		},
	})
	if err != nil {
		t.Fatalf("parse stats without networks: %v", err)
	}
	if withoutNetwork.NetworkRxBytes != nil || withoutNetwork.NetworkTxBytes != nil {
		t.Fatalf("missing networks map must stay nil, got rx %v tx %v", withoutNetwork.NetworkRxBytes, withoutNetwork.NetworkTxBytes)
	}

	emptyNetwork, err := parseContainerStats(map[string]any{
		"CPU":      float64(0),
		"MemUsage": float64(0),
		"networks": map[string]any{"eth0": map[string]any{"rx_bytes": float64(0), "tx_bytes": float64(0)}},
	})
	if err != nil {
		t.Fatalf("parse zero stats: %v", err)
	}
	if emptyNetwork.CPUPercent == nil || *emptyNetwork.CPUPercent != 0 || emptyNetwork.MemoryBytes == nil || *emptyNetwork.MemoryBytes != 0 {
		t.Fatalf("explicit zero CPU/memory should remain known: %+v", emptyNetwork)
	}
	if emptyNetwork.NetworkRxBytes == nil || *emptyNetwork.NetworkRxBytes != 0 || emptyNetwork.NetworkTxBytes == nil || *emptyNetwork.NetworkTxBytes != 0 {
		t.Fatalf("reported zero network counters should remain known zero: %+v", emptyNetwork)
	}

	if _, err := parseContainerStats(map[string]any{"unrelated": true}); err == nil {
		t.Fatal("stats payload without any supported metric should be rejected")
	}
	if _, err := parseContainerStats(nil); err == nil {
		t.Fatal("nil stats payload should be rejected")
	}
}

func TestLiveContainerStatsOverHTTP(t *testing.T) {
	var (
		mu       sync.Mutex
		requests []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.URL.RequestURI())
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/_ping":
			w.Header().Set("Api-Version", "1.41")
			w.Header().Set("Server", "Podman/5.4.2")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/c1/stats":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cpu_stats": map[string]any{
					"cpu_usage":        map[string]any{"total_usage": float64(150_000_000)},
					"system_cpu_usage": float64(3_000_000_000),
					"online_cpus":      float64(2),
				},
				"precpu_stats": map[string]any{
					"cpu_usage":        map[string]any{"total_usage": float64(50_000_000)},
					"system_cpu_usage": float64(1_000_000_000),
				},
				"memory_stats": map[string]any{"usage": float64(734_003_200)},
				"networks":     map[string]any{"eth0": map[string]any{"rx_bytes": float64(1234), "tx_bytes": float64(5678)}},
			})
		default:
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "not found"})
		}
	}))
	t.Cleanup(server.Close)

	backend, err := NewLiveBackend(LiveOptions{
		Host:      "tcp://" + strings.TrimPrefix(server.URL, "http://"),
		TimeoutMs: 1000,
	})
	if err != nil {
		t.Fatalf("new live backend: %v", err)
	}
	stats, err := backend.ContainerStats(context.Background(), "c1")
	if err != nil {
		t.Fatalf("container stats: %v", err)
	}
	if stats.CPUPercent == nil || *stats.CPUPercent < 9.999999 || *stats.CPUPercent > 10.000001 {
		t.Fatalf("cpu = %v, want 10", stats.CPUPercent)
	}
	if stats.MemoryBytes == nil || *stats.MemoryBytes != 734_003_200 {
		t.Fatalf("memory = %v, want 734003200", stats.MemoryBytes)
	}
	if stats.NetworkRxBytes == nil || *stats.NetworkRxBytes != 1234 || stats.NetworkTxBytes == nil || *stats.NetworkTxBytes != 5678 {
		t.Fatalf("network = rx %v tx %v, want 1234 / 5678", stats.NetworkRxBytes, stats.NetworkTxBytes)
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, request := range requests {
		if request == "/v1.41/containers/c1/stats?stream=false" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected non-streaming stats request, got %v", requests)
	}
}
