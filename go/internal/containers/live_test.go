package containers

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakePodman struct {
	mu                   sync.Mutex
	requests             []string
	containerStates      map[string]string
	createPayload        map[string]any
	connectPayload       map[string]any
	networkCreatePayload map[string]any
	createdNetworks      map[string]map[string]any
	pulledQueries        []string
	deleteQueries        []string
	started              int
	stopped              int
	restarted            int
}

func newFakePodman() *fakePodman {
	return &fakePodman{
		containerStates: map[string]string{"newcid": "running"},
		createdNetworks: map[string]map[string]any{},
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func muxLogFrame(stream byte, text string) []byte {
	frame := make([]byte, 8+len(text))
	frame[0] = stream
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(text)))
	copy(frame[8:], text)
	return frame
}

func (f *fakePodman) record(entry string) {
	f.mu.Lock()
	f.requests = append(f.requests, entry)
	f.mu.Unlock()
}

func (f *fakePodman) hasRequest(entry string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range f.requests {
		if item == entry {
			return true
		}
	}
	return false
}

func (f *fakePodman) inspectNewContainer() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	state := f.containerStates["newcid"]
	if state == "" {
		state = "running"
	}
	labels := map[string]any{}
	cmd := []any{}
	image := ""
	if f.createPayload != nil {
		if l, ok := f.createPayload["Labels"].(map[string]any); ok {
			labels = l
		}
		if c, ok := f.createPayload["Cmd"].([]any); ok {
			cmd = c
		}
		image, _ = f.createPayload["Image"].(string)
	}
	status := "running"
	exitCode := 0
	startedAt := "2026-12-28T00:00:01.000Z"
	stateObj := map[string]any{"Status": status, "Running": true, "ExitCode": exitCode, "StartedAt": startedAt}
	if state != "running" {
		stateObj = map[string]any{"Status": "exited", "Running": false, "ExitCode": 0, "StartedAt": startedAt, "FinishedAt": "2026-12-28T00:05:00.000Z"}
	} else {
		stateObj["Health"] = map[string]any{"Status": "healthy"}
	}
	return map[string]any{
		"Id":              "newcid",
		"Name":            "/vantage-new",
		"Created":         "2026-12-28T00:00:00.000Z",
		"Image":           image,
		"State":           stateObj,
		"Config":          map[string]any{"Image": image, "Labels": labels, "Cmd": cmd, "Entrypoint": nil},
		"HostConfig":      map[string]any{"PortBindings": map[string]any{}},
		"NetworkSettings": map[string]any{"Ports": map[string]any{"80/tcp": []any{map[string]any{"HostIp": "127.0.0.1", "HostPort": "18080"}}}},
		"RestartCount":    0,
	}
}

func (f *fakePodman) networkByID(id string) (map[string]any, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if payload, ok := f.createdNetworks[id]; ok {
		network := map[string]any{"Id": id, "Name": payload["Name"], "Driver": "bridge", "Scope": "local", "Internal": payload["Internal"], "Containers": map[string]any{}}
		if ipam, ok := payload["IPAM"]; ok {
			network["IPAM"] = ipam
		}
		return network, true
	}
	if id == "net-apps" {
		return map[string]any{
			"Id": "net-apps", "Name": "vantage-apps", "Driver": "bridge", "Scope": "local", "Internal": false,
			"IPAM":       map[string]any{"Config": []any{map[string]any{"Subnet": "172.28.0.0/16", "Gateway": "172.28.0.1"}}},
			"Containers": map[string]any{"cid1": map[string]any{"Name": "vantage-adguard"}},
			"Created":    "2026-12-01T00:00:00Z",
		}, true
	}
	switch id {
	case "custom-net", "custom-id":
		return map[string]any{
			"Id": "custom-id", "Name": "custom-net", "Driver": "bridge", "Scope": "local",
			"IPAM":       map[string]any{"Config": []any{map[string]any{"Subnet": "172.30.0.0/24"}}},
			"Containers": map[string]any{},
			"Created":    "2026-12-02T00:00:00Z",
		}, true
	case "bridge":
		return map[string]any{"Id": "bridge", "Name": "bridge", "Driver": "bridge", "Scope": "local", "IPAM": map[string]any{"Config": []any{}}, "Containers": map[string]any{}}, true
	}
	return nil, false
}

func (f *fakePodman) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	for _, prefix := range []string{"/v1.41", "/v1.44", "/v1.47"} {
		if strings.HasPrefix(path, prefix+"/") {
			path = strings.TrimPrefix(path, prefix)
			break
		}
	}
	f.record(r.Method + " " + r.URL.RequestURI())
	switch {
	case r.Method == http.MethodGet && path == "/_ping":
		w.Header().Set("Api-Version", "1.41")
		w.Header().Set("Server", "Podman/5.4.2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	case r.Method == http.MethodGet && path == "/version":
		writeJSON(w, 200, map[string]any{
			"ApiVersion": "1.41", "Version": "5.4.2",
			"Components": []any{map[string]any{"Name": "Podman Engine", "Version": "5.4.2", "Details": map[string]any{"Os": "linux", "Arch": "amd64"}}},
		})
	case r.Method == http.MethodGet && path == "/info":
		writeJSON(w, 200, map[string]any{
			"ServerVersion": "5.4.2", "OperatingSystem": "linux", "Architecture": "amd64", "NCPU": 4, "MemTotal": 8589934592, "Driver": "overlay",
			"ContainersRunning": 1, "ContainersStopped": 1, "Images": 3,
			"host": map[string]any{"os": "linux", "arch": "amd64", "cpus": 4, "memTotal": 8589934592}, "store": map[string]any{"graphDriverName": "overlay"},
		})
	case r.Method == http.MethodGet && path == "/containers/json":
		writeJSON(w, 200, []any{
			map[string]any{
				"Id": "c1", "Names": []any{"/vantage-adguard"}, "Image": "adguard/adguardhome:latest", "ImageID": "sha256:img1", "Command": "/opt/adguardhome",
				"State": "running", "Status": "Up 2 hours (healthy)", "Created": 1700000000, "SizeRw": 12345,
				"Ports":  []any{map[string]any{"IP": "127.0.0.1", "PrivatePort": 3000, "PublicPort": 8081, "Type": "tcp"}},
				"Labels": map[string]any{"vantage.managed": "true", "vantage.instance": "adguard"},
				"Mounts": []any{map[string]any{"Type": "volume", "Name": "vantage-adguard-work"}},
			},
			map[string]any{
				"Id": "c2", "Names": []any{"/host-nginx"}, "Image": "nginx:latest", "ImageID": "sha256:missing", "Command": "nginx -g daemon off;",
				"State": "exited", "Status": "Exited (0) 2 hours ago", "Created": 1700000100, "SizeRw": 0,
				"Ports": []any{}, "Labels": map[string]any{}, "Mounts": []any{},
			},
			map[string]any{
				"Id": "c3", "Names": []any{"/vantage-probe"}, "Image": "probe:latest", "ImageID": "sha256:probe", "Command": "probe",
				"State": "running", "Status": "Up 1 minute", "Created": 1700000200, "SizeRw": 500,
				"Ports": []any{}, "Labels": map[string]any{"vantage.managed": "true", "vantage.instance": "probe"}, "Mounts": []any{},
			},
		})
	case r.Method == http.MethodGet && path == "/containers/c1/json":
		writeJSON(w, 200, map[string]any{
			"Id": "c1", "Name": "/vantage-adguard", "Created": "2026-12-01T00:00:00Z",
			"State":           map[string]any{"Status": "running", "Health": map[string]any{"Status": "healthy"}, "StartedAt": "2026-12-28T00:00:00.000Z", "ExitCode": 0},
			"Config":          map[string]any{"Image": "adguard/adguardhome:latest", "Cmd": []any{"/opt/adguardhome"}, "Labels": map[string]any{"vantage.managed": "true", "vantage.instance": "adguard"}},
			"HostConfig":      map[string]any{},
			"NetworkSettings": map[string]any{"Ports": map[string]any{"3000/tcp": []any{map[string]any{"HostIp": "127.0.0.1", "HostPort": "8081"}}}},
			"RestartCount":    0, "SizeRw": 12345,
		})
	case r.Method == http.MethodGet && path == "/containers/c3/json":
		writeJSON(w, 200, map[string]any{
			"Id": "c3", "Name": "/vantage-probe", "Created": "2026-12-01T00:00:00Z",
			"State":           map[string]any{"Status": "running", "Health": map[string]any{"Status": "unhealthy"}, "StartedAt": "2026-12-28T00:00:00.000Z"},
			"Config":          map[string]any{"Image": "probe:latest", "Cmd": []any{"probe"}, "Labels": map[string]any{"vantage.managed": "true", "vantage.instance": "probe"}},
			"HostConfig":      map[string]any{},
			"NetworkSettings": map[string]any{"Ports": map[string]any{}},
			"RestartCount":    2, "SizeRw": 500,
		})
	case r.Method == http.MethodGet && path == "/containers/c2/json":
		writeJSON(w, 200, map[string]any{
			"Id": "c2", "Name": "/host-nginx", "Created": "2026-12-01T00:00:00Z",
			"State":           map[string]any{"Status": "exited", "ExitCode": 137, "StartedAt": "0001-01-01T00:00:00Z"},
			"Config":          map[string]any{"Image": "nginx:latest", "Cmd": []any{"nginx"}, "Labels": map[string]any{}},
			"HostConfig":      map[string]any{"PortBindings": map[string]any{}},
			"NetworkSettings": map[string]any{"Ports": map[string]any{}},
		})
	case r.Method == http.MethodGet && path == "/containers/c1/logs":
		w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
		w.WriteHeader(200)
		_, _ = w.Write(muxLogFrame(1, "hello \x1b[31mred\x1b[0m\r\n"))
		_, _ = w.Write(muxLogFrame(2, "warn\n"))
	case r.Method == http.MethodGet && path == "/containers/c2/logs":
		w.WriteHeader(200)
		_, _ = w.Write([]byte("plain line\r\nsecond\n"))
	case r.Method == http.MethodPost && path == "/containers/create":
		decoder := json.NewDecoder(r.Body)
		var payload map[string]any
		_ = decoder.Decode(&payload)
		f.mu.Lock()
		f.createPayload = payload
		f.mu.Unlock()
		writeJSON(w, 201, map[string]any{"Id": "newcid", "Warnings": []any{}})
	case r.Method == http.MethodGet && path == "/containers/newcid/json":
		writeJSON(w, 200, f.inspectNewContainer())
	case r.Method == http.MethodPost && path == "/containers/newcid/start":
		f.mu.Lock()
		f.containerStates["newcid"] = "running"
		f.started++
		f.mu.Unlock()
		w.WriteHeader(204)
	case r.Method == http.MethodPost && path == "/containers/newcid/stop":
		f.mu.Lock()
		f.containerStates["newcid"] = "exited"
		f.stopped++
		f.mu.Unlock()
		w.WriteHeader(204)
	case r.Method == http.MethodPost && path == "/containers/newcid/restart":
		f.mu.Lock()
		f.containerStates["newcid"] = "running"
		f.restarted++
		f.mu.Unlock()
		w.WriteHeader(204)
	case r.Method == http.MethodDelete && path == "/containers/newcid":
		f.mu.Lock()
		f.deleteQueries = append(f.deleteQueries, r.URL.RawQuery)
		f.mu.Unlock()
		w.WriteHeader(204)
	case r.Method == http.MethodGet && path == "/images/json":
		writeJSON(w, 200, []any{
			map[string]any{"Id": "sha256:img1", "RepoTags": []any{"adguard/adguardhome:latest"}, "Size": 1000, "Created": 1700000000, "Containers": 1},
			map[string]any{"Id": "sha256:img2", "RepoTags": []any{"<none>:<none>"}, "Size": 50, "Created": 1700000001},
			map[string]any{"Id": "sha256:redisimg", "RepoTags": []any{"redis:7-alpine"}, "Size": 40382816, "Created": 1700000002},
		})
	case r.Method == http.MethodPost && path == "/images/create":
		query := r.URL.Query()
		f.mu.Lock()
		f.pulledQueries = append(f.pulledQueries, r.URL.RawQuery)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)
		if query.Get("fromImage") == "missing" {
			_, _ = w.Write([]byte(`{"error":"pull failed token=supersecret","errorDetail":{"message":"manifest unknown"}}` + "\n"))
			return
		}
		records := []string{
			`{"status":"Pulling from library/redis","id":"7-alpine"}`,
			`{"status":"Pulling fs layer","progressDetail":{},"id":"aaaa"}`,
			`{"status":"Downloading","progressDetail":{"current":100,"total":200},"id":"aaaa"}`,
			`{"status":"Download complete","progressDetail":{},"id":"aaaa"}`,
			`{"status":"Pull complete","progressDetail":{},"id":"aaaa"}`,
			`{"status":"Digest: sha256:abc"}`,
			`{"status":"Status: Downloaded newer image for redis:7-alpine"}`,
		}
		for _, record := range records {
			_, _ = w.Write([]byte(record + "\n"))
			if flusher != nil {
				flusher.Flush()
			}
		}
	case r.Method == http.MethodGet && path == "/images/redis:7-alpine/json":
		writeJSON(w, 200, map[string]any{"Id": "sha256:redisimg", "RepoTags": []any{"redis:7-alpine"}, "Size": 40382816})
	case r.Method == http.MethodGet && path == "/images/nginx:1.27-alpine/json":
		writeJSON(w, 200, map[string]any{"Id": "sha256:nginximg", "RepoTags": []any{"nginx:1.27-alpine"}, "Size": 50000000})
	case r.Method == http.MethodDelete && path == "/images/redis:7-alpine":
		w.WriteHeader(204)
	case r.Method == http.MethodPost && path == "/images/prune":
		writeJSON(w, 200, map[string]any{"ImagesDeleted": []any{map[string]any{"Deleted": "sha256:img2"}, map[string]any{"Deleted": "sha256:imgx"}}, "SpaceReclaimed": 100})
	case r.Method == http.MethodGet && path == "/networks":
		writeJSON(w, 200, []any{
			map[string]any{
				"Id": "net-apps", "Name": "vantage-apps", "Driver": "bridge", "Scope": "local", "Internal": false,
				"IPAM":       map[string]any{"Config": []any{map[string]any{"Subnet": "172.28.0.0/16", "Gateway": "172.28.0.1"}}},
				"Containers": map[string]any{"cid1": map[string]any{"Name": "vantage-adguard"}},
				"Created":    "2026-12-01T00:00:00Z",
			},
			map[string]any{"Id": "bridge", "Name": "bridge", "Driver": "bridge", "Scope": "local", "IPAM": map[string]any{"Config": []any{}}, "Containers": map[string]any{}},
		})
	case r.Method == http.MethodPost && path == "/networks/create":
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		name := str(payload["Name"])
		id := "net-" + name
		f.mu.Lock()
		f.networkCreatePayload = payload
		f.createdNetworks[id] = payload
		f.mu.Unlock()
		writeJSON(w, 201, map[string]any{"Id": id})
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/networks/"):
		name := strings.TrimPrefix(path, "/networks/")
		f.mu.Lock()
		_, created := f.createdNetworks[name]
		f.mu.Unlock()
		if created {
			network, _ := f.networkByID(name)
			writeJSON(w, 200, network)
			return
		}
		if network, ok := f.networkByID(name); ok {
			writeJSON(w, 200, network)
			return
		}
		writeJSON(w, 404, map[string]any{"message": "network not found"})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/networks/"):
		w.WriteHeader(204)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/connect"):
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		f.mu.Lock()
		f.connectPayload = payload
		f.mu.Unlock()
		w.WriteHeader(200)
	case r.Method == http.MethodGet && path == "/volumes":
		writeJSON(w, 200, map[string]any{"Volumes": []any{
			map[string]any{"Name": "vantage-adguard-work", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/vantage-adguard-work/_data", "CreatedAt": "2026-12-01T00:00:00Z", "Labels": map[string]any{"a": "b"}, "UsageData": map[string]any{"Size": 1000}},
			map[string]any{"Name": "unused", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/unused/_data", "CreatedAt": "2026-12-01T00:00:00Z", "Labels": map[string]any{}, "UsageData": map[string]any{}},
		}})
	case r.Method == http.MethodGet && path == "/volumes/vantage-adguard-work":
		writeJSON(w, 200, map[string]any{"Name": "vantage-adguard-work", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/vantage-adguard-work/_data", "CreatedAt": "2026-12-01T00:00:00Z", "Labels": map[string]any{}, "UsageData": map[string]any{"Size": 1000}})
	case r.Method == http.MethodGet && path == "/volumes/unused":
		writeJSON(w, 200, map[string]any{"Name": "unused", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/unused/_data", "CreatedAt": "2026-12-01T00:00:00Z", "Labels": map[string]any{}})
	case r.Method == http.MethodPost && path == "/volumes/create":
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		name := str(payload["Name"])
		writeJSON(w, 201, map[string]any{"Name": name, "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/" + name + "/_data", "CreatedAt": "2026-12-28T00:00:00Z", "Labels": map[string]any{}})
	case r.Method == http.MethodDelete && path == "/volumes/vantage-adguard-work":
		writeJSON(w, 409, map[string]any{"message": "volume is being used"})
	case r.Method == http.MethodDelete && path == "/volumes/fresh-vol":
		w.WriteHeader(204)
	default:
		writeJSON(w, 404, map[string]any{"message": "not found " + r.Method + " " + path})
	}
}

func newLiveTestBackend(t *testing.T, resolveHealth bool) (*LiveBackend, *fakePodman, *httptest.Server) {
	t.Helper()
	fake := newFakePodman()
	server := httptest.NewServer(http.HandlerFunc(fake.serveHTTP))
	t.Cleanup(server.Close)
	host := "tcp://" + strings.TrimPrefix(server.URL, "http://")
	backend, err := NewLiveBackend(LiveOptions{Host: host, TimeoutMs: 3000, ResolveHealth: resolveHealth})
	if err != nil {
		t.Fatalf("new live backend: %v", err)
	}
	return backend, fake, server
}

func TestLiveSnapshotMapping(t *testing.T) {
	backend, fake, _ := newLiveTestBackend(t, true)
	snap, err := backend.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	engine := snap.Engine
	if !engine.Available || engine.Simulated || engine.Engine != "podman" || engine.Error != nil {
		t.Fatalf("unexpected engine: %+v", engine)
	}
	if derefString(engine.Version) != "5.4.2" || derefString(engine.APIVersion) != "1.41" || derefString(engine.OS) != "linux" || derefString(engine.Architecture) != "amd64" {
		t.Fatalf("unexpected engine metadata: %+v", engine)
	}
	if engine.CPUs == nil || *engine.CPUs != 4 || engine.MemoryBytes == nil || *engine.MemoryBytes != 8589934592 || derefString(engine.StorageDriver) != "overlay" {
		t.Fatalf("unexpected engine resources: %+v", engine)
	}
	if !strings.HasPrefix(engine.Endpoint, "tcp://127.0.0.1:") {
		t.Fatalf("unexpected endpoint: %s", engine.Endpoint)
	}
	if engine.ContainersRunning == nil || *engine.ContainersRunning != 1 || engine.ContainersStopped == nil || *engine.ContainersStopped != 1 || engine.Images == nil || *engine.Images != 3 {
		t.Fatalf("unexpected engine counts: %+v", engine)
	}
	if !fake.hasRequest("GET /v1.41/info") || !fake.hasRequest("GET /_ping") {
		t.Fatalf("expected versioned info request after negotiation, got %+v", fake.requests)
	}
	if len(snap.Containers) != 3 {
		t.Fatalf("expected 3 containers, got %d", len(snap.Containers))
	}
	c1 := snapshotByName(t, snap, "vantage-adguard")
	if c1.State != "running" || c1.Health != "healthy" || c1.StatusText != "Up 2 hours (healthy)" || c1.WritableBytes == nil || *c1.WritableBytes != 12345 {
		t.Fatalf("unexpected c1: %+v", c1)
	}
	if c1.AppID == nil || *c1.AppID != "adguard" || c1.Labels["vantage.managed"] != "true" || c1.CPUPercent != nil || c1.MemoryBytes != nil {
		t.Fatalf("unexpected c1 labels/appId/stats: %+v", c1)
	}
	if len(c1.Ports) != 1 || c1.Ports[0].Name != "3000/tcp" || c1.Ports[0].HostPort != 8081 || c1.Ports[0].ContainerPort != 3000 || c1.Ports[0].HostIP == nil || *c1.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("unexpected c1 ports: %+v", c1.Ports)
	}
	if c1.CreatedAt != 1700000000*1000 {
		t.Fatalf("unexpected c1 createdAt: %d", c1.CreatedAt)
	}
	c3 := snapshotByName(t, snap, "vantage-probe")
	if c3.Health != "unhealthy" {
		t.Fatalf("expected inspect-enriched health unhealthy, got %s", c3.Health)
	}
	if c3.RestartCount == nil || *c3.RestartCount != 2 || c3.StartedAt == nil {
		t.Fatalf("expected inspect-enriched restart data: %+v", c3)
	}
	if c3.RestartCount != nil && c3.StartedAt != nil && *c3.StartedAt == 0 {
		t.Fatalf("expected parsed startedAt")
	}
	c2 := snapshotByName(t, snap, "host-nginx")
	if c2.State != "exited" || c2.Health != "none" || c2.AppID != nil || c2.RestartCount != nil {
		t.Fatalf("unexpected c2: %+v", c2)
	}

	if len(snap.Images) != 3 {
		t.Fatalf("expected 3 images, got %d", len(snap.Images))
	}
	imageByID := map[string]DockerImage{}
	for _, image := range snap.Images {
		imageByID[image.ID] = image
	}
	if img := imageByID["sha256:img1"]; img.Containers != 1 || len(img.RepoTags) != 1 || img.SizeBytes != 1000 || img.CreatedAt != 1700000000*1000 || img.Dangling {
		t.Fatalf("unexpected img1: %+v", img)
	}
	if img := imageByID["sha256:img2"]; !img.Dangling || len(img.RepoTags) != 0 || img.Containers != 0 || img.SizeBytes != 50 {
		t.Fatalf("unexpected img2: %+v", img)
	}

	if len(snap.Networks) != 2 {
		t.Fatalf("expected 2 networks, got %d", len(snap.Networks))
	}
	var appsNet, bridgeNet *DockerNetwork
	for i := range snap.Networks {
		if snap.Networks[i].Name == "vantage-apps" {
			appsNet = &snap.Networks[i]
		}
		if snap.Networks[i].Name == "bridge" {
			bridgeNet = &snap.Networks[i]
		}
	}
	if appsNet == nil || appsNet.ID != "net-apps" || appsNet.Driver != "bridge" || appsNet.Builtin || *appsNet.Subnet != "172.28.0.0/16" || *appsNet.Gateway != "172.28.0.1" {
		t.Fatalf("unexpected vantage-apps network: %+v", appsNet)
	}
	if len(appsNet.Containers) != 1 || appsNet.Containers[0] != "vantage-adguard" || appsNet.CreatedAt != 1796083200000 {
		t.Fatalf("unexpected vantage-apps members/created: %+v", appsNet)
	}
	if bridgeNet == nil || !bridgeNet.Builtin || bridgeNet.Subnet != nil || bridgeNet.Gateway != nil {
		t.Fatalf("unexpected bridge network: %+v", bridgeNet)
	}

	if len(snap.Volumes) != 2 {
		t.Fatalf("expected 2 volumes, got %d", len(snap.Volumes))
	}
	volByName := map[string]DockerVolume{}
	for _, volume := range snap.Volumes {
		volByName[volume.Name] = volume
	}
	if vol := volByName["vantage-adguard-work"]; !vol.InUse || vol.SizeBytes == nil || *vol.SizeBytes != 1000 || vol.Labels["a"] != "b" || vol.Mountpoint == nil {
		t.Fatalf("unexpected in-use volume: %+v", vol)
	}
	if vol := volByName["unused"]; vol.InUse || vol.SizeBytes != nil {
		t.Fatalf("unexpected unused volume: %+v", vol)
	}
	data := ToDockerData("live", snap)
	if len(data.Containers) != 3 || len(data.Volumes) != 2 {
		t.Fatalf("unexpected DockerData: %+v", data)
	}
	if data.Usage.VolumesSizeKnown {
		t.Fatalf("unknown volume size must keep volumesSizeKnown=false")
	}
	if !data.Usage.ContainersWritableKnown || data.Usage.ImagesBytes != 1000+50+40382816 {
		t.Fatalf("unexpected usage: %+v", data.Usage)
	}
}

func TestLiveLogsDemuxAndRaw(t *testing.T) {
	backend, _, _ := newLiveTestBackend(t, false)
	ctx := context.Background()
	logs, err := backend.Logs(ctx, "c1", 200)
	if err != nil {
		t.Fatalf("logs: %v", err)
	}
	if logs.ContainerID != "c1" || logs.Name != "vantage-adguard" || logs.Simulated || logs.Tail != 200 || logs.Truncated {
		t.Fatalf("unexpected logs metadata: %+v", logs)
	}
	if strings.Join(logs.Lines, "|") != "hello red|warn" {
		t.Fatalf("unexpected demuxed lines: %q", logs.Lines)
	}
	short, err := backend.Logs(ctx, "c1", 1)
	if err != nil {
		t.Fatalf("logs tail=1: %v", err)
	}
	if strings.Join(short.Lines, "|") != "warn" || !short.Truncated {
		t.Fatalf("unexpected short logs: %+v", short)
	}
	raw, err := backend.Logs(ctx, "c2", 10)
	if err != nil {
		t.Fatalf("raw logs: %v", err)
	}
	if strings.Join(raw.Lines, "|") != "plain line|second" || raw.Truncated || raw.Name != "host-nginx" {
		t.Fatalf("unexpected raw logs: %+v", raw)
	}
}

func TestLivePullStreamsProgressAndFailure(t *testing.T) {
	backend, fake, _ := newLiveTestBackend(t, false)
	ctx := context.Background()
	var progress []ImagePullProgress
	result, err := backend.PullImage(ctx, "redis:7-alpine", func(p ImagePullProgress) { progress = append(progress, p) })
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if result.Reference != "redis:7-alpine" || result.ImageID == nil || *result.ImageID != "sha256:redisimg" || result.SizeBytes == nil || *result.SizeBytes != 40382816 {
		t.Fatalf("unexpected pull result: %+v", result)
	}
	if len(result.Tags) != 1 || result.Tags[0] != "redis:7-alpine" {
		t.Fatalf("unexpected tags: %+v", result.Tags)
	}
	if len(progress) == 0 {
		t.Fatalf("expected progress callbacks")
	}
	last := progress[len(progress)-1]
	if last.Status != "镜像拉取完成" || last.Percent == nil || *last.Percent != 100 || last.Current == nil || last.Total == nil || *last.Total != 200 || *last.Current != 200 {
		t.Fatalf("unexpected final progress: %+v", last)
	}
	sawPercent := false
	for _, p := range progress {
		if p.Percent != nil && *p.Percent > 0 && *p.Percent <= 100 {
			sawPercent = true
		}
	}
	if !sawPercent {
		t.Fatalf("expected at least one percent progress event: %+v", progress)
	}
	fake.mu.Lock()
	pulled := append([]string{}, fake.pulledQueries...)
	fake.mu.Unlock()
	if len(pulled) != 1 || pulled[0] != "fromImage=redis&tag=7-alpine" {
		t.Fatalf("unexpected pull query: %+v", pulled)
	}

	_, err = backend.PullImage(ctx, "missing:tag", nil)
	e := appErr(t, err)
	if e.Code != "DOCKER_UNAVAILABLE" || !strings.Contains(e.Message, "拉取镜像 missing:tag 失败") || !strings.Contains(e.Message, "token=***") {
		t.Fatalf("unexpected pull failure: %+v", e)
	}
	if strings.Contains(e.Message, "supersecret") {
		t.Fatalf("pull error leaked credential: %s", e.Message)
	}
}

func TestLiveCreateLifecycleAndRemove(t *testing.T) {
	backend, fake, _ := newLiveTestBackend(t, false)
	ctx := context.Background()
	spec := ContainerSpec{
		Name:          "vantage-new",
		Image:         "nginx:1.27-alpine",
		Env:           map[string]string{"TZ": "Asia/Shanghai", "B": "2"},
		Labels:        map[string]string{"vantage.managed": "true", "vantage.instance": "new"},
		Ports:         []InstalledAppPort{{Name: "web", HostPort: 18080, ContainerPort: 80, Protocol: "tcp", HostIP: Ptr("127.0.0.1")}},
		Volumes:       []VolumeMount{{Name: "vantage-new-data", MountPath: "/data"}},
		Command:       []string{"nginx", "-g", "daemon off;"},
		Networks:      []string{"vantage-apps", "extra-net"},
		RestartPolicy: "unless-stopped",
		Healthcheck:   &Healthcheck{Test: []string{"CMD", "true"}, IntervalMs: 10000, TimeoutMs: 3000, StartPeriodMs: Ptr(int64(0)), Retries: 3},
	}
	created, err := backend.CreateAndStart(ctx, spec)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.ID != "newcid" || created.Name != "vantage-new" || created.State != "running" || created.Health != "healthy" {
		t.Fatalf("unexpected created container: %+v", created)
	}
	if len(created.Ports) != 1 || created.Ports[0].HostPort != 18080 || created.Ports[0].HostIP == nil || *created.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("unexpected created ports: %+v", created.Ports)
	}
	if created.AppID == nil || *created.AppID != "new" || created.Labels["vantage.managed"] != "true" || created.CPUPercent != nil || created.MemoryBytes != nil {
		t.Fatalf("unexpected created metadata: %+v", created)
	}
	fake.mu.Lock()
	payload := fake.createPayload
	connect := fake.connectPayload
	netPayload := fake.networkCreatePayload
	nginxPulled := false
	for _, q := range fake.pulledQueries {
		if strings.Contains(q, "fromImage=nginx") && strings.Contains(q, "tag=1.27-alpine") {
			nginxPulled = true
		}
	}
	fake.mu.Unlock()
	if payload == nil {
		t.Fatalf("missing create payload")
	}
	if str(payload["Image"]) != "nginx:1.27-alpine" {
		t.Fatalf("unexpected image: %v", payload["Image"])
	}
	env, _ := payload["Env"].([]any)
	if len(env) != 2 || env[0] != "B=2" || env[1] != "TZ=Asia/Shanghai" {
		t.Fatalf("unexpected env payload: %+v", env)
	}
	exposed, _ := payload["ExposedPorts"].(map[string]any)
	if _, ok := exposed["80/tcp"]; !ok {
		t.Fatalf("missing ExposedPorts 80/tcp: %+v", exposed)
	}
	hostConfig, _ := payload["HostConfig"].(map[string]any)
	if hostConfig == nil {
		t.Fatalf("missing HostConfig")
	}
	binds, _ := hostConfig["Binds"].([]any)
	if len(binds) != 1 || binds[0] != "vantage-new-data:/data" {
		t.Fatalf("unexpected binds: %+v", binds)
	}
	if hostConfig["NetworkMode"] != "vantage-apps" {
		t.Fatalf("unexpected NetworkMode: %v", hostConfig["NetworkMode"])
	}
	restart, _ := hostConfig["RestartPolicy"].(map[string]any)
	if restart["Name"] != "unless-stopped" {
		t.Fatalf("unexpected restart policy: %+v", restart)
	}
	bindings, _ := hostConfig["PortBindings"].(map[string]any)
	httpBindings, _ := bindings["80/tcp"].([]any)
	if len(httpBindings) != 1 {
		t.Fatalf("unexpected port bindings: %+v", bindings)
	}
	binding, _ := httpBindings[0].(map[string]any)
	if binding["HostIp"] != "127.0.0.1" || binding["HostPort"] != "18080" {
		t.Fatalf("unexpected binding: %+v", binding)
	}
	cmd, _ := payload["Cmd"].([]any)
	if len(cmd) != 3 || cmd[0] != "nginx" {
		t.Fatalf("unexpected Cmd: %+v", cmd)
	}
	health, _ := payload["Healthcheck"].(map[string]any)
	if health == nil || health["Retries"] != float64(3) || health["Interval"] != float64(10_000_000_000) || health["Timeout"] != float64(3_000_000_000) {
		t.Fatalf("unexpected Healthcheck: %+v", health)
	}
	if _, ok := health["StartPeriod"]; !ok {
		t.Fatalf("expected StartPeriod in healthcheck payload: %+v", health)
	}
	if connect == nil || connect["Container"] != "newcid" {
		t.Fatalf("missing network connect payload: %+v", connect)
	}
	if netPayload == nil || netPayload["Name"] != "extra-net" || netPayload["Driver"] != "bridge" {
		t.Fatalf("unexpected auto network create payload: %+v", netPayload)
	}
	if !nginxPulled {
		t.Fatalf("expected image pull before container create: %+v", fake.pulledQueries)
	}
	if !fake.hasRequest("POST /v1.41/networks/net-extra-net/connect") {
		t.Fatalf("expected extra network connect request: %+v", fake.requests)
	}

	stopped, err := backend.Stop(ctx, "newcid")
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if stopped.State != "exited" || stopped.Health != "none" || stopped.StatusText != "已停止" {
		t.Fatalf("unexpected stopped container: %+v", stopped)
	}
	started, err := backend.Start(ctx, "newcid")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if started.State != "running" || started.Health != "healthy" {
		t.Fatalf("unexpected started container: %+v", started)
	}
	restarted, err := backend.Restart(ctx, "newcid")
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if restarted.State != "running" {
		t.Fatalf("unexpected restarted container: %+v", restarted)
	}
	fake.mu.Lock()
	if fake.stopped != 1 || fake.started != 2 || fake.restarted != 1 {
		t.Fatalf("unexpected action counts: stop=%d start=%d restart=%d", fake.stopped, fake.started, fake.restarted)
	}
	fake.mu.Unlock()
	removed, err := backend.RemoveContainer(ctx, "newcid", true)
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if removed.ID != "newcid" || removed.Name != "vantage-new" {
		t.Fatalf("unexpected removed: %+v", removed)
	}
	fake.mu.Lock()
	if len(fake.deleteQueries) != 1 || fake.deleteQueries[0] != "v=1" {
		t.Fatalf("unexpected remove query: %+v", fake.deleteQueries)
	}
	fake.mu.Unlock()

	if _, err := backend.CreateAndStart(ctx, ContainerSpec{Name: "bad", Image: "nginx:1.27-alpine", Networks: []string{"host"}}); appErr(t, err).Code != "VALIDATION_ERROR" {
		t.Fatalf("expected host network rejection")
	}
}

func TestLiveImagesNetworksVolumes(t *testing.T) {
	backend, fake, _ := newLiveTestBackend(t, false)
	ctx := context.Background()

	removed, err := backend.RemoveImage(ctx, "redis:7-alpine")
	if err != nil {
		t.Fatalf("remove image: %v", err)
	}
	if removed.ID != "sha256:redisimg" || len(removed.Tags) != 1 || removed.Tags[0] != "redis:7-alpine" {
		t.Fatalf("unexpected removed image: %+v", removed)
	}
	if !fake.hasRequest("DELETE /v1.41/images/redis:7-alpine?force=0") {
		t.Fatalf("expected encoded delete image request, got %+v", fake.requests)
	}
	pruned, err := backend.PruneImages(ctx)
	if err != nil || pruned.Removed != 2 || pruned.ReclaimedBytes != 100 {
		t.Fatalf("unexpected prune: %+v err=%v", pruned, err)
	}
	if !fake.hasRequest("POST /v1.41/images/prune?filters=%7B%22dangling%22%3A%5B%22true%22%5D%7D") {
		t.Fatalf("expected prune filters query, got %+v", fake.requests)
	}

	network, err := backend.CreateNetwork(ctx, NetworkSpec{Name: "custom-net", Internal: true})
	if err != nil {
		t.Fatalf("create network: %v", err)
	}
	if network.Name != "custom-net" || !network.Internal || network.Builtin || network.ID != "net-custom-net" {
		t.Fatalf("unexpected created network: %+v", network)
	}
	fake.mu.Lock()
	netPayload := fake.networkCreatePayload
	fake.mu.Unlock()
	if netPayload["Driver"] != "bridge" || netPayload["Internal"] != true || netPayload["CheckDuplicate"] != true || netPayload["Name"] != "custom-net" {
		t.Fatalf("unexpected network payload: %+v", netPayload)
	}
	removedNet, err := backend.RemoveNetwork(ctx, "custom-net")
	if err != nil {
		t.Fatalf("remove network: %v", err)
	}
	if removedNet.ID != "custom-id" || removedNet.Name != "custom-net" {
		t.Fatalf("unexpected removed network: %+v", removedNet)
	}
	if !fake.hasRequest("DELETE /v1.41/networks/custom-id") {
		t.Fatalf("expected delete of network id, got %+v", fake.requests)
	}
	if _, err := backend.RemoveNetwork(ctx, "bridge"); appErr(t, err).Code != "DOCKER_NETWORK_BUILTIN" {
		t.Fatalf("expected builtin network rejection: %v", err)
	}
	brandNew, err := backend.CreateNetwork(ctx, NetworkSpec{Name: "brand-new"})
	if err != nil {
		t.Fatalf("create second network: %v", err)
	}
	if brandNew.Name != "brand-new" || brandNew.Subnet != nil || brandNew.Gateway != nil {
		t.Fatalf("unexpected network without IPAM: %+v", brandNew)
	}

	volume, err := backend.CreateVolume(ctx, "fresh-vol")
	if err != nil {
		t.Fatalf("create volume: %v", err)
	}
	if volume.Name != "fresh-vol" || volume.Driver != "local" || volume.Mountpoint == nil || volume.SizeBytes != nil {
		t.Fatalf("unexpected volume: %+v", volume)
	}
	if _, err := backend.CreateVolume(ctx, "vantage-adguard-work"); appErr(t, err).Code != "DOCKER_CONFLICT" {
		t.Fatalf("expected existing volume conflict: %v", err)
	}
	if _, err := backend.RemoveVolume(ctx, "vantage-adguard-work"); appErr(t, err).Code != "DOCKER_VOLUME_IN_USE" {
		t.Fatalf("expected in-use volume conflict: %v", err)
	}
	if _, err := backend.RemoveVolume(ctx, "fresh-vol"); err != nil {
		t.Fatalf("remove fresh volume: %v", err)
	}
}

func TestLiveUnixSocketTransport(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "podman.sock")
	if !strings.HasPrefix(socketPath, "/") {
		t.Skip("unix endpoints require a POSIX-absolute socket path (Linux/macOS only)")
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Skipf("unix sockets unavailable on this platform: %v", err)
	}
	fake := newFakePodman()
	server := httptest.NewUnstartedServer(http.HandlerFunc(fake.serveHTTP))
	_ = server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	backend, err := NewLiveBackend(LiveOptions{Host: "unix://" + socketPath, TimeoutMs: 3000, ResolveHealth: true})
	if err != nil {
		t.Fatalf("new unix backend: %v", err)
	}
	if backend.endpoint.raw != "unix://"+socketPath || backend.endpoint.network != "unix" {
		t.Fatalf("unexpected endpoint resolution: %+v", backend.endpoint)
	}
	snap, err := backend.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot over unix socket: %v", err)
	}
	if !snap.Engine.Available || snap.Engine.Engine != "podman" || snap.Engine.Endpoint != "unix://"+socketPath || len(snap.Containers) != 3 {
		t.Fatalf("unexpected unix snapshot: %+v", snap.Engine)
	}
}

func TestLiveEndpointValidationAndUnavailable(t *testing.T) {
	for _, bad := range []string{"", "unix://relative.sock", "ftp://host", "http://user:pass@127.0.0.1:2375", "tcp://127.0.0.1:2375/path"} {
		if _, err := resolveEndpoint(bad); err == nil {
			t.Fatalf("expected endpoint %q to be rejected", bad)
		}
	}
	ep, err := resolveEndpoint("unix:///run/podman/podman.sock")
	if err != nil || ep.network != "unix" || ep.address != "/run/podman/podman.sock" || ep.baseURL != "http://docker" {
		t.Fatalf("unexpected unix endpoint: %+v err=%v", ep, err)
	}
	ep, err = resolveEndpoint("npipe:////./pipe/docker_engine")
	if err != nil || ep.network != "npipe" || ep.address != `\\.\pipe\docker_engine` {
		t.Fatalf("unexpected npipe endpoint: %+v err=%v", ep, err)
	}
	ep, err = resolveEndpoint("tcp://127.0.0.1:12345")
	if err != nil || ep.network != "tcp" || ep.address != "127.0.0.1:12345" {
		t.Fatalf("unexpected tcp endpoint: %+v err=%v", ep, err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	backend, err := NewLiveBackend(LiveOptions{Host: "tcp://" + addr, TimeoutMs: 500})
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	snap, err := backend.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("unavailable snapshot should not fail: %v", err)
	}
	if snap.Engine.Available || snap.Engine.Error == nil || len(snap.Containers) != 0 || len(snap.Images) != 0 || len(snap.Networks) != 0 || len(snap.Volumes) != 0 {
		t.Fatalf("unexpected unavailable snapshot: %+v", snap)
	}
	_, err = backend.Start(context.Background(), "whatever")
	e := appErr(t, err)
	if e.Status != 503 || e.Code != "DOCKER_UNAVAILABLE" {
		t.Fatalf("unexpected unavailable error: %+v", e)
	}
}
