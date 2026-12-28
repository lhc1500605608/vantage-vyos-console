package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegistryImageInstallAndUninstallLifecycle(t *testing.T) {
	center, backend := newTestCenter(t)
	secret := "Registry-TestOnly-Pass-123"
	installed, err := center.InstallRegistry(context.Background(), RegistryInstallInput{
		Repository: "library/redis", Tag: "8-alpine", InstanceName: "cache-test",
		Ports:   []RegistryInstallPort{{HostPort: 16379, ContainerPort: 6379, Protocol: "tcp"}},
		Env:     []RegistryInstallEnv{{Key: "REDIS_PASSWORD", Value: secret}},
		Volumes: []RegistryInstallVolume{{Name: "data", ContainerPath: "/data"}},
	})
	if err != nil {
		t.Fatalf("InstallRegistry: %v", err)
	}
	if installed.ID != "cache-test" || installed.TemplateID != "registry:library/redis" || installed.Name != "redis" || installed.Version != "8-alpine" {
		t.Fatalf("unexpected installed metadata: %+v", installed)
	}
	if installed.Image != "docker.io/library/redis:8-alpine" || len(installed.Ports) != 1 || installed.Ports[0].HostPort != 16379 || installed.Ports[0].ContainerPort != 6379 || installed.Ports[0].HostIP == nil || *installed.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("unexpected image/ports: %+v", installed)
	}
	if len(installed.Volumes) != 1 || installed.Volumes[0].Name != "vantage-cache-test-data" || installed.Volumes[0].MountPath != "/data" {
		t.Fatalf("unexpected installed volumes: %+v", installed.Volumes)
	}
	if len(installed.Settings) != 0 || strings.Contains(fmt.Sprintf("%+v", installed), secret) {
		t.Fatal("registry environment values must not be echoed in installed app metadata")
	}
	snap, err := backend.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range snap.Containers {
		if c.Name == "vantage-cache-test" {
			found = true
			if c.Labels["vantage.managed"] != "true" || c.Labels["vantage.registry"] != "docker.io" || c.Labels["vantage.registry.repository"] != "library/redis" {
				t.Fatalf("missing registry ownership labels: %+v", c.Labels)
			}
			if _, leaked := c.Labels["vantage.setting.REDIS_PASSWORD"]; leaked {
				t.Fatal("environment value leaked into container labels")
			}
		}
	}
	if !found {
		t.Fatal("registry-installed container not found")
	}
	if _, ok := snapshotVolumes(t, backend)["vantage-cache-test-data"]; !ok {
		t.Fatal("named volume was not created for registry container")
	}
	// Port and instance collisions are rejected before creating another container.
	if _, err := center.InstallRegistry(context.Background(), RegistryInstallInput{Repository: "library/redis", Tag: "8", InstanceName: "cache-test"}); appErr(t, err).Code != "APP_INSTANCE_EXISTS" {
		t.Fatalf("expected duplicate instance rejection, got %v", err)
	}
	if _, err := center.InstallRegistry(context.Background(), RegistryInstallInput{Repository: "library/redis", Tag: "8", InstanceName: "cache-two", Ports: []RegistryInstallPort{{HostPort: 16379, ContainerPort: 6379}}}); appErr(t, err).Code != "APP_PORT_CONFLICT" {
		t.Fatalf("expected host port collision, got %v", err)
	}
	uninstalled, err := center.Uninstall(context.Background(), "cache-test", true)
	if err != nil || !uninstalled.VolumesRemoved {
		t.Fatalf("uninstall: %+v err=%v", uninstalled, err)
	}
	if _, ok := snapshotVolumes(t, backend)["vantage-cache-test-data"]; ok {
		t.Fatal("named volume survived uninstall with removeVolumes=true")
	}
}

func TestRegistryInstallValidation(t *testing.T) {
	center, _ := newTestCenter(t)
	valid := func() RegistryInstallInput {
		return RegistryInstallInput{Repository: "mcp/redis", Tag: "latest", InstanceName: "valid-test"}
	}
	cases := []struct {
		name   string
		mutate func(*RegistryInstallInput)
	}{
		{"repository without namespace", func(i *RegistryInstallInput) { i.Repository = "redis" }},
		{"repository traversal", func(i *RegistryInstallInput) { i.Repository = "../evil" }},
		{"repository uppercase", func(i *RegistryInstallInput) { i.Repository = "Library/Redis" }},
		{"tag shell characters", func(i *RegistryInstallInput) { i.Tag = "latest;id" }},
		{"instance uppercase", func(i *RegistryInstallInput) { i.InstanceName = "BadName" }},
		{"instance trailing dash", func(i *RegistryInstallInput) { i.InstanceName = "bad-" }},
		{"bind multicast", func(i *RegistryInstallInput) { bad := "224.0.0.1"; i.BindIP = &bad }},
		{"port below range", func(i *RegistryInstallInput) { i.Ports = []RegistryInstallPort{{HostPort: 0, ContainerPort: 80}} }},
		{"port above range", func(i *RegistryInstallInput) { i.Ports = []RegistryInstallPort{{HostPort: 70000, ContainerPort: 80}} }},
		{"bad protocol", func(i *RegistryInstallInput) {
			i.Ports = []RegistryInstallPort{{HostPort: 8080, ContainerPort: 80, Protocol: "sctp"}}
		}},
		{"duplicate host binding", func(i *RegistryInstallInput) {
			i.Ports = []RegistryInstallPort{{HostPort: 8080, ContainerPort: 80}, {HostPort: 8080, ContainerPort: 8081}}
		}},
		{"duplicate container target", func(i *RegistryInstallInput) {
			i.Ports = []RegistryInstallPort{{HostPort: 8080, ContainerPort: 80}, {HostPort: 8081, ContainerPort: 80}}
		}},
		{"env bad key", func(i *RegistryInstallInput) { i.Env = []RegistryInstallEnv{{Key: "BAD-KEY", Value: "x"}} }},
		{"env duplicate", func(i *RegistryInstallInput) {
			i.Env = []RegistryInstallEnv{{Key: "KEY", Value: "a"}, {Key: "KEY", Value: "b"}}
		}},
		{"env NUL", func(i *RegistryInstallInput) { i.Env = []RegistryInstallEnv{{Key: "KEY", Value: "a\x00b"}} }},
		{"env oversized value", func(i *RegistryInstallInput) {
			i.Env = []RegistryInstallEnv{{Key: "KEY", Value: strings.Repeat("x", maxRegistryEnvValue+1)}}
		}},
		{"volume bad short name", func(i *RegistryInstallInput) {
			i.Volumes = []RegistryInstallVolume{{Name: "../data", ContainerPath: "/data"}}
		}},
		{"volume duplicate", func(i *RegistryInstallInput) {
			i.Volumes = []RegistryInstallVolume{{Name: "data", ContainerPath: "/data"}, {Name: "data", ContainerPath: "/other"}}
		}},
		{"volume root path", func(i *RegistryInstallInput) { i.Volumes = []RegistryInstallVolume{{Name: "data", ContainerPath: "/"}} }},
		{"volume traversal path", func(i *RegistryInstallInput) {
			i.Volumes = []RegistryInstallVolume{{Name: "data", ContainerPath: "/data/../etc"}}
		}},
		{"volume colon path", func(i *RegistryInstallInput) {
			i.Volumes = []RegistryInstallVolume{{Name: "data", ContainerPath: "/data:/host"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := valid()
			tc.mutate(&input)
			_, err := center.InstallRegistry(context.Background(), input)
			if e := appErr(t, err); e.Status != 400 || e.Code != "VALIDATION_ERROR" {
				t.Fatalf("expected validation error, got %d/%s %s", e.Status, e.Code, e.Message)
			}
		})
	}
}

func TestRegistryAPIProxiesSearchAndRequiresAuthentication(t *testing.T) {
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/search/repositories/":
			fmt.Fprint(w, `{"count":1,"results":[{"repo_name":"redis","short_description":"Redis cache","star_count":10,"pull_count":100,"is_official":true}]}`)
		case "/v2/repositories/library/redis/":
			fmt.Fprint(w, `{"name":"redis","namespace":"library","description":"Redis cache","is_official":true,"star_count":10,"pull_count":100}`)
		case "/v2/repositories/library/redis/tags/":
			fmt.Fprint(w, `{"count":1,"results":[{"name":"8-alpine","full_size":1234,"digest":"sha256:abc","images":[{"architecture":"amd64","os":"linux"}]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer hub.Close()
	api, _ := startDemoAPI(t, map[string]string{"DOCKER_HUB_API_URL": hub.URL})
	anon := &http.Client{}
	if status, _ := callAPI(t, anon, http.MethodGet, api.URL+"/api/registry/search?q=redis", nil, false); status != 401 {
		t.Fatalf("anonymous registry search must be 401, got %d", status)
	}
	admin := loginClient(t, api.URL, "admin", "admin")
	status, raw := callAPI(t, admin, http.MethodGet, api.URL+"/api/registry/search?q=redis&limit=5", nil, false)
	if status != 200 {
		t.Fatalf("search status=%d body=%s", status, raw)
	}
	var search struct {
		Total int64 `json:"total"`
		Items []struct {
			Repository string `json:"repository"`
			Name       string `json:"name"`
			Official   bool   `json:"official"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &search); err != nil || search.Total != 1 || len(search.Items) != 1 || search.Items[0].Repository != "library/redis" || !search.Items[0].Official {
		t.Fatalf("unexpected search response: %s err=%v", raw, err)
	}
	status, raw = callAPI(t, admin, http.MethodGet, api.URL+"/api/registry/repositories/library/redis?limit=3", nil, false)
	if status != 200 || !strings.Contains(string(raw), `"name":"8-alpine"`) || !strings.Contains(string(raw), `"linux/amd64"`) {
		t.Fatalf("detail status=%d body=%s", status, raw)
	}
	if status, _ := callAPI(t, admin, http.MethodGet, api.URL+"/api/registry/repositories/..%2Fetc/passwd", nil, false); status < 400 {
		t.Fatalf("invalid repository path accepted with status %d", status)
	}
	// Install from a selected public result through the real handler and demo engine.
	body := map[string]any{"repository": "library/redis", "tag": "8-alpine", "instanceName": "registry-api-test", "ports": []map[string]any{{"hostPort": 16380, "containerPort": 6379, "protocol": "tcp"}}}
	status, raw = callAPI(t, admin, http.MethodPost, api.URL+"/api/registry/install", body, true)
	if status != 200 || !strings.Contains(string(raw), `"templateId":"registry:library/redis"`) {
		t.Fatalf("install status=%d body=%s", status, raw)
	}
}
