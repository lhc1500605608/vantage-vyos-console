package apps

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/containers"
	"vantage/internal/httpapi"
)

func TestLiveContainerIntegrationIsExplicitOptIn(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE": "live", "VYOS_API_URL": "https://router.example.test", "VYOS_API_KEY": "a-real-long-api-key-value",
		"DASHBOARD_ADMIN_PASSWORD": "a-real-long-admin-password", "DATA_DIR": dir, "DB_PATH": filepath.Join(dir, "vantage-live.sqlite"),
	})
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	srv, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	module, err := NewModule(srv)
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}
	if _, ok := module.Backend.(*containers.DisabledBackend); !ok {
		t.Fatalf("live API without explicit PODMAN_HOST must not attach to a host engine: %T", module.Backend)
	}
	snapshot, err := module.Backend.Snapshot(t.Context())
	if err != nil || snapshot.Engine.Available || snapshot.Engine.Engine != "disabled" {
		t.Fatalf("disabled snapshot must be a normal unavailable state: %+v err=%v", snapshot.Engine, err)
	}
}

func startDemoAPI(t *testing.T, extraEnv map[string]string) (*httptest.Server, *httpapi.Server) {
	t.Helper()
	dir := t.TempDir()
	values := map[string]string{
		"VYOS_MODE":  "demo",
		"HOST":       "127.0.0.1",
		"DATA_DIR":   dir,
		"DB_PATH":    filepath.Join(dir, "vantage-test.sqlite"),
		"PLUGIN_DIR": filepath.Join(dir, "missing-plugins"),
	}
	for key, value := range extraEnv {
		values[key] = value
	}
	cfg, err := config.LoadMap(values)
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	srv, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	if err := Register(srv); err != nil {
		_ = srv.Close()
		t.Fatalf("apps.Register: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close()
	})
	return ts, srv
}

func loginClient(t *testing.T, base, username, password string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	status, raw := callAPI(t, client, http.MethodPost, base+"/api/auth/login", map[string]string{"username": username, "password": password}, true)
	if status != http.StatusOK {
		t.Fatalf("login %s failed: status=%d body=%s", username, status, raw)
	}
	return client
}

func callAPI(t *testing.T, client *http.Client, method, target string, body any, csrf bool) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil || method == http.MethodPost || method == http.MethodPut {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf && method != http.MethodGet {
		req.Header.Set("X-Vantage-Client", "web")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, data
}

func decodeBody(t *testing.T, raw []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("decode response: %v body=%s", err, raw)
	}
}

func errorCode(t *testing.T, raw []byte) string {
	t.Helper()
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("decode error envelope: %v body=%s", err, raw)
	}
	return envelope.Error.Code
}

func TestRegisterDemoAPIFullFlow(t *testing.T) {
	ts, _ := startDemoAPI(t, nil)
	base := ts.URL
	admin := loginClient(t, base, "admin", "admin")
	operator := loginClient(t, base, "operator", "ops-demo")
	viewer := loginClient(t, base, "viewer", "view-demo")
	anonymous := &http.Client{Timeout: 10 * time.Second}

	// ── unauthenticated access is rejected by core middleware ──────────────
	if status, raw := callAPI(t, anonymous, http.MethodGet, base+"/api/containers", nil, false); status != 401 || errorCode(t, raw) != "UNAUTHENTICATED" {
		t.Fatalf("expected 401 for anonymous containers request, got %d %s", status, raw)
	}

	// ── CSRF header is enforced on writes ────────────────────────────────────
	if status, raw := callAPI(t, admin, http.MethodPost, base+"/api/containers/vantage-adguard/stop", nil, false); status != 403 || errorCode(t, raw) != "CSRF_FAILED" {
		t.Fatalf("expected CSRF failure without client header, got %d %s", status, raw)
	}

	// ── GET /api/apps ────────────────────────────────────────────────────────
	status, raw := callAPI(t, admin, http.MethodGet, base+"/api/apps", nil, false)
	if status != 200 {
		t.Fatalf("GET /api/apps: %d %s", status, raw)
	}
	var center struct {
		Mode   string `json:"mode"`
		Engine struct {
			Endpoint string `json:"endpoint"`
		} `json:"engine"`
		Catalog []struct {
			ID string `json:"id"`
		} `json:"catalog"`
		Installed []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Health string `json:"health"`
		} `json:"installed"`
		PluginErrors  []any   `json:"pluginErrors"`
		PublicHost    *string `json:"publicHost"`
		DefaultBindIP string  `json:"defaultBindIp"`
	}
	decodeBody(t, raw, &center)
	if center.Mode != "demo" || center.Engine.Endpoint != "demo://simulated-podman" || len(center.Catalog) != 13 || len(center.Installed) != 3 || center.PluginErrors == nil || center.PublicHost != nil || center.DefaultBindIP != "127.0.0.1" {
		t.Fatalf("unexpected /api/apps payload: %s", raw)
	}
	if center.Installed[0].ID != "adguard" || center.Installed[0].Health != "healthy" || center.Installed[1].ID != "nginx-proxy" || center.Installed[1].Status != "exited" {
		t.Fatalf("unexpected installed apps: %+v", center.Installed)
	}

	// ── GET /api/containers + logs + lifecycle ───────────────────────────────
	status, raw = callAPI(t, admin, http.MethodGet, base+"/api/containers", nil, false)
	if status != 200 {
		t.Fatalf("GET /api/containers: %d %s", status, raw)
	}
	var docker struct {
		Mode       string `json:"mode"`
		Containers []struct {
			Name   string `json:"name"`
			State  string `json:"state"`
			Health string `json:"health"`
		} `json:"containers"`
		Images []struct {
			RepoTags []string `json:"repoTags"`
		} `json:"images"`
		Networks []struct {
			Name string `json:"name"`
		} `json:"networks"`
		Volumes []struct {
			Name       string  `json:"name"`
			Mountpoint *string `json:"mountpoint"`
			InUse      bool    `json:"inUse"`
		} `json:"volumes"`
		Usage struct {
			TotalBytes   int64 `json:"totalBytes"`
			VolumesKnown bool  `json:"volumesSizeKnown"`
		} `json:"usage"`
	}
	decodeBody(t, raw, &docker)
	if docker.Mode != "demo" || len(docker.Containers) != 3 || len(docker.Images) != 13 || len(docker.Networks) != 4 || len(docker.Volumes) != 6 || docker.Usage.TotalBytes <= 0 || !docker.Usage.VolumesKnown {
		t.Fatalf("unexpected /api/containers payload: %s", raw)
	}
	if docker.Containers[0].Name != "vantage-adguard" || docker.Containers[0].Health != "healthy" {
		t.Fatalf("unexpected seeded container order/health: %+v", docker.Containers)
	}
	status, raw = callAPI(t, admin, http.MethodGet, base+"/api/containers/vantage-adguard/logs?tail=20", nil, false)
	if status != 200 || !strings.Contains(string(raw), "vantage-demo") || !strings.Contains(string(raw), `"simulated":true`) {
		t.Fatalf("unexpected container logs response: %d %s", status, raw)
	}
	for _, badTail := range []string{"0", "501", "abc", ""} {
		if status, raw := callAPI(t, admin, http.MethodGet, base+"/api/containers/vantage-adguard/logs?tail="+badTail, nil, false); status != 400 || errorCode(t, raw) != "VALIDATION_ERROR" {
			t.Fatalf("expected tail=%q rejection, got %d %s", badTail, status, raw)
		}
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/containers/vantage-adguard/stop", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"state":"exited"`) {
		t.Fatalf("stop container: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/containers/vantage-adguard/start", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"state":"running"`) {
		t.Fatalf("start container: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/containers/vantage-adguard/restart", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"restartCount":1`) {
		t.Fatalf("restart container: %d %s", status, raw)
	}

	// ── networks & volumes ───────────────────────────────────────────────────
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/networks", map[string]any{"name": "e2e-app-net", "subnet": "172.31.0.0/24", "gateway": "172.31.0.1"}, true)
	if status != 200 || !strings.Contains(string(raw), `"subnet":"172.31.0.0/24"`) || !strings.Contains(string(raw), `"gateway":"172.31.0.1"`) {
		t.Fatalf("create network: %d %s", status, raw)
	}
	if status, raw := callAPI(t, admin, http.MethodPost, base+"/api/networks", map[string]any{"name": "bad-net", "subnet": "172.31.0.1/24"}, true); status != 400 || errorCode(t, raw) != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid subnet 400, got %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodDelete, base+"/api/networks/e2e-app-net", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"ok":true`) || !strings.Contains(string(raw), `"name":"e2e-app-net"`) {
		t.Fatalf("delete network: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/volumes", map[string]any{"name": "e2e-volume-test"}, true)
	if status != 200 || !strings.Contains(string(raw), `"mountpoint":"/var/lib/docker/volumes/e2e-volume-test/_data"`) {
		t.Fatalf("create volume: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodDelete, base+"/api/volumes/e2e-volume-test", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("delete volume: %d %s", status, raw)
	}

	// ── App Center install / stop / start / uninstall ─────────────────────────
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/apps/install", map[string]any{
		"templateId": "filebrowser", "instanceName": "files-e2e", "bindIp": "127.0.0.1",
	}, true)
	if status != 200 {
		t.Fatalf("install filebrowser: %d %s", status, raw)
	}
	var installed struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		ContainerName string `json:"containerName"`
		Status        string `json:"status"`
		WebURL        string `json:"webUrl"`
		Ports         []struct {
			Name     string  `json:"name"`
			HostPort int     `json:"hostPort"`
			HostIP   *string `json:"hostIp"`
		} `json:"ports"`
		Volumes []struct {
			Name string `json:"name"`
		} `json:"volumes"`
		Settings []struct{ Key, Value string } `json:"settings"`
	}
	decodeBody(t, raw, &installed)
	if installed.ID != "files-e2e" || installed.Name != "File Browser" || installed.ContainerName != "vantage-files-e2e" || installed.Status != "running" || installed.WebURL != "http://127.0.0.1:8082" {
		t.Fatalf("unexpected installed app: %s", raw)
	}
	if len(installed.Ports) != 1 || installed.Ports[0].HostPort != 8082 || installed.Ports[0].HostIP == nil || *installed.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("expected loopback publish: %s", raw)
	}
	if len(installed.Volumes) != 2 || installed.Volumes[0].Name != "vantage-files-e2e-data" || len(installed.Settings) != 1 || installed.Settings[0].Value != "Asia/Shanghai" {
		t.Fatalf("unexpected installed volumes/settings: %s", raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/apps/files-e2e/stop", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"status":"exited"`) || !strings.Contains(string(raw), `"statusText":"已停止"`) {
		t.Fatalf("stop app: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/apps/files-e2e/start", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"status":"running"`) {
		t.Fatalf("start app: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/apps/files-e2e/restart", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"status":"running"`) {
		t.Fatalf("restart app: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/apps/files-e2e/uninstall", map[string]any{"removeVolumes": false}, true)
	if status != 200 || !strings.Contains(string(raw), `"ok":true`) || !strings.Contains(string(raw), `"volumesRemoved":false`) || !strings.Contains(string(raw), `"removed"`) {
		t.Fatalf("uninstall app: %d %s", status, raw)
	}
	_, raw = callAPI(t, admin, http.MethodGet, base+"/api/containers", nil, false)
	if !strings.Contains(string(raw), "vantage-files-e2e-data") {
		t.Fatalf("uninstall without removeVolumes should keep named volume")
	}
	// Duplicate install conflict + invalid input.
	if status, raw := callAPI(t, admin, http.MethodPost, base+"/api/apps/install", map[string]any{"templateId": "filebrowser", "instanceName": "adguard"}, true); status != 409 || errorCode(t, raw) != "APP_INSTANCE_EXISTS" {
		t.Fatalf("expected duplicate instance rejection, got %d %s", status, raw)
	}
	if status, raw := callAPI(t, admin, http.MethodPost, base+"/api/apps/install", map[string]any{"templateId": "filebrowser", "instanceName": "x-bad", "unknownField": 1}, true); status != 400 {
		t.Fatalf("expected strict body rejection, got %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/apps/reload", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"loaded":13`) || !strings.Contains(string(raw), `"errors":[]`) {
		t.Fatalf("reload catalog: %d %s", status, raw)
	}

	// ── image pull jobs ──────────────────────────────────────────────────────
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/images/pull", map[string]any{"reference": "redis:7-alpine"}, true)
	if status != 202 {
		t.Fatalf("start pull: %d %s", status, raw)
	}
	var job struct {
		ID        string `json:"id"`
		Reference string `json:"reference"`
		Status    string `json:"status"`
		Simulated bool   `json:"simulated"`
		Progress  struct {
			Status  string `json:"status"`
			Percent *int64 `json:"percent"`
		} `json:"progress"`
		ImageID   *string `json:"imageId"`
		SizeBytes *int64  `json:"sizeBytes"`
	}
	decodeBody(t, raw, &job)
	if !strings.HasPrefix(job.ID, "pull-") || job.Reference != "redis:7-alpine" || !job.Simulated {
		t.Fatalf("unexpected pull job: %s", raw)
	}
	deadline := time.Now().Add(6 * time.Second)
	for job.Status != "done" && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
		status, raw = callAPI(t, admin, http.MethodGet, base+"/api/images/pulls/"+job.ID, nil, false)
		if status != 200 {
			t.Fatalf("poll pull job: %d %s", status, raw)
		}
		decodeBody(t, raw, &job)
	}
	if job.Status != "done" || job.Progress.Status != "镜像已就绪" || job.Progress.Percent == nil || *job.Progress.Percent != 100 || job.ImageID == nil || job.SizeBytes == nil {
		t.Fatalf("unexpected finished pull job: %s", raw)
	}
	status, raw = callAPI(t, admin, http.MethodGet, base+"/api/images/pulls", nil, false)
	if status != 200 || !strings.Contains(string(raw), job.ID) {
		t.Fatalf("pull job list: %d %s", status, raw)
	}
	_, raw = callAPI(t, admin, http.MethodGet, base+"/api/containers", nil, false)
	if !strings.Contains(string(raw), "redis:7-alpine") {
		t.Fatalf("pulled image should be listed in containers payload")
	}
	if status, raw := callAPI(t, admin, http.MethodGet, base+"/api/images/pulls/pull-missing", nil, false); status != 404 || errorCode(t, raw) != "PULL_JOB_NOT_FOUND" {
		t.Fatalf("expected missing pull job 404, got %d %s", status, raw)
	}
	if status, raw := callAPI(t, admin, http.MethodPost, base+"/api/images/pull", map[string]any{"reference": "Bad Ref!"}, true); status != 400 || errorCode(t, raw) != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid image reference rejection, got %d %s", status, raw)
	}
	// Image deletion: in-use rejected, unused (encoded slash) accepted.
	status, raw = callAPI(t, admin, http.MethodDelete, base+"/api/images/adguard%2Fadguardhome:latest", nil, true)
	if status != 409 || errorCode(t, raw) != "DOCKER_IMAGE_IN_USE" {
		t.Fatalf("expected in-use image rejection, got %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodDelete, base+"/api/images/syncthing%2Fsyncthing:latest", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"tags":["syncthing/syncthing:latest"]`) || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("delete unused image: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/images/prune", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"removed":0`) {
		t.Fatalf("prune images: %d %s", status, raw)
	}

	// ── Compose stacks ───────────────────────────────────────────────────────
	status, raw = callAPI(t, admin, http.MethodGet, base+"/api/stacks", nil, false)
	if status != 200 || !strings.Contains(string(raw), `"stacks":[]`) {
		t.Fatalf("empty stacks list: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodGet, base+"/api/stacks/examples", nil, false)
	if status != 200 || strings.Count(string(raw), `"composeYaml":`) != 3 || !strings.Contains(string(raw), "n8n-postgres") {
		t.Fatalf("examples: %d %s", status, raw)
	}
	secretYAML := "services:\n  redis:\n    image: redis:7-alpine\n    environment:\n      DB_PASSWORD: ${SECRET:e2e_db_password}\n"
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/validate", map[string]any{"name": "e2e-secret-ref", "composeYaml": secretYAML}, true)
	if status != 200 || !strings.Contains(string(raw), `"valid":true`) || !strings.Contains(string(raw), `"secretRefs":["e2e_db_password"]`) || !strings.Contains(string(raw), "密钥库不可用") {
		t.Fatalf("validate secret refs: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/validate", map[string]any{"name": "e2e-bad", "composeYaml": "services:\n  app:\n    image: nginx:1.27-alpine\n    privileged: true\n"}, true)
	if status != 200 || !strings.Contains(string(raw), `"valid":false`) {
		t.Fatalf("validate invalid compose should return 200 valid:false: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks", map[string]any{"name": "e2e-compose", "description": "E2E 两服务编排", "composeYaml": e2eStackYAML}, true)
	if status != 201 {
		t.Fatalf("deploy stack: %d %s", status, raw)
	}
	var stack struct {
		Name         string   `json:"name"`
		Status       string   `json:"status"`
		RunningCount int      `json:"runningCount"`
		TotalCount   int      `json:"totalCount"`
		ComposeYAML  string   `json:"composeYaml"`
		Networks     []string `json:"networks"`
		Volumes      []string `json:"volumes"`
		Services     []struct {
			Name          string `json:"name"`
			State         string `json:"state"`
			Health        string `json:"health"`
			ContainerName string `json:"containerName"`
			Ports         []struct {
				HostPort int `json:"hostPort"`
			} `json:"ports"`
		} `json:"services"`
	}
	decodeBody(t, raw, &stack)
	if stack.Name != "e2e-compose" || stack.Status != "running" || stack.RunningCount != 2 || stack.TotalCount != 2 || stack.ComposeYAML != e2eStackYAML {
		t.Fatalf("unexpected deployed stack: %s", raw)
	}
	if len(stack.Services) != 2 || stack.Services[0].Name != "cache" || stack.Services[0].Health != "healthy" || stack.Services[1].Name != "web" || len(stack.Services[1].Ports) != 1 || stack.Services[1].Ports[0].HostPort != 18090 {
		t.Fatalf("unexpected stack services: %s", raw)
	}
	if strings.Join(stack.Networks, ",") != "vantage-stack-e2e-compose-default" || strings.Join(stack.Volumes, ",") != "vantage-stack-e2e-compose-cache_data" {
		t.Fatalf("unexpected stack resources: %s", raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/e2e-compose/stop", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"status":"stopped"`) || !strings.Contains(string(raw), `"runningCount":0`) {
		t.Fatalf("stop stack: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/e2e-compose/start", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"status":"running"`) || !strings.Contains(string(raw), `"runningCount":2`) {
		t.Fatalf("start stack: %d %s", status, raw)
	}
	newYAML := strings.Replace(e2eStackYAML, "18090:80", "18091:80", 1)
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/e2e-compose/redeploy", map[string]any{"composeYaml": newYAML, "description": "E2E 两服务编排 v2"}, true)
	if status != 200 || !strings.Contains(string(raw), `"status":"running"`) || !strings.Contains(string(raw), `18091`) || strings.Contains(string(raw), `18090`) || !strings.Contains(string(raw), "E2E 两服务编排 v2") {
		t.Fatalf("redeploy stack: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodDelete, base+"/api/containers/vantage-stack-e2e-compose-web", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("admin may delete managed container via raw endpoint: %d %s", status, raw)
	}
	// Redeploy restores the missing service container.
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/e2e-compose/redeploy", map[string]any{"composeYaml": newYAML}, true)
	if status != 200 || !strings.Contains(string(raw), `"runningCount":2`) {
		t.Fatalf("redeploy after raw container removal: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/e2e-compose/down", map[string]any{"removeVolumes": false}, true)
	if status != 200 || !strings.Contains(string(raw), `"removed":true`) || !strings.Contains(string(raw), `"volumesRemoved":[]`) {
		t.Fatalf("down stack: %d %s", status, raw)
	}
	_, raw = callAPI(t, admin, http.MethodGet, base+"/api/containers", nil, false)
	if strings.Contains(string(raw), `"vantage.stack":"e2e-compose"`) || strings.Contains(string(raw), `"name":"vantage-stack-e2e-compose-default"`) {
		t.Fatalf("down should remove stack containers and network: %s", raw)
	}
	var afterDown struct {
		Volumes []struct {
			Name  string `json:"name"`
			InUse bool   `json:"inUse"`
		} `json:"volumes"`
	}
	decodeBody(t, raw, &afterDown)
	foundKept := false
	for _, volume := range afterDown.Volumes {
		if volume.Name == "vantage-stack-e2e-compose-cache_data" {
			foundKept = true
			if volume.InUse {
				t.Fatalf("kept stack volume should not be in use")
			}
		}
	}
	if !foundKept {
		t.Fatalf("down without removeVolumes must keep stack named volume")
	}
	status, raw = callAPI(t, admin, http.MethodGet, base+"/api/stacks", nil, false)
	if status != 200 || strings.Contains(string(raw), "e2e-compose") {
		t.Fatalf("stack definition should be removed after down: %d %s", status, raw)
	}

	// ── RBAC: operator and viewer views ──────────────────────────────────────
	status, raw = callAPI(t, operator, http.MethodGet, base+"/api/containers", nil, false)
	if status != 200 {
		t.Fatalf("operator containers: %d %s", status, raw)
	}
	var opDocker struct {
		Engine struct {
			Endpoint string `json:"endpoint"`
		} `json:"engine"`
		Volumes []struct {
			Mountpoint *string `json:"mountpoint"`
		} `json:"volumes"`
	}
	decodeBody(t, raw, &opDocker)
	if opDocker.Engine.Endpoint != "" {
		t.Fatalf("operator must not see engine endpoint: %s", raw)
	}
	for _, volume := range opDocker.Volumes {
		if volume.Mountpoint != nil {
			t.Fatalf("operator must not see volume mountpoints: %s", raw)
		}
	}
	status, raw = callAPI(t, operator, http.MethodGet, base+"/api/apps", nil, false)
	if status != 200 {
		t.Fatalf("operator apps: %d %s", status, raw)
	}
	var opApps struct {
		Engine struct {
			Endpoint string `json:"endpoint"`
		} `json:"engine"`
	}
	decodeBody(t, raw, &opApps)
	if opApps.Engine.Endpoint != "" {
		t.Fatalf("operator must not see engine endpoint on /api/apps")
	}
	// Operator defaults: managed.operate only.
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/apps/install", map[string]any{"templateId": "filebrowser", "instanceName": "op-app"}, true); status != 403 || errorCode(t, raw) != "FORBIDDEN" {
		t.Fatalf("operator must not install apps: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/images/pull", map[string]any{"reference": "nginx:1.27"}, true); status != 403 {
		t.Fatalf("operator must not pull images: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodGet, base+"/api/images/pulls", nil, false); status != 200 {
		t.Fatalf("operator may list pull jobs: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/networks", map[string]any{"name": "op-net"}, true); status != 403 {
		t.Fatalf("operator must not create networks: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/apps/reload", nil, true); status != 403 {
		t.Fatalf("operator must not reload catalog: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/containers/vantage-uptime/restart", nil, true); status != 200 {
		t.Fatalf("operator may restart managed container: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodDelete, base+"/api/containers/vantage-uptime", nil, true); status != 403 {
		t.Fatalf("operator must not delete managed containers: %d %s", status, raw)
	}
	// Stack-level RBAC: deploy as admin, verify operator sees sanitized YAML and can lifecycle but not redeploy/down.
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks", map[string]any{"name": "rbac-stack", "composeYaml": strings.Replace(e2eStackYAML, "18090:80", "18300:80", 1)}, true)
	if status != 201 {
		t.Fatalf("deploy rbac stack: %d %s", status, raw)
	}
	status, raw = callAPI(t, operator, http.MethodGet, base+"/api/stacks", nil, false)
	if status != 200 {
		t.Fatalf("operator stacks: %d %s", status, raw)
	}
	var opStacks struct {
		Engine struct {
			Endpoint string `json:"endpoint"`
		} `json:"engine"`
		Stacks []struct {
			Name        string  `json:"name"`
			ComposeYAML *string `json:"composeYaml"`
		} `json:"stacks"`
	}
	decodeBody(t, raw, &opStacks)
	if opStacks.Engine.Endpoint != "" || len(opStacks.Stacks) != 1 || opStacks.Stacks[0].Name != "rbac-stack" || opStacks.Stacks[0].ComposeYAML != nil {
		t.Fatalf("operator stack list must hide YAML and endpoint: %s", raw)
	}
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/stacks/rbac-stack/stop", nil, true); status != 200 || !strings.Contains(string(raw), `"composeYaml":null`) {
		t.Fatalf("operator may stop stack and gets stripped yaml: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/stacks/rbac-stack/start", nil, true); status != 200 {
		t.Fatalf("operator may start stack: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/stacks/rbac-stack/redeploy", map[string]any{"composeYaml": strings.Replace(e2eStackYAML, "18090:80", "18301:80", 1)}, true); status != 403 {
		t.Fatalf("operator without compose.deploy must not redeploy: %d %s", status, raw)
	}
	if status, raw := callAPI(t, operator, http.MethodPost, base+"/api/stacks/rbac-stack/down", map[string]any{}, true); status != 403 {
		t.Fatalf("operator without compose.deploy must not down: %d %s", status, raw)
	}
	_, raw = callAPI(t, admin, http.MethodGet, base+"/api/stacks", nil, false)
	if !strings.Contains(string(raw), `"composeYaml":"services:`) {
		t.Fatalf("admin should still see raw YAML: %s", raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/rbac-stack/down", map[string]any{}, true)
	if status != 200 {
		t.Fatalf("admin down rbac stack: %d %s", status, raw)
	}

	// Viewer: only GETs backed by permissions; managed containers visible but read-only.
	status, raw = callAPI(t, viewer, http.MethodGet, base+"/api/containers", nil, false)
	if status != 200 {
		t.Fatalf("viewer containers: %d %s", status, raw)
	}
	if status, raw := callAPI(t, viewer, http.MethodPost, base+"/api/containers/vantage-adguard/stop", nil, true); status != 403 || errorCode(t, raw) != "FORBIDDEN" {
		t.Fatalf("viewer must not stop containers: %d %s", status, raw)
	}
	if status, raw := callAPI(t, viewer, http.MethodGet, base+"/api/containers/vantage-adguard/logs", nil, false); status != 403 {
		t.Fatalf("viewer without permission must not read logs: %d %s", status, raw)
	}
	if status, raw := callAPI(t, viewer, http.MethodGet, base+"/api/images/pulls", nil, false); status != 403 {
		t.Fatalf("viewer must not list pull jobs: %d %s", status, raw)
	}
	if status, raw := callAPI(t, viewer, http.MethodGet, base+"/api/apps", nil, false); status != 200 {
		t.Fatalf("viewer may view apps: %d %s", status, raw)
	}
	if status, raw := callAPI(t, viewer, http.MethodGet, base+"/api/stacks", nil, false); status != 403 {
		t.Fatalf("viewer without stack permissions must be rejected: %d %s", status, raw)
	}

	// Unknown sub-actions stay 404/405 from the mux rather than hitting handlers.
	if status, _ := callAPI(t, admin, http.MethodPost, base+"/api/stacks/rbac-stack/explode", nil, true); status == 200 {
		t.Fatalf("unknown stack action must not succeed")
	}
}

func TestRegisterVaultCipherAndSecretUsage(t *testing.T) {
	key := strings.Repeat("ab", 32)
	ts, srv := startDemoAPI(t, map[string]string{"VANTAGE_DATA_KEY": key})
	base := ts.URL
	admin := loginClient(t, base, "admin", "admin")
	secretValue := "VaultPassw0rd-API-Test!"

	status, raw := callAPI(t, admin, http.MethodPut, base+"/api/admin/secrets/e2e_db_password", map[string]string{"value": secretValue}, true)
	if status != 201 {
		t.Fatalf("upsert secret: %d %s", status, raw)
	}
	yaml := `services:
  cache:
    image: redis:7-alpine
    environment:
      REDIS_PASSWORD: ${SECRET:e2e_db_password}
      TZ: Asia/Shanghai
    volumes:
      - cache_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 3s
      retries: 3
volumes:
  cache_data: {}
`
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/validate", map[string]any{"name": "secret-api-stack", "composeYaml": yaml}, true)
	if status != 200 || !strings.Contains(string(raw), `"valid":true`) || !strings.Contains(string(raw), `"secretRefs":["e2e_db_password"]`) || strings.Contains(string(raw), "密钥库不可用") || strings.Contains(string(raw), "尚未在密钥库中定义") {
		t.Fatalf("validate with defined secret: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks", map[string]any{"name": "secret-api-stack", "composeYaml": yaml}, true)
	if status != 201 || !strings.Contains(string(raw), `"status":"running"`) {
		t.Fatalf("deploy secret stack: %d %s", status, raw)
	}
	if strings.Contains(string(raw), secretValue) {
		t.Fatalf("stack API leaked resolved secret value: %s", raw)
	}
	_, raw = callAPI(t, admin, http.MethodGet, base+"/api/containers", nil, false)
	if strings.Contains(string(raw), secretValue) {
		t.Fatalf("containers API leaked resolved secret value")
	}
	// Stored definition is encrypted with AES-256-GCM under the compose context.
	stored, ok, err := srv.Store.GetKv(stacksKVKey)
	if err != nil || !ok {
		t.Fatalf("read kv: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(stored, `"composeYaml":"enc:v1:`) || strings.Contains(stored, "redis:7-alpine") || strings.Contains(stored, "REDIS_PASSWORD") || strings.Contains(stored, secretValue) {
		t.Fatalf("stored stack should be encrypted without plaintext: %s", stored)
	}
	// Secret usage hook blocks deletion while referenced.
	status, raw = callAPI(t, admin, http.MethodDelete, base+"/api/admin/secrets/e2e_db_password", nil, true)
	if status != 409 || errorCode(t, raw) != "SECRET_IN_USE" || !strings.Contains(string(raw), "secret-api-stack") {
		t.Fatalf("expected SECRET_IN_USE with stack name, got %d %s", status, raw)
	}
	// Reload persistence path: list still shows the stack with decrypted YAML for admin.
	status, raw = callAPI(t, admin, http.MethodGet, base+"/api/stacks", nil, false)
	if status != 200 || !strings.Contains(string(raw), `"composeYaml":"services:`) || !strings.Contains(string(raw), "${SECRET:e2e_db_password}") {
		t.Fatalf("admin stack list should decrypt stored YAML: %d %s", status, raw)
	}
	// Down the stack, then the secret can be deleted.
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks/secret-api-stack/down", map[string]any{}, true)
	if status != 200 {
		t.Fatalf("down secret stack: %d %s", status, raw)
	}
	status, raw = callAPI(t, admin, http.MethodDelete, base+"/api/admin/secrets/e2e_db_password", nil, true)
	if status != 200 || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("delete unused secret: %d %s", status, raw)
	}
	// Redeploying the same definition now fails with SECRET_NOT_FOUND and stores nothing.
	status, raw = callAPI(t, admin, http.MethodPost, base+"/api/stacks", map[string]any{"name": "secret-api-stack", "composeYaml": yaml}, true)
	if status != 400 || errorCode(t, raw) != "SECRET_NOT_FOUND" {
		t.Fatalf("expected SECRET_NOT_FOUND after secret deletion, got %d %s", status, raw)
	}
	_, raw = callAPI(t, admin, http.MethodGet, base+"/api/stacks", nil, false)
	if strings.Contains(string(raw), "secret-api-stack") {
		t.Fatalf("failed secret resolution should not store a stack definition: %s", raw)
	}
}
